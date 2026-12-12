#![allow(unused_imports)]
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use crate::{OrderKey, SignedOp};
use rusqlite::params;

use super::classify::{
    classify_remote_ops, delete_pending_op, pending_op_exists, queue_pending_op,
    record_pending_dependencies, remote_op_is_complete,
};
use super::projection::{
    enqueue_pending_wakes, record_projection_covered, record_projection_pending,
};
use super::row::{FkSuspendGuard, stats_refresh_conversation_id, thread_conversation_id};
use super::{
    LIVE_APPLY_WORK_QUANTUM, LegacyPendingBatch, Mutation, NodeRowStore, ORIGIN_REMOTE, ProxyDbOp,
    RowSyncHost, SLOW_REMOTE_REPLAY_ATTEMPT_FLOOR, SLOW_REMOTE_STAGE_BUDGET, SqliteError,
    external_row_ids, oplog, remaining_maintenance_time,
};

pub(super) struct PendingPage {
    pub(super) scanned: usize,
    pub(super) invalid: usize,
    pub(super) next_after: Option<Vec<u8>>,
    pub(super) ops: Vec<SignedOp>,
}

pub(super) fn pending_ops_after(
    conn: &rusqlite::Connection,
    after_op_id: Option<&[u8]>,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<PendingPage, SqliteError> {
    remaining_maintenance_time(deadline)?;
    let sql = if after_op_id.is_some() {
        "SELECT pending.op_id, oplog.envelope
         FROM oplog_db.external_row_pending_ops AS pending
         JOIN oplog_db.oplog AS oplog ON oplog.op_id = pending.op_id
         WHERE pending.op_id > ?1
         ORDER BY pending.op_id
         LIMIT ?2"
    } else {
        "SELECT pending.op_id, oplog.envelope
         FROM oplog_db.external_row_pending_ops AS pending
         JOIN oplog_db.oplog AS oplog ON oplog.op_id = pending.op_id
         ORDER BY pending.op_id
         LIMIT ?2"
    };
    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|error| SqliteError::Other(format!("prepare pending external sweep: {error}")))?;
    let rows = stmt
        .query_map(params![after_op_id, limit as i64], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|error| SqliteError::Other(format!("query pending external sweep: {error}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| SqliteError::Other(format!("read pending external sweep: {error}")))?;
    remaining_maintenance_time(deadline)?;
    let scanned = rows.len();
    let next_after = rows.last().map(|(op_id, _)| op_id.clone());
    let mut ops = Vec::with_capacity(scanned);
    let mut invalid = 0;
    for (op_id, envelope) in rows {
        remaining_maintenance_time(deadline)?;
        let signed = match SignedOp::from_bytes(&envelope) {
            Ok(signed) => signed,
            Err(error) => {
                invalid += 1;
                tracing::error!(
                    op_id = %hex::encode(&op_id),
                    %error,
                    "Skipping malformed legacy pending envelope"
                );
                continue;
            }
        };
        if signed.id.as_bytes().as_slice() != op_id.as_slice() {
            invalid += 1;
            tracing::error!(
                row_op_id = %hex::encode(&op_id),
                envelope_op_id = %hex::encode(signed.id.as_bytes()),
                "Skipping legacy pending envelope whose id does not match its row"
            );
            continue;
        }
        if let Err(error) = ProxyDbOp::decode(&signed.body.payload) {
            invalid += 1;
            tracing::error!(
                op_id = %hex::encode(signed.id.as_bytes()),
                %error,
                "Skipping malformed legacy pending payload"
            );
            continue;
        }
        ops.push(signed);
    }
    Ok(PendingPage {
        scanned,
        invalid,
        next_after,
        ops,
    })
}

pub(super) fn apply_remote_op_in_txn(
    db: &impl RowSyncHost,
    op: &SignedOp,
    signed_decoded: &ProxyDbOp,
    order_key: OrderKey,
    preclassified_novel: bool,
) -> Result<(bool, bool, Option<ProxyDbOp>), SqliteError> {
    let conn = db.sqlite_conn();
    if !preclassified_novel && remote_op_is_complete(conn, &op.id)? {
        return Ok((false, false, None));
    }
    let was_pending = pending_op_exists(conn, &op.id)?;
    if !super::row::admits(db, signed_decoded)? {
        if was_pending {
            super::classify::mark_unapplied(conn, &op.id)?;
            delete_pending_op(conn, &op.id)?;
        }
        return Ok((false, false, None));
    }
    if was_pending {
        // Keep classification and re-admission in this same transaction. If
        // canonicalization or the business-row write fails, the dependency
        // rows roll back with it and the next startup sweep can retry safely.
        record_pending_dependencies(conn, &op.id, signed_decoded)?;
    }
    let materialized = external_row_ids::canonicalize_remote_op(conn, signed_decoded)?
        .map(|decoded| super::row::resolve_row(conn, decoded))
        .transpose()?;
    let (table, row_pk) = materialized
        .as_ref()
        .map(|decoded| (decoded.table.as_str(), decoded.row_pk()))
        .unwrap_or_else(|| (signed_decoded.table.as_str(), signed_decoded.row_pk()));
    let already_logged = oplog::contains(conn, &op.id)?;
    if !was_pending
        && !already_logged
        && oplog::is_covered_by_pruned_head(
            conn,
            crate::mesh_sync::op::STORE_ID,
            table,
            &row_pk,
            order_key,
        )?
    {
        return Ok((false, false, None));
    }
    let Some(materialized) = materialized else {
        let inserted = oplog::append_pending(conn, op, table, &row_pk, ORIGIN_REMOTE)?;
        if inserted {
            queue_pending_op(conn, &op.id, signed_decoded)?;
        }
        return Ok((inserted, false, None));
    };
    if already_logged && !was_pending {
        return Ok((false, false, Some(materialized)));
    }
    let stats_conversation = stats_refresh_conversation_id(conn, &materialized)?;
    let result = super::row::project_and_log_row(
        db,
        op,
        &materialized,
        order_key,
        ORIGIN_REMOTE,
        already_logged,
    )?;
    delete_pending_op(conn, &op.id)?;
    if result == crate::sqlite::rows::RowWrite::Refused {
        return Ok((false, false, None));
    }
    let applied = result == crate::sqlite::rows::RowWrite::Changed;
    if applied {
        db.on_row_written_in_txn(&materialized, stats_conversation.as_deref())?;
    }
    record_projection_covered(conn, op, ORIGIN_REMOTE)?;
    Ok((!already_logged, applied, Some(materialized)))
}
