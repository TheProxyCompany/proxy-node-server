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
use super::row::{
    FkSuspendGuard, notify_row_written, sequence_owner_before_write, thread_conversation_id,
    write_row_if_newer,
};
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
    if !was_pending
        && !oplog::contains(conn, &op.id)?
        && crate::mesh_sync::conversation_image::covered(
            conn,
            materialized.as_ref().unwrap_or(signed_decoded),
            order_key,
        )?
    {
        return Ok((false, false, None));
    }
    let projection = materialized
        .as_ref()
        .filter(|row| row.table == "conversations")
        .map(|row| crate::mesh_sync::conversation_image::prepare(conn, row, order_key))
        .transpose()?;
    let inserted = if projection.is_some() {
        oplog::append_prepared(conn, op, table, &row_pk, ORIGIN_REMOTE)?
    } else {
        oplog::append(conn, op, table, &row_pk, ORIGIN_REMOTE)?
    };

    let Some(mut materialized) = materialized else {
        if inserted {
            queue_pending_op(conn, &op.id, signed_decoded)?;
        }
        return Ok((inserted, false, None));
    };
    if !inserted && !was_pending {
        return Ok((false, false, Some(materialized)));
    }
    let sequence_owner = sequence_owner_before_write(conn, &materialized)?;
    let applied = if super::row::incoming_cdn_suppressed(conn, &materialized)? {
        super::classify::mark_unapplied(conn, &op.id)?;
        false
    } else {
        conn.prepare_cached(
            "UPDATE oplog_db.oplog
         SET table_name = ?1, row_pk = ?2, applied = 1
         WHERE op_id = ?3",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                &materialized.table,
                materialized.row_pk(),
                op.id.as_bytes().as_slice()
            ])
        })
        .map_err(|error| {
            SqliteError::Other(format!("canonicalize pending oplog projection: {error}"))
        })?;
        oplog::upsert_head(conn, op, &materialized.table, &materialized.row_pk())?;
        match projection {
            Some(projection) => projection.write(conn, &mut materialized)?,
            None => write_row_if_newer(db, conn, &mut materialized, order_key)?,
        }
    };
    delete_pending_op(conn, &op.id)?;
    if applied {
        notify_row_written(db, &materialized, sequence_owner)?;
    }
    record_projection_covered(conn, op, ORIGIN_REMOTE)?;
    Ok((inserted, applied, Some(materialized)))
}
