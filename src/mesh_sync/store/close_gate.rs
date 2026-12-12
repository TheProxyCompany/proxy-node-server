//! Pre-apply conversation close gate shared by direct `Store::apply`, single
//! remote apply, batched remote apply, and background replay.
//!
//! Winning `conversations` deletes and `archived != 0` upserts check row
//! ordering before touching live seats, fence and await confirmed tree exit
//! outside the SQLite writer lock, and re-verify row ordering inside the writer
//! transaction while holding `PreparedClose` (`ClosingConversationGuard`).
//! Stale ops never stop a reopened session; unconfirmed exits stay pending.

#[allow(unused_imports)]
use crate::mesh_sync::op::ProxyDbOpExt as _;
use crate::{OrderKey, SignedOp};

use super::classify::{pending_op_exists, queue_pending_op, remote_op_is_complete};
use super::projection::record_projection_pending;
use super::{
    Mutation, ORIGIN_REMOTE, ProxyDbOp, ReplayJob, RowSyncHost, SLOW_REMOTE_REPLAY_ATTEMPT_FLOOR,
    Scalar, SqliteError, external_row_ids, oplog, remaining_maintenance_time,
};

pub(super) enum RemoteCloseDecision<G> {
    Proceed(Option<G>),
    StagedPending(bool),
}

pub(super) enum ReplayCloseDecision<G> {
    Proceed(Option<G>),
    Deferred(bool),
}

pub(super) fn needs_close(op: &ProxyDbOp) -> bool {
    if !matches!(op.table.as_str(), "agents" | "conversations") || op.row_pk().is_empty() {
        return false;
    }
    match (op.table.as_str(), &op.mutation) {
        ("agents" | "conversations", Mutation::Delete) => true,
        ("agents", Mutation::Upsert { columns }) => columns.iter().any(|col| {
            col.name == "source" && matches!(&col.value, Scalar::Text(value) if value == "deleted")
        }),
        ("conversations", Mutation::Upsert { columns }) => columns.iter().any(|col| {
            col.name == "archived" && matches!(&col.value, Scalar::Int(val) if *val != 0)
        }),
        _ => false,
    }
}

fn prepare_close<H: RowSyncHost>(db: &H, target: &ProxyDbOp) -> Result<H::CloseGuard, String> {
    if target.table == "agents" {
        db.prepare_agent_delete(&target.row_pk())
    } else {
        db.prepare_conversation_close(&target.row_pk())
    }
}

pub(super) fn is_newer_than_applied(
    conn: &rusqlite::Connection,
    materialized: &ProxyDbOp,
    order_key: OrderKey,
) -> Result<bool, SqliteError> {
    let newest = oplog::newest_applied_in_store(
        conn,
        crate::mesh_sync::op::STORE_ID,
        &materialized.table,
        &materialized.row_pk(),
        &order_key.op_id,
    )?;
    Ok(!newest.is_some_and(|current| order_key <= current))
}

pub(super) fn prepare_direct_apply_close<H: RowSyncHost>(
    db: &H,
    op: &ProxyDbOp,
    order_key: OrderKey,
) -> Result<Option<H::CloseGuard>, SqliteError> {
    if !needs_close(op) {
        return Ok(None);
    }
    let target = {
        let conn = db.sqlite_conn();
        let resolved = super::row::resolve_row(conn, op.clone())?;
        if !needs_close(&resolved)
            || super::row::incoming_cdn_suppressed(conn, &resolved)?
            || !is_newer_than_applied(conn, &resolved, order_key)?
        {
            return Ok(None);
        }
        resolved
    };
    let prepared = prepare_close(db, &target).map_err(SqliteError::Other)?;
    Ok(Some(prepared))
}

pub(super) fn prepare_remote_apply_close<H: RowSyncHost>(
    db: &H,
    op: &SignedOp,
    signed_decoded: &ProxyDbOp,
    order_key: OrderKey,
    transaction_deadline: std::time::Instant,
) -> Result<RemoteCloseDecision<H::CloseGuard>, SqliteError> {
    if !needs_close(signed_decoded) {
        return Ok(RemoteCloseDecision::Proceed(None));
    }
    let target = {
        let conn = db.sqlite_conn();
        let Some(canonical) = external_row_ids::canonicalize_remote_op(conn, signed_decoded)?
        else {
            return Ok(RemoteCloseDecision::Proceed(None));
        };
        let materialized = super::row::resolve_row(conn, canonical)?;
        if !needs_close(&materialized) || super::row::incoming_cdn_suppressed(conn, &materialized)?
        {
            return Ok(RemoteCloseDecision::Proceed(None));
        }
        if conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM external_row_replay_queue WHERE op_id = ?1 AND state = 'pending')",
            [op.id.as_bytes().as_slice()],
            |row| row.get::<_, bool>(0),
        )? {
            return Ok(RemoteCloseDecision::StagedPending(false));
        }
        if !pending_op_exists(conn, &op.id)?
            && !oplog::contains(conn, &op.id)?
            && oplog::is_covered_by_pruned_head(
                conn,
                crate::mesh_sync::op::STORE_ID,
                &materialized.table,
                &materialized.row_pk(),
                order_key,
            )?
        {
            return Ok(RemoteCloseDecision::Proceed(None));
        }
        if !is_newer_than_applied(conn, &materialized, order_key)? {
            return Ok(RemoteCloseDecision::Proceed(None));
        }
        materialized
    };

    match prepare_close(db, &target) {
        Ok(prepared) => Ok(RemoteCloseDecision::Proceed(Some(prepared))),
        Err(close_error) => {
            let timeout = remaining_maintenance_time(transaction_deadline)?;
            let decision = db.with_immediate_transaction_timeout(
                "mesh_stage_unconfirmed_conversation_close",
                timeout,
                || {
                    let conn = db.sqlite_conn();
                    if remote_op_is_complete(conn, &op.id)? {
                        return Ok(RemoteCloseDecision::StagedPending(false));
                    }
                    if let Some(canonical) =
                        external_row_ids::canonicalize_remote_op(conn, signed_decoded)?
                    {
                        let materialized = super::row::resolve_row(conn, canonical)?;
                        if !is_newer_than_applied(conn, &materialized, order_key)? {
                            return Ok(RemoteCloseDecision::Proceed(None));
                        }
                    }
                    let inserted = oplog::append(
                        conn,
                        op,
                        &signed_decoded.table,
                        &signed_decoded.row_pk(),
                        ORIGIN_REMOTE,
                    )?;
                    queue_pending_op(conn, &op.id, signed_decoded)?;
                    record_projection_pending(
                        conn,
                        op,
                        ORIGIN_REMOTE,
                        SLOW_REMOTE_REPLAY_ATTEMPT_FLOOR,
                    )?;
                    Ok(RemoteCloseDecision::StagedPending(inserted))
                },
            )?;
            if matches!(decision, RemoteCloseDecision::StagedPending(_)) {
                tracing::warn!(
                    op_id = %op.id.to_hex(),
                    row_id = %target.row_pk(),
                    %close_error,
                    "deferred replicated conversation close until seat runtime exit is confirmed"
                );
            }
            Ok(decision)
        }
    }
}

pub(super) fn prepare_replay_close<H: RowSyncHost>(
    db: &H,
    job: &ReplayJob,
    claimed_until: i64,
    signed: &SignedOp,
    row: &ProxyDbOp,
    deadline: std::time::Instant,
) -> Result<ReplayCloseDecision<H::CloseGuard>, SqliteError> {
    if !needs_close(row) {
        return Ok(ReplayCloseDecision::Proceed(None));
    }
    let order_key = signed.order_key();
    let target = {
        let conn = db.sqlite_conn();
        if !super::replay::replay_job_claim_is_current(conn, job, claimed_until)? {
            return Ok(ReplayCloseDecision::Proceed(None));
        }
        let Some(canonical) = external_row_ids::canonicalize_remote_op(conn, row)? else {
            return Ok(ReplayCloseDecision::Proceed(None));
        };
        let materialized = super::row::resolve_row(conn, canonical)?;
        if !needs_close(&materialized)
            || super::row::incoming_cdn_suppressed(conn, &materialized)?
            || !is_newer_than_applied(conn, &materialized, order_key)?
        {
            return Ok(ReplayCloseDecision::Proceed(None));
        }
        materialized
    };

    match prepare_close(db, &target) {
        Ok(prepared) => Ok(ReplayCloseDecision::Proceed(Some(prepared))),
        Err(close_error) => {
            let timeout = remaining_maintenance_time(deadline)?;
            let decision = db.with_immediate_transaction_timeout(
                "mesh_defer_unconfirmed_close_replay",
                timeout,
                || {
                    let conn = db.sqlite_conn();
                    if !super::replay::replay_job_claim_is_current(conn, job, claimed_until)? {
                        return Ok(ReplayCloseDecision::Deferred(false));
                    }
                    if let Some(canonical) = external_row_ids::canonicalize_remote_op(conn, row)? {
                        let materialized = super::row::resolve_row(conn, canonical)?;
                        if !is_newer_than_applied(conn, &materialized, order_key)? {
                            return Ok(ReplayCloseDecision::Proceed(None));
                        }
                    }
                    if !oplog::contains(conn, &signed.id)? {
                        oplog::append(conn, signed, &row.table, &row.row_pk(), job.origin)?;
                    }
                    queue_pending_op(conn, &signed.id, row)?;
                    let deferred = super::replay::defer_replay_job(
                        conn,
                        job,
                        claimed_until,
                        std::time::Duration::from_millis(
                            (250u64
                                << job
                                    .attempts
                                    .saturating_sub(SLOW_REMOTE_REPLAY_ATTEMPT_FLOOR + 1)
                                    .clamp(0, 7))
                            .min(30_000),
                        ),
                        &close_error,
                    )?;
                    Ok(ReplayCloseDecision::Deferred(deferred))
                },
            )?;
            if matches!(decision, ReplayCloseDecision::Deferred(true)) {
                tracing::warn!(
                    replay_id = job.id,
                    row_id = %target.row_pk(),
                    %close_error,
                    "deferred replayed conversation close until seat runtime exit is confirmed"
                );
            }
            Ok(decision)
        }
    }
}
