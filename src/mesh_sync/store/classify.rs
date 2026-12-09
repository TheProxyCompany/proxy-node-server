pub use crate::sqlite::quarantine::RemoteOpClassification;
use crate::sqlite::quarantine::{
    classify_remote_ops as classify_ops, encode_verified_remote_ops, record_verified_ops,
};
use crate::{OpId, SignedOp};
use rusqlite::{OptionalExtension, params};

use super::{ProxyDbOp, SqliteError, external_row_ids, oplog};

std::thread_local! {
    static COMPLETION_CLASSIFICATION_CALLS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    static REMOTE_COMPLETION_PROBE_CALLS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
}

pub fn reset_completion_classification_calls() {
    COMPLETION_CLASSIFICATION_CALLS.with(|calls| calls.set(0));
    REMOTE_COMPLETION_PROBE_CALLS.with(|calls| calls.set(0));
}

pub fn completion_classification_calls() -> usize {
    COMPLETION_CLASSIFICATION_CALLS.with(std::cell::Cell::get)
}

pub fn remote_completion_probe_calls() -> usize {
    REMOTE_COMPLETION_PROBE_CALLS.with(std::cell::Cell::get)
}

pub(super) fn pending_op_exists(
    conn: &rusqlite::Connection,
    op_id: &OpId,
) -> Result<bool, SqliteError> {
    conn.prepare_cached("SELECT 1 FROM oplog_db.external_row_pending_ops WHERE op_id = ?1")
        .and_then(|mut stmt| {
            stmt.query_row(params![op_id.as_bytes().as_slice()], |_| Ok(()))
                .optional()
        })
        .map(|row| row.is_some())
        .map_err(|error| SqliteError::Other(format!("query pending external op: {error}")))
}

pub(super) fn remote_op_is_complete(
    conn: &rusqlite::Connection,
    op_id: &OpId,
) -> Result<bool, SqliteError> {
    REMOTE_COMPLETION_PROBE_CALLS.with(|calls| calls.set(calls.get() + 1));
    Ok(oplog::contains(conn, op_id)? && !pending_op_exists(conn, op_id)?)
}

pub fn classify_remote_ops(
    conn: &rusqlite::Connection,
    ops: &[&SignedOp],
) -> Result<RemoteOpClassification, SqliteError> {
    COMPLETION_CLASSIFICATION_CALLS.with(|calls| calls.set(calls.get() + 1));
    classify_ops(conn, ops)
}

pub fn completed_remote_op_ids(
    conn: &rusqlite::Connection,
    ops: &[&SignedOp],
) -> Result<std::collections::HashSet<Vec<u8>>, SqliteError> {
    Ok(classify_remote_ops(conn, ops)?.completed)
}

pub fn record_verified_remote_ops_conn(
    ops: &[&SignedOp],
    with_oplog_txn: impl FnOnce(
        &dyn Fn(&rusqlite::Connection) -> Result<(), SqliteError>,
    ) -> Result<(), SqliteError>,
) -> Result<(), SqliteError> {
    if ops.is_empty() {
        return Ok(());
    }
    let encoded = encode_verified_remote_ops(ops)?;
    with_oplog_txn(&|conn| record_verified_ops(conn, &encoded))
}

pub(super) fn queue_pending_op(
    conn: &rusqlite::Connection,
    op_id: &OpId,
    decoded: &ProxyDbOp,
) -> Result<(), SqliteError> {
    conn.prepare_cached(
        "INSERT OR IGNORE INTO oplog_db.external_row_pending_ops (op_id, queued_at)
         VALUES (?1, datetime('now'))",
    )
    .and_then(|mut stmt| stmt.execute(params![op_id.as_bytes().as_slice()]))
    .map_err(|error| SqliteError::Other(format!("queue pending external op: {error}")))?;
    mark_unapplied(conn, op_id)?;
    record_pending_dependencies(conn, op_id, decoded)?;
    Ok(())
}

pub(super) fn mark_unapplied(conn: &rusqlite::Connection, op_id: &OpId) -> Result<(), SqliteError> {
    conn.prepare_cached("UPDATE oplog_db.oplog SET applied = 0 WHERE op_id = ?1")
        .and_then(|mut stmt| stmt.execute(params![op_id.as_bytes().as_slice()]))
        .map_err(|error| {
            SqliteError::Other(format!("mark pending external op unapplied: {error}"))
        })?;
    oplog::demote_head(conn, op_id)?;
    Ok(())
}

pub(super) fn delete_pending_op(
    conn: &rusqlite::Connection,
    op_id: &OpId,
) -> Result<(), SqliteError> {
    conn.prepare_cached("DELETE FROM oplog_db.external_row_pending_dependencies WHERE op_id = ?1")
        .and_then(|mut stmt| stmt.execute(params![op_id.as_bytes().as_slice()]))
        .map_err(|error| {
            SqliteError::Other(format!("delete pending external dependencies: {error}"))
        })?;
    conn.prepare_cached("DELETE FROM oplog_db.external_row_pending_ops WHERE op_id = ?1")
        .and_then(|mut stmt| stmt.execute(params![op_id.as_bytes().as_slice()]))
        .map_err(|error| SqliteError::Other(format!("delete pending external op: {error}")))?;
    Ok(())
}

pub(super) fn record_pending_dependencies(
    conn: &rusqlite::Connection,
    op_id: &OpId,
    decoded: &ProxyDbOp,
) -> Result<(), SqliteError> {
    let mut stmt = conn
        .prepare_cached(
            "INSERT OR IGNORE INTO oplog_db.external_row_pending_dependencies
         (op_id, table_name, row_id) VALUES (?1, ?2, ?3)",
        )
        .map_err(|error| SqliteError::Other(format!("prepare pending dependencies: {error}")))?;
    for (table, row_id) in external_row_ids::remote_op_dependencies(decoded) {
        stmt.execute(params![op_id.as_bytes().as_slice(), table, row_id])
            .map_err(|error| SqliteError::Other(format!("record pending dependency: {error}")))?;
    }
    Ok(())
}
