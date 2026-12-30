#![allow(unused_imports)]
use super::projection::*;
use super::{
    ByteBoundedIdPage, MAINTENANCE_PAGE_MAX_ENVELOPE_BYTES, NodeRowStore, PendingWakeBatch,
    PendingWakeJob, REPLAY_COMPLETION_BUDGET, REPLAY_MIN_COMMIT_RESERVE,
    REPLAY_TRANSACTION_MAX_ROWS, SqliteError, external_row_ids, remaining_maintenance_time,
    unix_millis,
};
use crate::SignedOp;
use rusqlite::{OptionalExtension, params, params_from_iter};

pub(crate) use super::projection_tickets::*;

pub(crate) struct ExpandedWake {
    pub(crate) had_job: bool,
}

pub(crate) fn expand_pending_wake_in_txn(
    conn: &rusqlite::Connection,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<ExpandedWake, SqliteError> {
    remaining_maintenance_time(deadline)?;
    let job = conn
        .prepare_cached(
            "SELECT wake_id, table_name, row_id, after_op_id
             FROM external_row_pending_wakes
             ORDER BY wake_id
             LIMIT 1",
        )
        .and_then(|mut stmt| {
            stmt.query_row([], |row| {
                Ok(PendingWakeJob {
                    id: row.get(0)?,
                    table: row.get(1)?,
                    row_id: row.get(2)?,
                    after_op_id: row.get(3)?,
                })
            })
            .optional()
        })
        .map_err(|error| SqliteError::Other(format!("read pending dependency wake: {error}")))?;
    let Some(job) = job else {
        return Ok(ExpandedWake { had_job: false });
    };
    let op_ids = pending_op_ids_for_dependency_after(
        conn,
        &job.table,
        &job.row_id,
        job.after_op_id.as_deref(),
        limit,
    )?;
    remaining_maintenance_time(deadline)?;
    enqueue_replay_ops(conn, &op_ids)?;
    let deleted = conn
        .prepare_cached("DELETE FROM external_row_pending_wakes WHERE wake_id = ?1")
        .and_then(|mut stmt| stmt.execute(params![job.id]))
        .map_err(|error| SqliteError::Other(format!("retire pending dependency wake: {error}")))?;
    if deleted == 1 && op_ids.len() == limit {
        conn.prepare_cached(
            "INSERT INTO external_row_pending_wakes (
                 table_name, row_id, after_op_id, queued_at
             ) VALUES (?1, ?2, ?3, datetime('now'))",
        )
        .and_then(|mut stmt| stmt.execute(params![&job.table, &job.row_id, op_ids.last()]))
        .map_err(|error| SqliteError::Other(format!("advance pending dependency wake: {error}")))?;
    }
    Ok(ExpandedWake { had_job: true })
}

pub(crate) fn pending_op_ids_for_dependency_after(
    conn: &rusqlite::Connection,
    table: &str,
    row_id: &str,
    after_op_id: Option<&[u8]>,
    limit: usize,
) -> Result<Vec<Vec<u8>>, SqliteError> {
    let sql = if after_op_id.is_some() {
        "SELECT pending.op_id
         FROM oplog_db.external_row_pending_dependencies AS dependency
         JOIN oplog_db.external_row_pending_ops AS pending ON pending.op_id = dependency.op_id
         WHERE dependency.table_name = ?1 AND dependency.row_id = ?2
           AND dependency.op_id > ?3
         ORDER BY dependency.op_id
         LIMIT ?4"
    } else {
        "SELECT pending.op_id
         FROM oplog_db.external_row_pending_dependencies AS dependency
         JOIN oplog_db.external_row_pending_ops AS pending ON pending.op_id = dependency.op_id
         WHERE dependency.table_name = ?1 AND dependency.row_id = ?2
         ORDER BY dependency.op_id
         LIMIT ?3"
    };
    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|error| SqliteError::Other(format!("prepare dependent external ops: {error}")))?;
    let rows = if let Some(after_op_id) = after_op_id {
        stmt.query_map(params![table, row_id, after_op_id, limit as i64], |row| {
            row.get(0)
        })
        .map_err(|error| SqliteError::Other(format!("query dependent external ops: {error}")))?
        .collect::<Result<Vec<_>, _>>()
    } else {
        stmt.query_map(params![table, row_id, limit as i64], |row| row.get(0))
            .map_err(|error| SqliteError::Other(format!("query dependent external ops: {error}")))?
            .collect::<Result<Vec<_>, _>>()
    }
    .map_err(|error| SqliteError::Other(format!("read dependent external ops: {error}")))?;
    Ok(rows)
}

pub(crate) fn enqueue_replay_ops(
    conn: &rusqlite::Connection,
    op_ids: &[Vec<u8>],
) -> Result<(), SqliteError> {
    // SQLite's historical variable ceiling is 999. One INSERT and one
    // aggregate proof per chunk replace two statements per op while retaining
    // the invariant that every advanced wake cursor has durable replay intent.
    for chunk in op_ids.chunks(500) {
        if chunk.is_empty() {
            continue;
        }
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let insert = format!(
            "INSERT INTO external_row_replay_queue (
                 op_id, envelope, origin, attempts, state, retry_at,
                 last_error, queued_at, updated_at
             )
             SELECT pending.op_id, COALESCE(pending.envelope, oplog.envelope),
                    COALESCE(oplog.origin, pending.origin), COALESCE(pending.replay_floor, 0), 'pending', 0,
                    NULL, datetime('now'), datetime('now')
             FROM oplog_db.external_row_pending_ops pending
             LEFT JOIN oplog_db.oplog oplog ON oplog.op_id = pending.op_id
             WHERE pending.op_id IN ({placeholders}) AND COALESCE(pending.envelope, oplog.envelope) IS NOT NULL
             ON CONFLICT(op_id) DO UPDATE SET
                 retry_at = 0,
                 updated_at = datetime('now')
             WHERE external_row_replay_queue.state = 'pending'"
        );
        conn.execute(
            &insert,
            params_from_iter(chunk.iter().map(|op_id| op_id.as_slice())),
        )
        .map_err(|error| SqliteError::Other(format!("queue external-row replay page: {error}")))?;

        let proof = format!(
            "SELECT COUNT(*) FROM external_row_replay_queue
             WHERE op_id IN ({placeholders})"
        );
        let durable: i64 = conn
            .query_row(
                &proof,
                params_from_iter(chunk.iter().map(|op_id| op_id.as_slice())),
                |row| row.get(0),
            )
            .map_err(|error| {
                SqliteError::Other(format!("verify external-row replay page: {error}"))
            })?;
        if durable != chunk.len() as i64 {
            let prune_deps = format!(
                "DELETE FROM oplog_db.external_row_pending_dependencies
                 WHERE op_id IN ({placeholders})
                   AND NOT EXISTS (
                       SELECT 1 FROM oplog_db.external_row_pending_ops p
                       WHERE p.op_id = oplog_db.external_row_pending_dependencies.op_id AND p.envelope IS NOT NULL
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM oplog_db.oplog
                       WHERE oplog_db.oplog.op_id = oplog_db.external_row_pending_dependencies.op_id
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM external_row_replay_queue
                       WHERE external_row_replay_queue.op_id = oplog_db.external_row_pending_dependencies.op_id
                   )"
            );
            conn.execute(
                &prune_deps,
                params_from_iter(chunk.iter().map(|op_id| op_id.as_slice())),
            )
            .map_err(|error| {
                SqliteError::Other(format!("prune orphaned pending dependencies: {error}"))
            })?;

            let prune_ops = format!(
                "DELETE FROM oplog_db.external_row_pending_ops
                 WHERE op_id IN ({placeholders}) AND envelope IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM oplog_db.oplog
                       WHERE oplog_db.oplog.op_id = oplog_db.external_row_pending_ops.op_id
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM external_row_replay_queue
                       WHERE external_row_replay_queue.op_id = oplog_db.external_row_pending_ops.op_id
                   )"
            );
            let pruned = conn
                .execute(
                    &prune_ops,
                    params_from_iter(chunk.iter().map(|op_id| op_id.as_slice())),
                )
                .map_err(|error| {
                    SqliteError::Other(format!("prune orphaned pending ops: {error}"))
                })?;

            if durable + (pruned as i64) != chunk.len() as i64 {
                return Err(SqliteError::Other(format!(
                    "only {durable} of {} projection tickets have durable oplog envelopes",
                    chunk.len()
                )));
            }
        }
    }
    Ok(())
}

/// Cheaply determine whether the background repair lane has actionable work.
/// The idle worker calls this before constructing stores that open write
/// transactions, keeping an empty mesh from continuously taking SQLite's
/// single-writer lock.
pub fn has_pending_background_work(conn: &rusqlite::Connection) -> Result<bool, SqliteError> {
    let now = unix_millis();
    conn.query_row(
        "SELECT
             EXISTS(SELECT 1 FROM oplog_db.proxydb_projection_queue LIMIT 1)
             OR EXISTS(SELECT 1 FROM oplog_db.external_row_pending_ops WHERE replay_floor IS NOT NULL)
             OR EXISTS(SELECT 1 FROM external_row_pending_wakes LIMIT 1)
             OR EXISTS(
                 SELECT 1
                 FROM external_row_replay_queue
                      INDEXED BY idx_external_row_replay_state
                 WHERE state = 'covered'
                 LIMIT 1
             )
             OR EXISTS(
                 SELECT 1
                 FROM external_row_replay_queue
                      INDEXED BY idx_external_row_replay_pending
                 WHERE state = 'pending' AND retry_at <= ?1
                 LIMIT 1
             )
             OR EXISTS(SELECT 1 FROM oplog_db.pending_graph_endpoint_wakes LIMIT 1)",
        params![now],
        |row| row.get(0),
    )
    .map_err(|error| SqliteError::Other(format!("check pending mesh maintenance: {error}")))
}

/// Whether a relational projection can still change proxy.db to match an
/// already-durable oplog winner. Row reconciliation must check this inside
/// its own immediate transaction: checking before acquiring SQLite's writer
/// slot leaves a TOCTOU window where a remote op can win the log, queue its
/// projection, and then be overwritten by a fresh repair op for the stale row.
pub fn has_pending_row_projection_work(conn: &rusqlite::Connection) -> Result<bool, SqliteError> {
    conn.query_row(
        "SELECT
             EXISTS(SELECT 1 FROM oplog_db.external_row_pending_ops WHERE replay_floor IS NOT NULL)
             OR EXISTS(
                 SELECT 1
                 FROM external_row_replay_queue
                      INDEXED BY idx_external_row_replay_state
                 WHERE state = 'pending'
                 LIMIT 1
             )
             OR EXISTS(
                 SELECT 1
                 FROM oplog_db.proxydb_projection_queue AS ticket
                 JOIN oplog_db.oplog AS oplog ON oplog.op_id = ticket.op_id
                 LEFT JOIN external_row_replay_queue AS replay
                   ON replay.op_id = ticket.op_id
                  AND replay.state = 'covered'
                  AND replay.envelope = oplog.envelope
                 WHERE replay.op_id IS NULL
                 LIMIT 1
             )",
        [],
        |row| row.get(0),
    )
    .map_err(|error| SqliteError::Other(format!("check pending row projection work: {error}")))
}
