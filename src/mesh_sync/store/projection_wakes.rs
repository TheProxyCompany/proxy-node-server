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

pub(crate) fn select_retirable_projection_ticket_page(
    conn: &rusqlite::Connection,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<ByteBoundedIdPage, SqliteError> {
    remaining_maintenance_time(deadline)?;
    let page_limit = limit.max(PROJECTION_TICKET_RETIRE_BATCH);
    let ids = conn
        .prepare_cached(
            "SELECT ticket.projection_seq
             FROM oplog_db.proxydb_projection_queue AS ticket
             JOIN external_row_replay_queue AS replay ON replay.op_id = ticket.op_id
             ORDER BY ticket.projection_seq
             LIMIT ?1",
        )
        .and_then(|mut stmt| {
            stmt.query_map(params![page_limit as i64], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("select durable projection ticket page: {error}"))
        })?;
    Ok(ByteBoundedIdPage {
        completion_budget: !ids.is_empty(),
        ids,
    })
}

pub(crate) fn stage_projection_tickets_in_main(
    conn: &rusqlite::Connection,
    projection_seqs: &[i64],
    deadline: std::time::Instant,
) -> Result<usize, SqliteError> {
    remaining_maintenance_time(deadline)?;
    if projection_seqs.is_empty() {
        return Ok(0);
    }
    let placeholders = std::iter::repeat_n("?", projection_seqs.len())
        .collect::<Vec<_>>()
        .join(",");
    let insert = format!(
        "INSERT INTO external_row_replay_queue (
             op_id, envelope, origin, attempts, state, retry_at,
             last_error, queued_at, updated_at
         )
         SELECT oplog.op_id, oplog.envelope, oplog.origin, 0, 'pending', 0,
                NULL, datetime('now'), datetime('now')
         FROM oplog_db.proxydb_projection_queue AS ticket
         JOIN oplog_db.oplog AS oplog ON oplog.op_id = ticket.op_id
         LEFT JOIN external_row_replay_queue AS replay ON replay.op_id = ticket.op_id
         WHERE ticket.projection_seq IN ({placeholders})
           AND replay.op_id IS NULL
         ON CONFLICT(op_id) DO NOTHING"
    );
    conn.execute(&insert, params_from_iter(projection_seqs.iter()))
        .map_err(|error| SqliteError::Other(format!("stage projection ticket page: {error}")))
}

pub(crate) fn retire_durable_projection_tickets_in_txn(
    conn: &rusqlite::Connection,
    projection_seqs: &[i64],
    deadline: std::time::Instant,
) -> Result<usize, SqliteError> {
    remaining_maintenance_time(deadline)?;
    if projection_seqs.is_empty() {
        return Ok(0);
    }
    let mut retired = 0usize;
    for (chunk_idx, chunk) in projection_seqs
        .chunks(PROJECTION_RETIRE_SQL_CHUNK)
        .enumerate()
    {
        if chunk_idx > 0
            && deadline
                .checked_duration_since(std::time::Instant::now())
                .is_none_or(|rem| rem <= REPLAY_MIN_COMMIT_RESERVE)
        {
            break;
        }
        let seq_placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let select_sql = format!(
            "SELECT ticket.projection_seq, replay.replay_id
             FROM oplog_db.proxydb_projection_queue AS ticket
             JOIN external_row_replay_queue AS replay
               ON replay.op_id = ticket.op_id
             WHERE ticket.projection_seq IN ({seq_placeholders})"
        );
        let matched: Vec<(i64, i64)> = conn
            .prepare(&select_sql)
            .and_then(|mut stmt| {
                stmt.query_map(params_from_iter(chunk.iter()), |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()
            })
            .map_err(|error| {
                SqliteError::Other(format!("select durable projection tickets: {error}"))
            })?;
        if matched.is_empty() {
            continue;
        }
        let replay_placeholders = std::iter::repeat_n("?", matched.len())
            .collect::<Vec<_>>()
            .join(",");
        // Keyed by replay_id, not op_id: with op ids SQLite takes the state
        // index once there are four or more and walks every covered receipt.
        let delete_covered = format!(
            "DELETE FROM external_row_replay_queue
             WHERE state = 'covered'
               AND replay_id IN ({replay_placeholders})
               AND EXISTS (
                   SELECT 1 FROM oplog_db.oplog AS oplog
                   WHERE oplog.op_id = external_row_replay_queue.op_id
               )"
        );
        conn.execute(
            &delete_covered,
            params_from_iter(matched.iter().map(|(_, replay_id)| replay_id)),
        )
        .map_err(|error| {
            SqliteError::Other(format!("delete covered projection receipts: {error}"))
        })?;
        let matched_seq_placeholders = std::iter::repeat_n("?", matched.len())
            .collect::<Vec<_>>()
            .join(",");
        let delete_tickets = format!(
            "DELETE FROM oplog_db.proxydb_projection_queue
             WHERE projection_seq IN ({matched_seq_placeholders})"
        );
        let tickets_deleted = conn
            .execute(
                &delete_tickets,
                params_from_iter(matched.iter().map(|(seq, _)| seq)),
            )
            .map_err(|error| {
                SqliteError::Other(format!("retire durable projection tickets: {error}"))
            })?;
        retired += tickets_deleted;
    }
    Ok(retired)
}

pub(crate) fn reconcile_covered_projection_receipts_in_txn(
    conn: &rusqlite::Connection,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<usize, SqliteError> {
    remaining_maintenance_time(deadline)?;
    let window = limit.max(1) as i64;
    let restored = conn
        .execute(
            "WITH candidate_covered AS MATERIALIZED (
                 SELECT replay_id, op_id
                 FROM external_row_replay_queue
                      INDEXED BY idx_external_row_replay_state
                 WHERE state = 'covered'
                 ORDER BY replay_id
                 LIMIT ?1
             )
             UPDATE external_row_replay_queue
             SET state = 'pending', retry_at = 0,
                 last_error = 'oplog WAL missing; restoring from main projection receipt',
                 updated_at = datetime('now')
             WHERE replay_id IN (
                 SELECT candidate.replay_id
                 FROM candidate_covered AS candidate
                 WHERE NOT EXISTS (
                     SELECT 1 FROM oplog_db.oplog AS oplog
                     WHERE oplog.op_id = candidate.op_id
                 )
             )",
            params![window],
        )
        .map_err(|error| {
            SqliteError::Other(format!("restore torn projection receipts: {error}"))
        })?;
    remaining_maintenance_time(deadline)?;
    // Retire matching projection tickets first inside the same IMMEDIATE
    // transaction so ticketed `'covered'` rows at the head of `replay_id`
    // never stall cleanup or get re-staged as `'pending'` after deletion.
    conn.execute(
        "WITH candidate_covered AS MATERIALIZED (
             SELECT replay_id, op_id
             FROM external_row_replay_queue
                  INDEXED BY idx_external_row_replay_state
             WHERE state = 'covered'
             ORDER BY replay_id
             LIMIT ?1
         )
         DELETE FROM oplog_db.proxydb_projection_queue
         WHERE op_id IN (
             SELECT candidate.op_id
             FROM candidate_covered AS candidate
             WHERE EXISTS (
                 SELECT 1 FROM oplog_db.oplog AS oplog
                 WHERE oplog.op_id = candidate.op_id
             )
         )",
        params![window],
    )
    .map_err(|error| SqliteError::Other(format!("retire covered projection tickets: {error}")))?;
    let cleaned = conn
        .execute(
            "WITH candidate_covered AS MATERIALIZED (
                 SELECT replay_id, op_id
                 FROM external_row_replay_queue
                      INDEXED BY idx_external_row_replay_state
                 WHERE state = 'covered'
                 ORDER BY replay_id
                 LIMIT ?1
             )
             DELETE FROM external_row_replay_queue
             WHERE replay_id IN (
                 SELECT candidate.replay_id
                 FROM candidate_covered AS candidate
                 WHERE EXISTS (
                     SELECT 1 FROM oplog_db.oplog AS oplog
                     WHERE oplog.op_id = candidate.op_id
                 )
             )",
            params![window],
        )
        .map_err(|error| {
            SqliteError::Other(format!("clean covered projection receipts: {error}"))
        })?;
    Ok(restored + cleaned)
}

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
             SELECT op_id, envelope, origin, 0, 'pending', 0,
                    NULL, datetime('now'), datetime('now')
             FROM oplog_db.oplog
             WHERE op_id IN ({placeholders})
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
                 WHERE op_id IN ({placeholders})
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
             EXISTS(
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
