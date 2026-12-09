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
