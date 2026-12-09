#![allow(unused_imports)]
use crate::SignedOp;
use rusqlite::{OptionalExtension, params, params_from_iter};

use super::PROJECTION_POST_STAGE_YIELD;
use super::{
    ByteBoundedIdPage, MAINTENANCE_PAGE_MAX_ENVELOPE_BYTES, NodeRowStore, PendingWakeBatch,
    PendingWakeJob, REPLAY_COMPLETION_BUDGET, REPLAY_MIN_COMMIT_RESERVE,
    REPLAY_TRANSACTION_MAX_ROWS, SqliteError, external_row_ids, remaining_maintenance_time,
    unix_millis,
};

pub(crate) const PROJECTION_TICKET_RETIRE_BATCH: usize = 1_000;
pub(crate) const PROJECTION_RETIRE_SQL_CHUNK: usize = 500;
pub(crate) const COVERED_RECEIPT_RECONCILE_BATCH: usize = 2_048;

impl<H: super::RowSyncHost> NodeRowStore<H> {
    /// Stage one oplog/main crash gap into the main-database replay queue.
    /// Every normal projection records an oplog ticket and a main covered
    /// receipt. A missing receipt becomes replay intent; an existing receipt
    /// proves the main projection committed. Tickets retire only after either
    /// form of main-side intent is durable, so no cross-file cursor is needed.
    pub fn stage_projection_repair_batch(
        &mut self,
        limit: usize,
        page_budget: std::time::Duration,
    ) -> Result<usize, SqliteError> {
        if limit == 0 {
            return Err(SqliteError::Other(
                "projection repair page size must be positive".to_string(),
            ));
        }
        let deadline = std::time::Instant::now() + page_budget;
        self.stage_projection_repair_batch_until(limit, deadline)
    }

    fn stage_projection_repair_batch_until(
        &mut self,
        limit: usize,
        deadline: std::time::Instant,
    ) -> Result<usize, SqliteError> {
        // Retire tickets that a prior transaction already copied into main
        // before staging more. Under sustained load this guarantees forward
        // progress across the two-commit handshake instead of re-copying the
        // same low projection sequence forever.
        let cleanup_limit = limit.max(COVERED_RECEIPT_RECONCILE_BATCH);
        let retire_page = select_retirable_projection_ticket_page(
            self.db.sqlite_conn(),
            limit.max(PROJECTION_TICKET_RETIRE_BATCH),
            deadline,
        )?;
        let retire_deadline =
            maintenance_deadline_for_page(deadline, retire_page.completion_budget);
        let mut progressed = if retire_page.ids.is_empty() {
            0
        } else {
            let timeout = remaining_maintenance_time(retire_deadline)?;
            self.db.with_immediate_transaction_timeout(
                "mesh_retire_durable_projection_tickets",
                timeout,
                || {
                    retire_durable_projection_tickets_in_txn(
                        self.db.sqlite_conn(),
                        &retire_page.ids,
                        retire_deadline,
                    )
                },
            )?
        };
        if progressed > 0 {
            progressed =
                self.finish_projection_receipt_cleanup(progressed, cleanup_limit, retire_deadline)?;
        }
        if retire_page.completion_budget {
            return Ok(progressed);
        }

        if remaining_maintenance_time(deadline).is_err() {
            return Ok(progressed);
        }
        let stage_page =
            select_unstaged_projection_ticket_page(self.db.sqlite_conn(), limit, deadline)?;
        if stage_page.ids.is_empty() {
            return self.finish_projection_receipt_cleanup(progressed, cleanup_limit, deadline);
        }
        let stage_deadline = maintenance_deadline_for_page(deadline, stage_page.completion_budget);
        let timeout = remaining_maintenance_time(stage_deadline)?;
        let tickets = self.db.with_immediate_transaction_timeout(
            "mesh_stage_projection_repair",
            timeout,
            || {
                stage_projection_tickets_in_main(
                    self.db.sqlite_conn(),
                    &stage_page.ids,
                    stage_deadline,
                )
            },
        )?;
        progressed += tickets;
        if tickets > 0 {
            let stage_deadline =
                if PROJECTION_POST_STAGE_YIELD.with(|yield_once| yield_once.replace(false)) {
                    std::time::Instant::now()
                } else {
                    stage_deadline
                };
            let Ok(timeout) = remaining_maintenance_time(stage_deadline) else {
                return Ok(progressed);
            };
            let retired = self.db.with_immediate_transaction_timeout(
                "mesh_retire_staged_projection_tickets",
                timeout,
                || {
                    retire_durable_projection_tickets_in_txn(
                        self.db.sqlite_conn(),
                        &stage_page.ids,
                        stage_deadline,
                    )
                },
            );
            match retired {
                Ok(count) => progressed += count,
                Err(error)
                    if error.is_operation_interrupted()
                        || error.is_transient_database_contention() =>
                {
                    return Ok(progressed);
                }
                Err(error) => return Err(error),
            }
        }
        if stage_page.completion_budget {
            return Ok(progressed);
        }
        self.finish_projection_receipt_cleanup(progressed, cleanup_limit, deadline)
    }

    fn finish_projection_receipt_cleanup(
        &self,
        progressed: usize,
        limit: usize,
        deadline: std::time::Instant,
    ) -> Result<usize, SqliteError> {
        let Ok(timeout) = remaining_maintenance_time(deadline) else {
            return Ok(progressed);
        };
        let has_covered: bool = self
            .db
            .sqlite_conn()
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM external_row_replay_queue
                     INDEXED BY idx_external_row_replay_state
                     WHERE state = 'covered'
                     LIMIT 1
                 )",
                [],
                |row| row.get::<_, i32>(0).map(|v| v != 0),
            )
            .unwrap_or(true);
        if !has_covered {
            return Ok(progressed);
        }
        let cleaned = self.db.with_immediate_transaction_timeout(
            "mesh_cleanup_projection_receipts",
            timeout,
            || reconcile_covered_projection_receipts_in_txn(self.db.sqlite_conn(), limit, deadline),
        )?;
        Ok(progressed + cleaned)
    }

    /// Expand one durable dependency key into explicit replay rows, then drain
    /// one claimed replay page. The key cursor, replay rows, business projection,
    /// and replay retirement all live in `proxy.db`; `oplog.db` remains the
    /// immutable envelope source. Either side of an attached-WAL tear therefore
    /// leaves enough main-database intent to finish after restart.
    pub fn drain_pending_wake_batch(
        &mut self,
        limit: usize,
        page_budget: std::time::Duration,
    ) -> Result<PendingWakeBatch, SqliteError> {
        if limit == 0 {
            return Err(SqliteError::Other(
                "pending dependency wake page size must be positive".to_string(),
            ));
        }
        let started = std::time::Instant::now();
        let deadline = started + page_budget.max(REPLAY_COMPLETION_BUDGET);
        let projection_deadline = deadline;
        let projection_limit = limit.min(128);
        let staged =
            match self.stage_projection_repair_batch_until(projection_limit, projection_deadline) {
                Ok(staged) => staged,
                Err(error)
                    if error.is_operation_interrupted()
                        || error.is_transient_database_contention()
                        || std::time::Instant::now() >= projection_deadline =>
                {
                    tracing::debug!(%error, "Projection repair yielded its worker slice");
                    0
                }
                Err(error) => return Err(error),
            };

        let expansion_deadline = deadline;
        let expansion_limit = limit.min(256);
        let has_pending_wake: bool = self
            .db
            .sqlite_conn()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM external_row_pending_wakes)",
                [],
                |row| row.get::<_, i32>(0).map(|v| v != 0),
            )
            .unwrap_or(true);
        let expanded = if !has_pending_wake {
            ExpandedWake { had_job: false }
        } else {
            match remaining_maintenance_time(expansion_deadline) {
                Ok(timeout) => match self.db.with_immediate_transaction_timeout(
                    "mesh_expand_pending_wake",
                    timeout,
                    || {
                        expand_pending_wake_in_txn(
                            self.db.sqlite_conn(),
                            expansion_limit,
                            expansion_deadline,
                        )
                    },
                ) {
                    Ok(expanded) => expanded,
                    Err(error)
                        if error.is_operation_interrupted()
                            || error.is_transient_database_contention()
                            || std::time::Instant::now() >= expansion_deadline =>
                    {
                        tracing::debug!(%error, "Pending-wake expansion yielded its worker slice");
                        ExpandedWake { had_job: false }
                    }
                    Err(error) => return Err(error),
                },
                Err(_) => ExpandedWake { had_job: false },
            }
        };
        if remaining_maintenance_time(deadline).is_err() {
            return Ok(PendingWakeBatch {
                had_job: staged > 0 || expanded.had_job,
                scanned: 0,
                failed: 0,
            });
        }
        let replay =
            self.drain_replay_queue_batch(limit.min(REPLAY_TRANSACTION_MAX_ROWS), deadline)?;
        Ok(PendingWakeBatch {
            had_job: staged > 0 || expanded.had_job || replay.had_job,
            scanned: replay.scanned,
            failed: replay.failed,
        })
    }
}

/// Queue materialized parent keys in the transaction that writes them. The
/// empty dependency table costs one probe per writer quantum, not one per row.
/// Delete-and-insert assigns a fresh AUTOINCREMENT ticket, resetting a partial
/// drain to the tail without letting an old worker overwrite the new generation.
pub fn enqueue_pending_wakes(
    conn: &rusqlite::Connection,
    identities: &[(String, String)],
) -> Result<(), SqliteError> {
    if identities.is_empty() {
        return Ok(());
    }
    let has_any_dependents: bool = conn
        .prepare_cached(
            "SELECT EXISTS (
                 SELECT 1 FROM oplog_db.external_row_pending_dependencies LIMIT 1
             )",
        )
        .and_then(|mut stmt| stmt.query_row([], |row| row.get(0)))
        .map_err(|error| SqliteError::Other(format!("probe pending dependency queue: {error}")))?;
    if !has_any_dependents {
        return Ok(());
    }
    let mut has_dependents = conn
        .prepare_cached(
            "SELECT EXISTS (
                 SELECT 1
                 FROM oplog_db.external_row_pending_dependencies
                 WHERE table_name = ?1 AND row_id = ?2
                 LIMIT 1
             )",
        )
        .map_err(|error| {
            SqliteError::Other(format!("prepare pending dependency probe: {error}"))
        })?;
    let mut reset = conn
        .prepare_cached(
            "DELETE FROM external_row_pending_wakes
             WHERE table_name = ?1 AND row_id = ?2",
        )
        .map_err(|error| SqliteError::Other(format!("prepare pending wake reset: {error}")))?;
    let mut queue = conn
        .prepare_cached(
            "INSERT INTO external_row_pending_wakes (
             table_name, row_id, after_op_id, queued_at
         )
         VALUES (?1, ?2, NULL, datetime('now'))",
        )
        .map_err(|error| SqliteError::Other(format!("prepare pending wake insert: {error}")))?;
    for (table, row_id) in identities {
        if !external_row_ids::is_dependency_target_table(table) {
            continue;
        }
        let needed: bool = has_dependents
            .query_row(params![table, row_id], |row| row.get(0))
            .map_err(|error| {
                SqliteError::Other(format!("probe pending dependency wake: {error}"))
            })?;
        if !needed {
            continue;
        }
        reset.execute(params![table, row_id]).map_err(|error| {
            SqliteError::Other(format!("reset pending dependency wake: {error}"))
        })?;
        queue.execute(params![table, row_id]).map_err(|error| {
            SqliteError::Other(format!("queue pending dependency wake: {error}"))
        })?;
    }
    Ok(())
}

/// Record both halves of the projection handshake in the caller's business
/// transaction. The attached ticket survives when the oplog WAL wins a torn
/// commit; the main-database covered receipt survives when `proxy.db` wins.
/// The background repair worker retires the pair in main-then-oplog order.
pub fn record_projection_covered(
    conn: &rusqlite::Connection,
    op: &SignedOp,
    origin: i64,
) -> Result<(), SqliteError> {
    let envelope = op.to_bytes().map_err(|error| {
        SqliteError::Other(format!("encode proxydb projection receipt: {error}"))
    })?;
    conn.prepare_cached(
        "INSERT OR IGNORE INTO oplog_db.proxydb_projection_queue (op_id)
             VALUES (?1)",
    )
    .and_then(|mut stmt| stmt.execute(params![op.id.as_bytes().as_slice()]))
    .map_err(|error| SqliteError::Other(format!("create proxydb projection ticket: {error}")))?;
    conn.prepare_cached(
        "INSERT INTO external_row_replay_queue (
                 op_id, envelope, origin, attempts, state, retry_at,
                 last_error, queued_at, updated_at
             ) VALUES (?1, ?2, ?3, 0, 'covered', 0, NULL, datetime('now'), datetime('now'))
             ON CONFLICT(op_id) DO UPDATE SET
                 envelope = excluded.envelope,
                 origin = excluded.origin,
                 state = 'covered',
                 retry_at = 0,
                 last_error = NULL,
                 updated_at = datetime('now')",
    )
    .and_then(|mut stmt| stmt.execute(params![op.id.as_bytes().as_slice(), envelope, origin]))
    .map_err(|error| SqliteError::Other(format!("record covered proxydb projection: {error}")))?;
    Ok(())
}

/// Persist replay intent for an envelope that is durable but deliberately not
/// projected in the latency-sensitive pull transaction. The attached ticket
/// and self-contained main-database receipt are the same two-sided crash proof
/// used by normal projection: either WAL can reconstruct the side that lost a
/// torn cross-file commit.
pub(super) fn record_projection_pending(
    conn: &rusqlite::Connection,
    op: &SignedOp,
    origin: i64,
    attempt_floor: i64,
) -> Result<(), SqliteError> {
    let envelope = op.to_bytes().map_err(|error| {
        SqliteError::Other(format!("encode pending proxydb projection: {error}"))
    })?;
    conn.prepare_cached(
        "INSERT OR IGNORE INTO oplog_db.proxydb_projection_queue (op_id)
             VALUES (?1)",
    )
    .and_then(|mut stmt| stmt.execute(params![op.id.as_bytes().as_slice()]))
    .map_err(|error| SqliteError::Other(format!("create pending projection ticket: {error}")))?;
    conn.prepare_cached(
        "INSERT INTO external_row_replay_queue (
                 op_id, envelope, origin, attempts, state, retry_at,
                 last_error, queued_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'pending', 0,
                       'live apply exceeded its writer quantum', datetime('now'), datetime('now'))
             ON CONFLICT(op_id) DO UPDATE SET
                 envelope = excluded.envelope,
                 origin = excluded.origin,
                 attempts = MAX(external_row_replay_queue.attempts, excluded.attempts),
                 state = 'pending',
                 retry_at = 0,
                 last_error = excluded.last_error,
                 updated_at = datetime('now')
             WHERE external_row_replay_queue.state IN ('pending', 'covered')
               AND external_row_replay_queue.envelope = excluded.envelope",
    )
    .and_then(|mut stmt| {
        stmt.execute(params![
            op.id.as_bytes().as_slice(),
            &envelope,
            origin,
            attempt_floor
        ])
    })
    .map_err(|error| SqliteError::Other(format!("record pending proxydb projection: {error}")))?;
    let durable: bool = conn
        .prepare_cached(
            "SELECT EXISTS (
                 SELECT 1 FROM external_row_replay_queue
                 WHERE op_id = ?1 AND envelope = ?2
                   AND state = 'pending' AND attempts >= ?3
             )",
        )
        .and_then(|mut stmt| {
            stmt.query_row(
                params![op.id.as_bytes().as_slice(), &envelope, attempt_floor],
                |row| row.get(0),
            )
        })
        .map_err(|error| {
            SqliteError::Other(format!("verify pending proxydb projection: {error}"))
        })?;
    if !durable {
        return Err(SqliteError::Other(format!(
            "pending projection for {} did not retain its verified envelope",
            op.id.to_hex()
        )));
    }
    Ok(())
}

pub(super) fn maintenance_deadline_for_page(
    deadline: std::time::Instant,
    completion_budget: bool,
) -> std::time::Instant {
    if !completion_budget {
        return deadline;
    }
    let completion_deadline = std::time::Instant::now() + REPLAY_COMPLETION_BUDGET;
    deadline.max(completion_deadline)
}

pub(super) fn byte_bounded_id_page(rows: Vec<(i64, i64)>) -> ByteBoundedIdPage {
    let mut ids = Vec::with_capacity(rows.len());
    let mut bytes = 0_usize;
    for (id, byte_len) in rows {
        let byte_len = usize::try_from(byte_len.max(0)).unwrap_or(usize::MAX);
        if !ids.is_empty() && bytes.saturating_add(byte_len) > MAINTENANCE_PAGE_MAX_ENVELOPE_BYTES {
            break;
        }
        ids.push(id);
        bytes = bytes.saturating_add(byte_len);
    }
    ByteBoundedIdPage {
        completion_budget: bytes > MAINTENANCE_PAGE_MAX_ENVELOPE_BYTES,
        ids,
    }
}

pub(crate) fn select_unstaged_projection_ticket_page(
    conn: &rusqlite::Connection,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<ByteBoundedIdPage, SqliteError> {
    remaining_maintenance_time(deadline)?;
    let rows = conn
        .prepare_cached(
            "SELECT unstaged.projection_seq, length(oplog.envelope)
             FROM (
                 SELECT ticket.projection_seq, ticket.op_id
                 FROM oplog_db.proxydb_projection_queue AS ticket
                 WHERE NOT EXISTS (
                     SELECT 1 FROM external_row_replay_queue AS replay
                     WHERE replay.op_id = ticket.op_id
                 )
                 ORDER BY ticket.projection_seq
                 LIMIT ?1
             ) AS unstaged
             CROSS JOIN oplog_db.oplog AS oplog ON oplog.op_id = unstaged.op_id
             ORDER BY unstaged.projection_seq",
        )
        .and_then(|mut stmt| {
            stmt.query_map(params![limit as i64], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("select projection ticket page: {error}")))?;
    remaining_maintenance_time(deadline)?;
    Ok(byte_bounded_id_page(rows))
}

pub use super::projection_wakes::*;
