#![allow(unused_imports)]
#[allow(unused_imports)]
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use crate::{OrderKey, SignedOp};
use rusqlite::{OptionalExtension, params, params_from_iter, types::Value as SqlValue};

use super::classify::{delete_pending_op, queue_pending_op};
use super::projection::{
    byte_bounded_id_page, enqueue_pending_wakes, maintenance_deadline_for_page,
};
use super::row::{FkSuspendGuard, thread_conversation_id};
use super::{
    ByteBoundedIdPage, Mutation, NodeRowStore, ORIGIN_REMOTE, PendingWakeBatch, ProxyDbOp,
    REPLAY_CLAIM_TTL, REPLAY_COMPLETION_CLAIM_TTL, REPLAY_MAX_COMMIT_RESERVE,
    REPLAY_MIN_COMMIT_RESERVE, REPLAY_RELEASE_BUDGET, REPLAY_RETIREMENT_YIELD,
    REPLAY_TRANSACTION_MAX_ROWS, ReplayClaim, ReplayJob, ReplayMutationKind, ReplayProjection,
    ReplayRetirement, RowSyncHost, SLOW_REPLAY_RELEASE_DELAY, SqliteError, external_row_ids, oplog,
    remaining_maintenance_time, unix_millis,
};

impl<H: RowSyncHost> NodeRowStore<H> {
    pub(super) fn drain_replay_queue_batch(
        &mut self,
        limit: usize,
        deadline: std::time::Instant,
    ) -> Result<PendingWakeBatch, SqliteError> {
        let limit = limit.min(REPLAY_TRANSACTION_MAX_ROWS);
        let page = select_replay_job_page(self.db.sqlite_conn(), limit, deadline)?;
        if page.ids.is_empty() {
            return Ok(PendingWakeBatch {
                had_job: false,
                scanned: 0,
                failed: 0,
            });
        }
        let replay_deadline = maintenance_deadline_for_page(deadline, page.completion_budget);
        let claim_timeout = remaining_maintenance_time(replay_deadline)?;
        let claim_ttl = if page.completion_budget {
            REPLAY_COMPLETION_CLAIM_TTL
        } else {
            REPLAY_CLAIM_TTL
        };
        let claim = self.db.with_immediate_transaction_timeout(
            "mesh_claim_replay_queue",
            claim_timeout,
            || claim_replay_jobs(self.db.sqlite_conn(), &page.ids, claim_ttl, replay_deadline),
        )?;
        if claim.jobs.is_empty() {
            return Ok(PendingWakeBatch {
                had_job: false,
                scanned: 0,
                failed: 0,
            });
        }
        let claimed_ids = claim.jobs.iter().map(|job| job.id).collect::<Vec<_>>();
        let outcome = self.process_replay_jobs(
            claim.jobs,
            claim.claimed_until,
            replay_deadline,
            page.completion_budget,
        );
        let release_needed = match &outcome {
            Ok(_) => {
                claimed_replay_jobs_remain(self.db.sqlite_conn(), &claimed_ids, claim.claimed_until)
            }
            Err(_) => Ok(true),
        };
        let release = match release_needed {
            Ok(false) => Ok(0),
            Ok(true) => self.db.with_immediate_transaction_timeout(
                "mesh_release_unfinished_replay_claims",
                REPLAY_RELEASE_BUDGET,
                || {
                    release_claimed_replay_jobs(
                        self.db.sqlite_conn(),
                        &claimed_ids,
                        claim.claimed_until,
                        page.completion_budget,
                    )
                },
            ),
            Err(error) => Err(error),
        };
        match (outcome, release) {
            (Ok(batch), Ok(_)) => Ok(batch),
            (Ok(_), Err(error)) => Err(error),
            (Err(error), Ok(_)) => Err(error),
            (Err(error), Err(release_error)) => {
                tracing::warn!(%release_error, "Failed to release replay claims after a replay error");
                Err(error)
            }
        }
    }

    fn process_replay_jobs(
        &mut self,
        jobs: Vec<ReplayJob>,
        claimed_until: i64,
        deadline: std::time::Instant,
        completion_budget: bool,
    ) -> Result<PendingWakeBatch, SqliteError> {
        let mut decoded = Vec::with_capacity(jobs.len());
        for job in jobs {
            let parsed = SignedOp::from_bytes(&job.envelope)
                .map_err(|error| format!("decode signed envelope: {error}"))
                .and_then(|signed| {
                    if signed.id.as_bytes().as_slice() != job.op_id.as_slice() {
                        return Err(format!(
                            "envelope id {} does not match queued id {}",
                            hex::encode(signed.id.as_bytes()),
                            hex::encode(&job.op_id)
                        ));
                    }
                    let row = ProxyDbOp::decode(&signed.body.payload)
                        .map_err(|error| format!("decode proxydb payload: {error}"))?;
                    Ok((signed, row))
                });
            decoded.push((job, parsed));
        }

        // Loading and decoding a single large envelope happens outside the
        // writer transaction. On a saturated machine that CPU work can spend
        // the page's original wall-clock allowance without touching SQLite.
        // Give the isolated projection its own bounded writer quantum so the
        // same envelope cannot be claimed, decoded, and yielded forever.
        let deadline = maintenance_deadline_for_page(deadline, completion_budget);

        // A page can freely mix upserts, deletes, and malformed envelopes.
        // Upserts need FK suspension while deletes must retain cascades, so
        // process contiguous mutation runs in separate bounded transactions.
        // Invalid rows may join either run and are quarantined atomically in
        // main. The caller immediately releases every row that still carries
        // this pass's claim token, so a budget exit cannot hide an old suffix
        // behind newly queued work.
        let mut thread_updates = Vec::new();
        let mut scanned = 0;
        let mut failed = 0;
        let mut start = 0;
        while start < decoded.len() {
            if remaining_maintenance_time(deadline).is_err() {
                break;
            }
            let starts_with_close =
                decoded[start].1.as_ref().ok().is_some_and(|(_, row)| {
                    super::close_gate::is_potential_conversation_close(row)
                });
            let kind = decoded[start..].iter().find_map(|(_, parsed)| {
                parsed.as_ref().ok().map(|(_, row)| match &row.mutation {
                    Mutation::Upsert { .. } => ReplayMutationKind::Upsert,
                    Mutation::Delete => ReplayMutationKind::Delete,
                })
            });
            let end = if starts_with_close {
                start + 1
            } else {
                let mut end = start;
                while end < decoded.len() && end - start < REPLAY_TRANSACTION_MAX_ROWS {
                    if decoded[end].1.as_ref().ok().is_some_and(|(_, row)| {
                        super::close_gate::is_potential_conversation_close(row)
                    }) {
                        break;
                    }
                    let row_kind =
                        decoded[end]
                            .1
                            .as_ref()
                            .ok()
                            .map(|(_, row)| match &row.mutation {
                                Mutation::Upsert { .. } => ReplayMutationKind::Upsert,
                                Mutation::Delete => ReplayMutationKind::Delete,
                            });
                    if row_kind.is_some() && kind.is_some() && row_kind != kind {
                        break;
                    }
                    end += 1;
                }
                end
            };
            let run = &decoded[start..end];
            let prepared_close = if starts_with_close {
                let (job, Ok((signed, row))) = &run[0] else {
                    unreachable!("starts_with_close checked Ok");
                };
                match super::close_gate::prepare_replay_close(
                    &self.db,
                    job,
                    claimed_until,
                    signed,
                    row,
                    self.transaction_budget,
                )? {
                    super::close_gate::ReplayCloseDecision::Proceed(prepared) => prepared,
                    super::close_gate::ReplayCloseDecision::Deferred(deferred) => {
                        scanned += usize::from(deferred);
                        start = end;
                        continue;
                    }
                }
            } else {
                None
            };
            let fk = if kind == Some(ReplayMutationKind::Upsert) {
                FkSuspendGuard::for_mutation(
                    self.db.sqlite_conn(),
                    &Mutation::Upsert { columns: vec![] },
                )?
            } else if starts_with_close {
                let (_, Ok((signed, row))) = &run[0] else {
                    unreachable!("starts_with_close checked Ok");
                };
                crate::mesh_sync::conversation_image::fk_guard(
                    self.db.sqlite_conn(),
                    row,
                    signed.order_key(),
                )?
            } else {
                None
            };
            let run_deadline = if prepared_close.is_some() {
                deadline.max(std::time::Instant::now() + self.transaction_budget)
            } else {
                deadline
            };
            let timeout = remaining_maintenance_time(run_deadline)?;
            let commit_reserve = (timeout / 4)
                .max(REPLAY_MIN_COMMIT_RESERVE)
                .min(REPLAY_MAX_COMMIT_RESERVE)
                .min(timeout);
            let work_deadline = run_deadline
                .checked_sub(commit_reserve)
                .unwrap_or(run_deadline);
            let mut run_scanned = 0;
            let mut run_failed = 0;
            let mut post_commit = Vec::new();
            let mut run_updates = Vec::new();
            let mut close_applied = false;
            let mut run_retirements = Vec::new();
            let result = self.db.with_immediate_transaction_timeout(
                "mesh_drain_replay_queue",
                timeout,
                || {
                    for (job, parsed) in run {
                        if std::time::Instant::now() >= work_deadline {
                            break;
                        }
                        if !replay_job_claim_is_current(self.db.sqlite_conn(), job, claimed_until)?
                        {
                            continue;
                        }
                        let (signed, row) = match parsed {
                            Ok(parsed) => parsed,
                            Err(error) => {
                                if quarantine_replay_job(
                                    self.db.sqlite_conn(),
                                    job,
                                    claimed_until,
                                    error,
                                )? {
                                    run_scanned += 1;
                                    run_failed += 1;
                                }
                                continue;
                            }
                        };
                        self.db
                            .sqlite_conn()
                            .execute_batch("SAVEPOINT mesh_replay_row")?;
                        match replay_projection_in_txn(&self.db, signed, row, job.origin) {
                            Ok(ReplayProjection::Projected {
                                applied,
                                materialized,
                            }) => {
                                let retirement_attempts = mark_replay_projection_for_retirement(
                                    self.db.sqlite_conn(),
                                    job,
                                    claimed_until,
                                )?;
                                self.db
                                    .sqlite_conn()
                                    .execute_batch("RELEASE mesh_replay_row")?;
                                // Do not retire the self-contained main receipt
                                // in the transaction that may have restored its
                                // envelope to the attached oplog WAL. A torn
                                // commit could otherwise keep the main deletion
                                // while losing both the oplog append and the
                                // only remaining copy of the envelope.
                                run_retirements.push(ReplayRetirement {
                                    replay_id: job.id,
                                    op_id: job.op_id.clone(),
                                    envelope: job.envelope.clone(),
                                    attempts: retirement_attempts,
                                    claimed_until,
                                });
                                if applied {
                                    if prepared_close.is_some() {
                                        close_applied = true;
                                    }
                                    if let Some(conversation_id) =
                                        thread_conversation_id(&materialized)
                                    {
                                        run_updates.push(conversation_id);
                                    }
                                    if super::row::needs_post_commit(&materialized) {
                                        post_commit.push(materialized);
                                    }
                                }
                                run_scanned += 1;
                            }
                            Ok(ReplayProjection::Refused) => {
                                drop_refused_replay_job(self.db.sqlite_conn(), job, claimed_until)?;
                                self.db
                                    .sqlite_conn()
                                    .execute_batch("RELEASE mesh_replay_row")?;
                                run_scanned += 1;
                            }
                            Ok(ReplayProjection::Waiting) => {
                                self.db
                                    .sqlite_conn()
                                    .execute_batch("RELEASE mesh_replay_row")?;
                                let shift = job.attempts.clamp(0, 9) as u32;
                                let delay =
                                    std::time::Duration::from_secs((60u64 << shift).min(6 * 3600));
                                if defer_replay_job(
                                    self.db.sqlite_conn(),
                                    job,
                                    claimed_until,
                                    delay,
                                    "waiting for another dependency",
                                )? {
                                    run_scanned += 1;
                                }
                            }
                            Err(error)
                                if error.is_operation_interrupted()
                                    || error.is_transient_database_contention() =>
                            {
                                return Err(error);
                            }
                            Err(error) => {
                                self.db.sqlite_conn().execute_batch(
                                    "ROLLBACK TO mesh_replay_row; RELEASE mesh_replay_row",
                                )?;
                                if quarantine_replay_job(
                                    self.db.sqlite_conn(),
                                    job,
                                    claimed_until,
                                    &error.to_string(),
                                )? {
                                    run_scanned += 1;
                                    run_failed += 1;
                                }
                            }
                        }
                    }
                    Ok(())
                },
            );
            drop(fk);
            match result {
                Ok(()) => {
                    if let Some(prepared) = &prepared_close
                        && close_applied
                    {
                        self.db.release_conversation_close(prepared);
                    }
                    for op in post_commit {
                        self.db.after_row_committed(&op);
                    }
                    let force_retirement_yield =
                        REPLAY_RETIREMENT_YIELD.with(|configured| configured.replace(false));
                    // The projection transaction above has returned from a
                    // successful COMMIT. This second transaction writes only
                    // main: oplog.db is read as already-durable evidence. A
                    // crash before this point leaves the receipt; a crash after
                    // it cannot undo the earlier oplog commit.
                    let retirement_completed = if run_retirements.is_empty() {
                        true
                    } else if force_retirement_yield {
                        false
                    } else if let Ok(timeout) = remaining_maintenance_time(run_deadline) {
                        match self.db.with_immediate_transaction_timeout(
                            "mesh_retire_replayed_rows",
                            timeout.min(REPLAY_RELEASE_BUDGET),
                            || retire_replayed_jobs(self.db.sqlite_conn(), &run_retirements),
                        ) {
                            Ok(()) => true,
                            Err(error)
                                if error.is_operation_interrupted()
                                    || error.is_transient_database_contention()
                                    || std::time::Instant::now() >= run_deadline =>
                            {
                                false
                            }
                            Err(error) => return Err(error),
                        }
                    } else {
                        false
                    };
                    scanned += run_scanned;
                    failed += run_failed;
                    thread_updates.append(&mut run_updates);
                    if !retirement_completed || run_scanned < run.len() {
                        break;
                    }
                    start = end;
                }
                Err(error)
                    if error.is_operation_interrupted()
                        || (error.is_transient_database_contention()
                            && std::time::Instant::now() >= deadline) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        thread_updates.sort();
        thread_updates.dedup();
        for conversation_id in thread_updates {
            self.db.notify_thread_updated(&conversation_id);
        }
        Ok(PendingWakeBatch {
            had_job: scanned > 0,
            scanned,
            failed,
        })
    }

    pub fn drain_replay_queue_batch_for_test(
        &mut self,
        limit: usize,
        page_budget: std::time::Duration,
    ) -> Result<PendingWakeBatch, SqliteError> {
        self.drain_replay_queue_batch(limit, std::time::Instant::now() + page_budget)
    }
}

pub(super) fn select_replay_job_page(
    conn: &rusqlite::Connection,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<ByteBoundedIdPage, SqliteError> {
    remaining_maintenance_time(deadline)?;
    let now = unix_millis();
    let rows = conn
        .prepare_cached(
            "SELECT replay_id, length(envelope), attempts
             FROM external_row_replay_queue AS replay
                  INDEXED BY idx_external_row_replay_pending
             WHERE replay.state = 'pending' AND replay.retry_at <= ?1
             ORDER BY replay.retry_at, replay.replay_id
             LIMIT ?2",
        )
        .and_then(|mut stmt| {
            stmt.query_map(params![now, limit as i64], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("read external-row replay queue: {error}")))?;
    remaining_maintenance_time(deadline)?;
    let Some(first_slow) = rows.iter().position(|(_, _, attempts)| *attempts > 0) else {
        return Ok(byte_bounded_id_page(
            rows.into_iter().map(|(id, bytes, _)| (id, bytes)).collect(),
        ));
    };
    if first_slow == 0 {
        return Ok(ByteBoundedIdPage {
            ids: vec![rows[0].0],
            completion_budget: true,
        });
    }

    // A previously yielded projection gets a private completion transaction.
    // Keep the normal prefix separate so a slow tail can neither roll it back
    // nor inherit a page-wide long writer hold.
    Ok(byte_bounded_id_page(
        rows.into_iter()
            .take(first_slow)
            .map(|(id, bytes, _)| (id, bytes))
            .collect(),
    ))
}

pub(super) use super::replay_jobs::*;
