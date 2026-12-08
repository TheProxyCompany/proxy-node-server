#[allow(unused_imports)]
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
    FkSuspendGuard, stats_refresh_conversation_id, thread_conversation_id, write_row_if_newer,
};
use super::{
    LIVE_APPLY_WORK_QUANTUM, LegacyPendingBatch, Mutation, NodeRowStore, ORIGIN_REMOTE, ProxyDbOp,
    RowSyncHost, SLOW_REMOTE_REPLAY_ATTEMPT_FLOOR, SLOW_REMOTE_STAGE_BUDGET, SqliteError,
    external_row_ids, oplog, remaining_maintenance_time,
};

impl<H: RowSyncHost> NodeRowStore<H> {
    /// Apply one pulled op: log the verbatim envelope (`origin=0`) and, if it is
    /// the newest write to its row, apply the row image in one transaction.
    pub fn apply_remote(&mut self, op: &SignedOp) -> Result<bool, SqliteError> {
        self.apply_remote_no_drain_with_deadline(op, None)
    }

    /// Admit a verified remote envelope whose business projection cannot fit
    /// the live writer quantum.
    pub fn stage_slow_remote_projection(&mut self, op: &SignedOp) -> Result<bool, SqliteError> {
        if remote_op_is_complete(self.db.sqlite_conn(), &op.id)? {
            return Ok(false);
        }
        let decoded = ProxyDbOp::decode(&op.body.payload)?;
        let envelope_bytes = op
            .to_bytes()
            .map_err(|error| SqliteError::Other(format!("encode slow remote envelope: {error}")))?
            .len();
        let mutation = match &decoded.mutation {
            Mutation::Upsert { .. } => "upsert",
            Mutation::Delete => "delete",
        };
        let table = decoded.table.clone();
        let row_pk = decoded.row_pk();
        let inserted = self.db.with_immediate_transaction_timeout(
            "mesh_stage_slow_remote_projection",
            SLOW_REMOTE_STAGE_BUDGET,
            || {
                let conn = self.db.sqlite_conn();
                if remote_op_is_complete(conn, &op.id)? {
                    return Ok(false);
                }
                let canonical = external_row_ids::canonicalize_remote_op(conn, &decoded)?
                    .map(|item| crate::mesh_sync::natural_keys::resolve(conn, item))
                    .transpose()?;
                let (target_table, target_pk) = canonical
                    .as_ref()
                    .map(|item| (item.table.as_str(), item.row_pk()))
                    .unwrap_or_else(|| (decoded.table.as_str(), row_pk.clone()));
                if !pending_op_exists(conn, &op.id)?
                    && !oplog::contains(conn, &op.id)?
                    && oplog::is_covered_by_pruned_head(
                        conn,
                        crate::mesh_sync::op::STORE_ID,
                        target_table,
                        &target_pk,
                        op.order_key(),
                    )?
                {
                    return Ok(false);
                }
                let inserted = oplog::append(conn, op, &decoded.table, &row_pk, ORIGIN_REMOTE)?;
                queue_pending_op(conn, &op.id, &decoded)?;
                record_projection_pending(
                    conn,
                    op,
                    ORIGIN_REMOTE,
                    SLOW_REMOTE_REPLAY_ATTEMPT_FLOOR,
                )?;
                Ok(inserted)
            },
        )?;
        tracing::warn!(
            op_id = %op.id.to_hex(),
            table,
            mutation,
            payload_bytes = op.body.payload.len(),
            envelope_bytes,
            "Mesh live apply exceeded its writer quantum; deferred the durable projection without blocking later operations"
        );
        Ok(inserted)
    }

    fn apply_remote_no_drain_with_deadline(
        &mut self,
        op: &SignedOp,
        deadline: Option<std::time::Instant>,
    ) -> Result<bool, SqliteError> {
        let transaction_deadline =
            deadline.unwrap_or_else(|| std::time::Instant::now() + self.transaction_budget);
        remaining_maintenance_time(transaction_deadline)?;
        if remote_op_is_complete(self.db.sqlite_conn(), &op.id)? {
            return Ok(false);
        }
        let signed_decoded = ProxyDbOp::decode(&op.body.payload)?;
        let order_key = op.order_key();
        let prepared_close = match super::close_gate::prepare_remote_apply_close(
            &self.db,
            op,
            &signed_decoded,
            order_key,
            transaction_deadline,
        )? {
            super::close_gate::RemoteCloseDecision::Proceed(prepared) => prepared,
            super::close_gate::RemoteCloseDecision::StagedPending(inserted) => return Ok(inserted),
        };
        let fk = FkSuspendGuard::for_mutation(self.db.sqlite_conn(), &signed_decoded.mutation)?;
        let apply = || {
            let result = apply_remote_op_in_txn(&self.db, op, &signed_decoded, order_key, false)?;
            if let Some(materialized) = result.2.as_ref() {
                let mut identities = vec![
                    (signed_decoded.table.clone(), signed_decoded.row_pk()),
                    (materialized.table.clone(), materialized.row_pk()),
                ];
                identities.sort();
                identities.dedup();
                enqueue_pending_wakes(self.db.sqlite_conn(), &identities)?;
            }
            Ok(result)
        };
        let transaction_timeout = remaining_maintenance_time(transaction_deadline)?;
        let (inserted, applied, materialized) = self.db.with_immediate_transaction_timeout(
            "mesh_apply_remote",
            transaction_timeout,
            apply,
        )?;
        drop(fk);
        if applied {
            if let Some(prepared) = &prepared_close {
                self.db.release_conversation_close(prepared);
            }
            if let Some(op) = &materialized {
                self.db.after_row_committed(op);
            }
            if let Some(conversation_id) = materialized.as_ref().and_then(thread_conversation_id) {
                self.db.notify_thread_updated(&conversation_id);
            }
        }
        Ok(inserted)
    }

    /// Apply a run of pulled ops with one time- and count-bounded transaction
    /// per upsert chunk; deletes keep FK cascades and apply one at a time.
    pub fn apply_remote_batch(&mut self, ops: &[&SignedOp]) -> Result<usize, SqliteError> {
        self.apply_remote_batch_with_deadline(ops, None)
    }

    fn apply_remote_batch_with_deadline(
        &mut self,
        ops: &[&SignedOp],
        transaction_deadline: Option<std::time::Instant>,
    ) -> Result<usize, SqliteError> {
        if let Some(deadline) = transaction_deadline {
            remaining_maintenance_time(deadline)?;
        }
        let classified = classify_remote_ops(self.db.sqlite_conn(), ops)?;
        let novel = ops
            .iter()
            .copied()
            .filter(|op| {
                !classified
                    .durable_exact
                    .contains(op.id.as_bytes().as_slice())
            })
            .collect::<Vec<_>>();
        self.apply_preclassified_remote_batch_with_deadline(&novel, transaction_deadline)
    }

    /// Apply envelopes whose completion state was already classified by the
    /// caller. Transport admission uses this after one page-wide indexed probe
    /// so each writer quantum does not repeat the same lookup.
    pub fn apply_preclassified_remote_batch(
        &mut self,
        ops: &[&SignedOp],
    ) -> Result<usize, SqliteError> {
        self.apply_preclassified_remote_batch_with_deadline(ops, None)
    }

    fn apply_preclassified_remote_batch_with_deadline(
        &mut self,
        ops: &[&SignedOp],
        transaction_deadline: Option<std::time::Instant>,
    ) -> Result<usize, SqliteError> {
        const CHUNK: usize = 512;
        if ops.is_empty() {
            return Ok(0);
        }

        let mut decoded = Vec::with_capacity(ops.len());
        for &op in ops {
            if let Some(deadline) = transaction_deadline {
                remaining_maintenance_time(deadline)?;
            }
            decoded.push((op, ProxyDbOp::decode(&op.body.payload)?, op.order_key()));
        }
        let mut inserted_total = 0;
        let mut idx = 0;
        while idx < decoded.len() {
            let is_isolated = !matches!(decoded[idx].1.mutation, Mutation::Upsert { .. })
                || super::close_gate::is_potential_conversation_close(&decoded[idx].1);
            if is_isolated {
                let (op, _, _) = decoded[idx];
                idx += 1;
                if self.apply_remote_no_drain_with_deadline(op, transaction_deadline)? {
                    inserted_total += 1;
                }
                continue;
            }
            let mut end = idx + 1;
            while end < decoded.len()
                && end - idx < CHUNK
                && matches!(decoded[end].1.mutation, Mutation::Upsert { .. })
                && !super::close_gate::is_potential_conversation_close(&decoded[end].1)
            {
                end += 1;
            }
            let run = &decoded[idx..end];
            idx = end;
            let mut sub = 0;
            while sub < run.len() {
                let fk = FkSuspendGuard::for_mutation(self.db.sqlite_conn(), &run[0].1.mutation)?;
                let mut post_commit = Vec::new();
                let mut thread_updates = Vec::new();
                let mut dependency_updates = Vec::new();
                let transaction_deadline = transaction_deadline
                    .unwrap_or_else(|| std::time::Instant::now() + self.transaction_budget);
                let commit_deadline = transaction_deadline
                    .checked_sub(std::time::Duration::from_millis(25))
                    .unwrap_or(transaction_deadline);
                let quantum_deadline = std::time::Instant::now() + LIVE_APPLY_WORK_QUANTUM;
                let work_deadline = commit_deadline.min(quantum_deadline);
                let mut consumed = 0;
                let apply_chunk = || {
                    let mut inserted_in_chunk = 0;
                    for (op, signed_decoded, order_key) in &run[sub..] {
                        let (inserted, applied, materialized) =
                            apply_remote_op_in_txn(&self.db, op, signed_decoded, *order_key, true)?;
                        consumed += 1;
                        if inserted {
                            inserted_in_chunk += 1;
                        }
                        if let Some(materialized) = materialized.as_ref() {
                            dependency_updates
                                .push((signed_decoded.table.clone(), signed_decoded.row_pk()));
                            dependency_updates
                                .push((materialized.table.clone(), materialized.row_pk()));
                        }
                        if applied {
                            if let Some(conversation_id) =
                                materialized.as_ref().and_then(thread_conversation_id)
                            {
                                thread_updates.push(conversation_id);
                            }
                            post_commit.extend(materialized.filter(super::row::needs_post_commit));
                        }
                        if std::time::Instant::now() >= work_deadline {
                            break;
                        }
                    }
                    dependency_updates.sort();
                    dependency_updates.dedup();
                    enqueue_pending_wakes(self.db.sqlite_conn(), &dependency_updates)?;
                    Ok(inserted_in_chunk)
                };
                let transaction_timeout = remaining_maintenance_time(transaction_deadline)?;
                let result = self.db.with_immediate_transaction_timeout(
                    "mesh_apply_remote_batch",
                    transaction_timeout,
                    apply_chunk,
                );
                drop(fk);
                inserted_total += result?;
                for op in post_commit {
                    self.db.after_row_committed(&op);
                }
                sub += consumed;
                thread_updates.dedup();
                for conversation_id in thread_updates {
                    self.db.notify_thread_updated(&conversation_id);
                }
            }
        }
        Ok(inserted_total)
    }

    /// Sweep one bounded page from databases that predate dependency-indexed
    /// pending admission.
    pub fn classify_legacy_pending_batch(
        &mut self,
        after_op_id: Option<&[u8]>,
        limit: usize,
        page_budget: std::time::Duration,
    ) -> Result<LegacyPendingBatch, SqliteError> {
        let deadline = std::time::Instant::now() + page_budget;
        let page = match pending_ops_after(self.db.sqlite_conn(), after_op_id, limit, deadline) {
            Ok(page) => page,
            Err(error) if std::time::Instant::now() >= deadline => {
                tracing::debug!(%error, "Legacy pending page read exhausted its budget");
                return Ok(LegacyPendingBatch {
                    scanned: 0,
                    failed: 0,
                    next_after: after_op_id.map(<[u8]>::to_vec),
                    retry: true,
                });
            }
            Err(error) => return Err(error),
        };
        if page.scanned == 0 {
            return Ok(LegacyPendingBatch {
                scanned: 0,
                failed: 0,
                next_after: after_op_id.map(<[u8]>::to_vec),
                retry: false,
            });
        }

        if remaining_maintenance_time(deadline).is_err() {
            return Ok(LegacyPendingBatch {
                scanned: page.scanned,
                failed: 0,
                next_after: after_op_id.map(<[u8]>::to_vec),
                retry: true,
            });
        }
        let refs = page.ops.iter().collect::<Vec<_>>();
        let mut failed = page.invalid;
        if let Err(batch_error) = self.apply_remote_batch_with_deadline(&refs, Some(deadline)) {
            if batch_error.is_operation_interrupted()
                || batch_error.is_transient_database_contention()
            {
                tracing::debug!(
                    %batch_error,
                    scanned = page.scanned,
                    "Legacy pending batch yielded to a busy writer"
                );
                return Ok(LegacyPendingBatch {
                    scanned: page.scanned,
                    failed: 0,
                    next_after: after_op_id.map(<[u8]>::to_vec),
                    retry: true,
                });
            }
            tracing::warn!(
                %batch_error,
                scanned = page.scanned,
                valid = page.ops.len(),
                "Legacy pending batch failed; isolating individual rows"
            );
            for signed in &page.ops {
                if remaining_maintenance_time(deadline).is_err() {
                    return Ok(LegacyPendingBatch {
                        scanned: page.scanned,
                        failed: 0,
                        next_after: after_op_id.map(<[u8]>::to_vec),
                        retry: true,
                    });
                }
                if let Err(error) = self.apply_remote_no_drain_with_deadline(signed, Some(deadline))
                {
                    if std::time::Instant::now() >= deadline {
                        return Ok(LegacyPendingBatch {
                            scanned: page.scanned,
                            failed: 0,
                            next_after: after_op_id.map(<[u8]>::to_vec),
                            retry: true,
                        });
                    }
                    if error.is_operation_interrupted() || error.is_transient_database_contention()
                    {
                        return Ok(LegacyPendingBatch {
                            scanned: page.scanned,
                            failed: 0,
                            next_after: after_op_id.map(<[u8]>::to_vec),
                            retry: true,
                        });
                    }
                    failed += 1;
                    tracing::error!(
                        op_id = %hex::encode(signed.id.as_bytes()),
                        %error,
                        "Legacy pending row could not be re-admitted"
                    );
                }
            }
        }

        Ok(LegacyPendingBatch {
            scanned: page.scanned,
            failed,
            next_after: page.next_after,
            retry: false,
        })
    }
}

struct PendingPage {
    scanned: usize,
    invalid: usize,
    next_after: Option<Vec<u8>>,
    ops: Vec<SignedOp>,
}

fn pending_ops_after(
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

fn apply_remote_op_in_txn(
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
    let inserted = oplog::append(conn, op, table, &row_pk, ORIGIN_REMOTE)?;

    let Some(materialized) = materialized else {
        if inserted {
            queue_pending_op(conn, &op.id, signed_decoded)?;
        }
        return Ok((inserted, false, None));
    };
    if !inserted && !was_pending {
        return Ok((false, false, Some(materialized)));
    }
    let stats_conversation = stats_refresh_conversation_id(conn, &materialized)?;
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
        write_row_if_newer(db, conn, &materialized, order_key)?
    };
    delete_pending_op(conn, &op.id)?;
    if applied {
        db.on_row_written_in_txn(&materialized, stats_conversation.as_deref())?;
    }
    record_projection_covered(conn, op, ORIGIN_REMOTE)?;
    Ok((inserted, applied, Some(materialized)))
}
