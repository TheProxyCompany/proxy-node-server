#![allow(unused_imports)]
mod bounded;

use std::sync::Arc;

use crate::{DeviceId, DeviceRegistry, RelayPage, SignedOp};

use super::quarantine::{
    MAX_DETERMINISTIC_OP_FAILURES, is_deterministic_op_apply_error, log_quarantined_ops,
    quarantine_unattested_ops, record_deterministic_op_failure,
};
use super::{
    MESH_APPLY_QUANTUM, MESH_FAST_FORWARD_QUANTUM, acquire_apply_permit,
    apply_proxydb_remote_with_progress, apply_trellis_remote_with_progress, persist_relay_cursor,
    vouch_fence,
};
use crate::mesh_sync::MeshContext;
use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost};
use crate::mesh_sync::op::STORE_ID as PROXYDB_STORE_ID;
use crate::mesh_sync::oplog;
use crate::mesh_sync::retention::TRELLIS_STORE_ID;
use crate::mesh_sync::store::NodeRowStore;
use crate::scope::MeshScope;
use crate::sqlite::SqliteError;

pub use bounded::{admit_relayed_ops_bounded, apply_relay_page};

/// Per-op admission verdict inside one run.
#[derive(Clone, Copy, PartialEq)]
enum Admit {
    /// Verified, in scope, durably applied.
    Apply,
    /// Verified but out of this peer's replication scope. The cursor may
    /// advance past it, but an origin claim must not.
    SkipScope,
    /// No current attestation names the signer. Durable in `oplog.db` before
    /// cursor and claim advance.
    SkipUnattested,
    /// Deterministic local decode/apply failure dead-lettered in
    /// `oplog_db.mesh_failed_ops`. The cursor advances past it, while origin
    /// claims stop before it.
    DeadLetter,
}

/// What one call to [`admit_relayed_ops`] established.
pub struct Admission {
    /// Leading ops (input order) durably applied or deliberately skipped.
    pub admitted: usize,
    /// Leading ops before the first scope-skip, capped at `admitted`.
    pub claim_safe: usize,
    pub error: Option<SqliteError>,
}

/// Admit a run of relayed ops with batched apply. Phase 1 checks each op's
/// safety envelope in feed order; Phase 2 partitions the verified prefix per
/// store and applies each partition through chunked batch transactions, falling
/// back to per-op apply in feed order to pin any poison op.
#[allow(clippy::too_many_arguments)]
pub fn admit_relayed_ops<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &MeshContext,
    registry: &DeviceRegistry,
    scope: &MeshScope,
    peer: &DeviceId,
    ops: &[SignedOp],
    skip_unattested: bool,
    required_vouch: Option<[u8; 33]>,
    preclassified: Option<&crate::mesh_sync::store::RemoteOpClassification>,
) -> Admission {
    admit_relayed_ops_with_seqs(
        pool,
        graph,
        mesh,
        registry,
        scope,
        peer,
        ops,
        None,
        skip_unattested,
        required_vouch,
        preclassified,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn admit_relayed_ops_with_seqs<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &MeshContext,
    registry: &DeviceRegistry,
    scope: &MeshScope,
    peer: &DeviceId,
    ops: &[SignedOp],
    relay_seqs: Option<&[u64]>,
    skip_unattested: bool,
    required_vouch: Option<[u8; 33]>,
    preclassified: Option<&crate::mesh_sync::store::RemoteOpClassification>,
) -> Admission {
    let is_preclassified_complete = |op: &SignedOp| {
        preclassified
            .is_some_and(|classified| classified.completed.contains(op.id.as_bytes().as_slice()))
    };

    // Phase 1 -- verified prefix.
    let mut checked: Vec<(&SignedOp, Admit)> = Vec::with_capacity(ops.len());
    let mut check_error = None;
    let mut skipped: Vec<&SignedOp> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        let verifying = registry.key_for(&op.body.device);
        // An exact envelope already applied and verified here is complete even
        // if its signer has since been revoked.
        let complete_without_key = verifying.is_none() && is_preclassified_complete(op);
        if let Some(verifying) = verifying {
            if let Err(error) = op.verify(verifying) {
                check_error = Some(SqliteError::Other(format!(
                    "mesh pull peer={} rejected op={} from device={}: {error}",
                    peer.to_hex(),
                    op.id.to_hex(),
                    op.body.device.to_hex()
                )));
                break;
            }
        } else if !complete_without_key {
            if skip_unattested {
                skipped.push(op);
                checked.push((op, Admit::SkipUnattested));
                continue;
            }
            check_error = Some(SqliteError::Other(format!(
                "mesh pull peer={} blocked by unknown signing device {}",
                peer.to_hex(),
                op.body.device.to_hex()
            )));
            break;
        }
        if let Err(error) = mesh.clock.update(op.body.hlc, &op.body.device) {
            check_error = Some(SqliteError::Other(format!(
                "mesh pull peer={} rejected clock for op={} device={}: {error}",
                peer.to_hex(),
                op.id.to_hex(),
                op.body.device.to_hex()
            )));
            break;
        }
        let in_scope = match scope.admits_op(op).map_err(SqliteError::Other) {
            Ok(in_scope) => in_scope,
            Err(error) => {
                let relay_seq = relay_seqs.and_then(|seqs| seqs.get(idx).copied());
                let formatted = format!(
                    "mesh apply peer={} op_id={} store={}: {error}",
                    peer.to_hex(),
                    op.id.to_hex(),
                    op.body.store.as_str()
                );
                if is_deterministic_op_apply_error(&error) {
                    match record_deterministic_op_failure(pool, peer, op, relay_seq, &formatted) {
                        Ok(record) if record.quarantined => {
                            tracing::error!(
                                peer = %peer.to_hex(),
                                op_id = %op.id.to_hex(),
                                ?relay_seq,
                                store = op.body.store.as_str(),
                                attempts = record.attempts,
                                %error,
                                "mesh pull: dead-lettered poisoned op in mesh_failed_ops; advancing cursor past op"
                            );
                            checked.push((op, Admit::DeadLetter));
                            continue;
                        }
                        Ok(record) => {
                            tracing::warn!(
                                peer = %peer.to_hex(),
                                op_id = %op.id.to_hex(),
                                ?relay_seq,
                                store = op.body.store.as_str(),
                                attempts = record.attempts,
                                max_attempts = MAX_DETERMINISTIC_OP_FAILURES,
                                %error,
                                "mesh pull: deterministic op decode error; retrying before dead-letter quarantine"
                            );
                        }
                        Err(record_err) => {
                            tracing::warn!(
                                peer = %peer.to_hex(),
                                op_id = %op.id.to_hex(),
                                %record_err,
                                "mesh pull: failed to record deterministic op error in mesh_failed_ops"
                            );
                        }
                    }
                }
                check_error = Some(SqliteError::Other(formatted));
                break;
            }
        };
        if in_scope && !matches!(op.body.store.as_str(), PROXYDB_STORE_ID | TRELLIS_STORE_ID) {
            check_error = Some(SqliteError::Other(format!(
                "mesh pull peer={} blocked by unknown store id {}",
                peer.to_hex(),
                op.body.store.as_str()
            )));
            break;
        }
        checked.push((
            op,
            if in_scope {
                Admit::Apply
            } else {
                Admit::SkipScope
            },
        ));
    }
    if !skipped.is_empty() {
        match quarantine_unattested_ops(pool, peer, &skipped) {
            Ok(report) => log_quarantined_ops(peer, &skipped, &report),
            Err(error) => {
                let first_unqueued = checked
                    .iter()
                    .position(|(_, admit)| *admit == Admit::SkipUnattested)
                    .unwrap_or(checked.len());
                checked.truncate(first_unqueued);
                check_error = Some(SqliteError::Other(format!(
                    "mesh pull peer={} could not quarantine unattested operations: {error}",
                    peer.to_hex()
                )));
            }
        }
    }
    let claim_safe = |admitted: usize, first_dead_letter: Option<usize>| {
        checked
            .iter()
            .position(|(_, admit)| matches!(admit, Admit::SkipScope | Admit::DeadLetter))
            .unwrap_or(checked.len())
            .min(first_dead_letter.unwrap_or(admitted))
            .min(admitted)
    };
    let is_preclassified_durable = |op: &SignedOp| {
        preclassified.is_some_and(|classified| {
            classified
                .durable_exact
                .contains(op.id.as_bytes().as_slice())
        })
    };

    // Phase 2 -- batch-apply the verified prefix per store.
    let proxydb_part: Vec<&SignedOp> = checked
        .iter()
        .filter(|(op, admit)| {
            *admit == Admit::Apply
                && op.body.store.as_str() == PROXYDB_STORE_ID
                && !is_preclassified_durable(op)
        })
        .map(|(op, _)| *op)
        .collect();
    let trellis_part: Vec<&SignedOp> = checked
        .iter()
        .filter(|(op, admit)| {
            *admit == Admit::Apply
                && op.body.store.as_str() == TRELLIS_STORE_ID
                && !is_preclassified_durable(op)
        })
        .map(|(op, _)| *op)
        .collect();
    let verified_part: Vec<&SignedOp> = checked
        .iter()
        .filter(|(op, admit)| *admit == Admit::Apply && !is_preclassified_complete(op))
        .map(|(op, _)| *op)
        .collect();
    let batchable = proxydb_part.len() + trellis_part.len();
    if batchable > 1 || (preclassified.is_some() && !verified_part.is_empty()) {
        let batch = (|| -> Result<(), SqliteError> {
            vouch_fence(mesh, peer, required_vouch)?;
            if !proxydb_part.is_empty() {
                let mut store = NodeRowStore::try_new(pool.get()?)?;
                if preclassified.is_some() {
                    store.apply_preclassified_remote_batch(&proxydb_part)?;
                } else {
                    store.apply_remote_batch(&proxydb_part)?;
                }
            }
            if !trellis_part.is_empty() {
                graph.apply_trellis_batch(pool, mesh, &trellis_part, preclassified.is_some())?;
            }
            crate::mesh_sync::store::record_verified_remote_ops_conn(&verified_part, |f| {
                pool.with_oplog_transaction("verified_ops", f)
            })?;
            Ok(())
        })();
        match batch {
            Ok(()) => {
                return Admission {
                    admitted: checked.len(),
                    claim_safe: claim_safe(checked.len(), None),
                    error: check_error,
                };
            }
            Err(error) => {
                tracing::debug!(
                    peer = %peer.to_hex(),
                    %error,
                    "mesh pull: batch apply failed; retrying per-op to pin the failure"
                );
            }
        }
    }

    // Per-op fallback: idempotent, feed order, stops at the first non-dead-lettered failing op.
    let mut admitted = 0usize;
    let mut first_dead_letter: Option<usize> = None;
    for (idx, (op, admit)) in checked.iter().enumerate() {
        if *admit != Admit::Apply || is_preclassified_complete(op) {
            admitted += 1;
            continue;
        }
        if !is_preclassified_durable(op) {
            if let Err(error) = vouch_fence(mesh, peer, required_vouch) {
                return Admission {
                    admitted,
                    claim_safe: claim_safe(admitted, first_dead_letter),
                    error: Some(SqliteError::Other(format!(
                        "mesh apply peer={} op_id={} store={}: {error}",
                        peer.to_hex(),
                        op.id.to_hex(),
                        op.body.store.as_str()
                    ))),
                };
            }
            let apply_result = match op.body.store.as_str() {
                PROXYDB_STORE_ID => apply_proxydb_remote_with_progress(pool, mesh, op),
                _ => apply_trellis_remote_with_progress(pool, graph, mesh, op),
            };
            if let Err(error) = apply_result {
                let relay_seq = relay_seqs.and_then(|seqs| seqs.get(idx).copied());
                let formatted = format!(
                    "mesh apply peer={} op_id={} store={}: {error}",
                    peer.to_hex(),
                    op.id.to_hex(),
                    op.body.store.as_str()
                );
                if is_deterministic_op_apply_error(&error) {
                    match record_deterministic_op_failure(pool, peer, op, relay_seq, &formatted) {
                        Ok(record) if record.quarantined => {
                            tracing::error!(
                                peer = %peer.to_hex(),
                                op_id = %op.id.to_hex(),
                                ?relay_seq,
                                store = op.body.store.as_str(),
                                attempts = record.attempts,
                                %error,
                                "mesh pull: dead-lettered poisoned op in mesh_failed_ops; advancing cursor past op"
                            );
                            first_dead_letter.get_or_insert(admitted);
                            admitted += 1;
                            continue;
                        }
                        Ok(record) => {
                            tracing::warn!(
                                peer = %peer.to_hex(),
                                op_id = %op.id.to_hex(),
                                ?relay_seq,
                                store = op.body.store.as_str(),
                                attempts = record.attempts,
                                max_attempts = MAX_DETERMINISTIC_OP_FAILURES,
                                %error,
                                "mesh pull: deterministic op apply error; retrying before dead-letter quarantine"
                            );
                        }
                        Err(record_err) => {
                            tracing::warn!(
                                peer = %peer.to_hex(),
                                op_id = %op.id.to_hex(),
                                %record_err,
                                "mesh pull: failed to record deterministic op error in mesh_failed_ops"
                            );
                        }
                    }
                }
                return Admission {
                    admitted,
                    claim_safe: claim_safe(admitted, first_dead_letter),
                    error: Some(SqliteError::Other(formatted)),
                };
            }
        }
        let marker = crate::mesh_sync::store::record_verified_remote_ops_conn(&[*op], |f| {
            pool.with_oplog_transaction("verified_op", f)
        });
        if let Err(error) = marker {
            return Admission {
                admitted,
                claim_safe: claim_safe(admitted, first_dead_letter),
                error: Some(SqliteError::Other(format!(
                    "mesh verify ledger peer={} op_id={}: {error}",
                    peer.to_hex(),
                    op.id.to_hex()
                ))),
            };
        }
        admitted += 1;
    }
    Admission {
        admitted,
        claim_safe: claim_safe(admitted, first_dead_letter),
        error: check_error,
    }
}

/// Validate a relay run whose exact signed envelopes are already durable and
/// verified, skipping redundant P-256 verification while preserving clock,
/// store, scope, and vouch checks.
pub(super) fn admit_completed_relayed_ops(
    mesh: &MeshContext,
    scope: &MeshScope,
    peer: &DeviceId,
    ops: &[SignedOp],
    required_vouch: Option<[u8; 33]>,
) -> Admission {
    let mut admitted = 0usize;
    let mut claim_safe = 0usize;
    let mut claim_open = true;
    let mut check_error = None;

    for op in ops {
        if let Err(error) = mesh.clock.update(op.body.hlc, &op.body.device) {
            check_error = Some(SqliteError::Other(format!(
                "mesh pull peer={} rejected clock for op={} device={}: {error}",
                peer.to_hex(),
                op.id.to_hex(),
                op.body.device.to_hex()
            )));
            break;
        }
        let in_scope = match scope.admits_op(op).map_err(SqliteError::Other) {
            Ok(in_scope) => in_scope,
            Err(error) => {
                check_error = Some(SqliteError::Other(format!(
                    "mesh apply peer={} op_id={} store={}: {error}",
                    peer.to_hex(),
                    op.id.to_hex(),
                    op.body.store.as_str()
                )));
                break;
            }
        };
        if in_scope && !matches!(op.body.store.as_str(), PROXYDB_STORE_ID | TRELLIS_STORE_ID) {
            check_error = Some(SqliteError::Other(format!(
                "mesh pull peer={} blocked by unknown store id {}",
                peer.to_hex(),
                op.body.store.as_str()
            )));
            break;
        }
        admitted += 1;
        if claim_open {
            if in_scope {
                claim_safe += 1;
            } else {
                claim_open = false;
            }
        }
    }

    if let Err(error) = vouch_fence(mesh, peer, required_vouch) {
        return Admission {
            admitted: 0,
            claim_safe: 0,
            error: Some(error),
        };
    }
    Admission {
        admitted,
        claim_safe,
        error: check_error,
    }
}
