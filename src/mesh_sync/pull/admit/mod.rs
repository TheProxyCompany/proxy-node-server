#![allow(unused_imports)]
mod bounded;

use std::sync::Arc;

use crate::{DeviceId, DeviceRegistry, RelayPage, SignedOp};

use super::quarantine::{log_quarantined_ops, quarantine_unattested_ops};
use super::{
    MESH_APPLY_QUANTUM, MESH_CATCHUP_APPLY_QUANTUM, MESH_CATCHUP_RELAY_MIN_OPS,
    MESH_FAST_FORWARD_QUANTUM, acquire_apply_permit, apply_proxydb_remote_with_progress,
    apply_trellis_remote_with_progress, persist_relay_cursor, vouch_fence,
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
    let is_preclassified_complete = |op: &SignedOp| {
        preclassified
            .is_some_and(|classified| classified.completed.contains(op.id.as_bytes().as_slice()))
    };

    // Phase 1 -- verified prefix.
    let mut checked: Vec<(&SignedOp, Admit)> = Vec::with_capacity(ops.len());
    let mut check_error = None;
    let mut skipped: Vec<&SignedOp> = Vec::new();
    for op in ops {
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
    let claim_safe = |admitted: usize| {
        checked
            .iter()
            .position(|(_, admit)| *admit == Admit::SkipScope)
            .unwrap_or(checked.len())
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
                store.set_catchup_batching(mesh.is_catchup_active());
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
                    claim_safe: claim_safe(checked.len()),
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

    // Per-op fallback: idempotent, feed order, stops at the first failing op.
    let mut admitted = 0usize;
    for (op, admit) in &checked {
        if *admit != Admit::Apply || is_preclassified_complete(op) {
            admitted += 1;
            continue;
        }
        if !is_preclassified_durable(op) {
            let apply_result = (|| -> Result<bool, SqliteError> {
                vouch_fence(mesh, peer, required_vouch)?;
                match op.body.store.as_str() {
                    PROXYDB_STORE_ID => apply_proxydb_remote_with_progress(pool, mesh, op),
                    _ => apply_trellis_remote_with_progress(pool, graph, mesh, op),
                }
            })();
            if let Err(error) = apply_result {
                return Admission {
                    admitted,
                    claim_safe: claim_safe(admitted),
                    error: Some(SqliteError::Other(format!(
                        "mesh apply peer={} op_id={} store={}: {error}",
                        peer.to_hex(),
                        op.id.to_hex(),
                        op.body.store.as_str()
                    ))),
                };
            }
        }
        let marker = crate::mesh_sync::store::record_verified_remote_ops_conn(&[*op], |f| {
            pool.with_oplog_transaction("verified_op", f)
        });
        if let Err(error) = marker {
            return Admission {
                admitted,
                claim_safe: claim_safe(admitted),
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
        claim_safe: claim_safe(admitted),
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
