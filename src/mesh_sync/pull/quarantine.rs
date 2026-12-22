#[allow(unused_imports)]
use std::collections::HashSet;
use std::sync::Arc;

pub use crate::sqlite::quarantine::{
    FailedOpRecord, MAX_DETERMINISTIC_OP_FAILURES, QuarantineReplayCadence, QuarantineReplayError,
    QuarantineReplayReport, QuarantineWriteReport, encode_quarantined_candidates,
    finish_quarantine_replay, is_deterministic_op_apply_error, new_unattested_signers,
    quarantine_ops, quarantined_rows, record_failed_op,
};
use crate::{DeviceId, DeviceRegistry, SignedOp};
use sha2::{Digest, Sha256};

use super::{
    MESH_APPLY_QUANTUM, acquire_apply_permit, apply_proxydb_remote_with_progress,
    apply_trellis_remote_with_progress, vouch_fence,
};
use crate::mesh_sync::MeshContext;
use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost};
use crate::mesh_sync::op::STORE_ID as PROXYDB_STORE_ID;
use crate::mesh_sync::retention::TRELLIS_STORE_ID;
use crate::mesh_sync::store::NodeRowStore;
use crate::scope::MeshScope;
use crate::sqlite::SqliteError;

pub fn record_deterministic_op_failure<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
>(
    pool: &Arc<P>,
    peer: &DeviceId,
    op: &SignedOp,
    relay_seq: Option<u64>,
    error: &str,
) -> Result<FailedOpRecord, SqliteError> {
    let now = chrono::Utc::now().to_rfc3339();
    pool.with_oplog_transaction("record failed mesh op", |conn| {
        record_failed_op(
            conn,
            peer,
            op,
            relay_seq,
            error,
            &now,
            MAX_DETERMINISTIC_OP_FAILURES,
        )
    })
}

pub fn quarantine_unattested_ops<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
>(
    pool: &Arc<P>,
    peer: &DeviceId,
    skipped: &[&SignedOp],
) -> Result<QuarantineWriteReport, SqliteError> {
    let envelopes = encode_quarantined_candidates(skipped)?;
    let now = chrono::Utc::now().to_rfc3339();
    let db = pool.get()?;
    db.with_immediate_transaction("quarantine unattested mesh ops", || {
        quarantine_ops(db.sqlite_conn(), peer, &envelopes, &now)
    })
}

pub fn log_quarantined_ops(peer: &DeviceId, skipped: &[&SignedOp], report: &QuarantineWriteReport) {
    let new_signers = new_unattested_signers(peer, skipped);
    if new_signers.is_empty() {
        tracing::debug!(
            peer = %peer.to_hex(),
            operations = skipped.len(),
            inserted = report.inserted,
            queued_total = report.total,
            "mesh pull: unattested operations remain quarantined"
        );
    } else {
        tracing::warn!(
            peer = %peer.to_hex(),
            operations = skipped.len(),
            inserted = report.inserted,
            queued_total = report.total,
            signers = ?new_signers,
            "mesh pull: quarantined operations until signer attestations arrive"
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn replay_quarantined_ops_for_peer<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &MeshContext,
    registry: &DeviceRegistry,
    scope: &MeshScope,
    peer: &DeviceId,
    required_vouch: Option<[u8; 33]>,
    globally_trusted_only: bool,
) -> Result<QuarantineReplayReport, SqliteError> {
    let rows = {
        let db = pool.get()?;
        quarantined_rows(
            db.sqlite_conn(),
            peer,
            MESH_APPLY_QUANTUM,
            globally_trusted_only,
        )?
    };
    let mut report = QuarantineReplayReport {
        scanned: rows.len(),
        ..Default::default()
    };
    if rows.is_empty() {
        return Ok(report);
    }

    let scanned = rows
        .iter()
        .map(|row| row.candidate_id.clone())
        .collect::<Vec<_>>();
    let mut errors = Vec::new();
    let mut out_of_scope_ids = Vec::new();
    let mut proxydb_ops = Vec::new();
    let mut trellis_ops = Vec::new();
    let mut keyless: Vec<SignedOp> = Vec::new();
    for row in rows {
        let computed_candidate: [u8; 32] = Sha256::digest(&row.envelope).into();
        if computed_candidate.as_slice() != row.candidate_id.as_slice() {
            errors.push(QuarantineReplayError {
                candidate_id: row.candidate_id,
                message: "quarantined candidate hash does not match envelope".to_string(),
                terminal: true,
            });
            report.retained_with_error += 1;
            continue;
        }
        let op = match SignedOp::from_bytes(&row.envelope) {
            Ok(op) => op,
            Err(error) => {
                errors.push(QuarantineReplayError {
                    candidate_id: row.candidate_id,
                    message: format!("decode quarantined envelope: {error}"),
                    terminal: true,
                });
                report.retained_with_error += 1;
                continue;
            }
        };
        if op.id.as_bytes().as_slice() != row.claimed_op_id.as_slice() {
            errors.push(QuarantineReplayError {
                candidate_id: row.candidate_id,
                message: "quarantined claimed op id does not match envelope".to_string(),
                terminal: true,
            });
            report.retained_with_error += 1;
            continue;
        }
        let Some(verifying) = registry.key_for(&op.body.device) else {
            keyless.push(op);
            continue;
        };
        if let Err(error) = op.verify(verifying) {
            errors.push(QuarantineReplayError {
                candidate_id: row.candidate_id,
                message: format!("signature verification: {error}"),
                terminal: true,
            });
            report.retained_with_error += 1;
            continue;
        }
        if let Err(error) = mesh.clock.update(op.body.hlc, &op.body.device) {
            errors.push(QuarantineReplayError {
                candidate_id: row.candidate_id,
                message: format!("clock admission: {error}"),
                terminal: false,
            });
            report.retained_with_error += 1;
            continue;
        }
        match scope.admits_op(&op).map_err(SqliteError::Other) {
            Ok(false) => {
                out_of_scope_ids.push(row.candidate_id);
                continue;
            }
            Err(error) => {
                errors.push(QuarantineReplayError {
                    candidate_id: row.candidate_id,
                    message: format!("scope admission: {error}"),
                    terminal: false,
                });
                report.retained_with_error += 1;
                continue;
            }
            Ok(true) => {}
        }
        match op.body.store.as_str() {
            PROXYDB_STORE_ID => proxydb_ops.push((row.candidate_id, op)),
            TRELLIS_STORE_ID => trellis_ops.push((row.candidate_id, op)),
            other => {
                errors.push(QuarantineReplayError {
                    candidate_id: row.candidate_id,
                    message: format!("unknown store id {other}"),
                    terminal: true,
                });
                report.retained_with_error += 1;
            }
        }
    }

    let already_applied_ids = if keyless.is_empty() {
        Vec::new()
    } else {
        let refs = keyless.iter().collect::<Vec<_>>();
        let completed = {
            let db = pool.get()?;
            crate::mesh_sync::store::classify_remote_ops(db.sqlite_conn(), &refs)?.completed
        };
        let (done, waiting): (Vec<&SignedOp>, Vec<&SignedOp>) = keyless
            .iter()
            .partition(|op| completed.contains(op.id.as_bytes().as_slice()));
        report.waiting_for_attestation += waiting.len();
        done.iter()
            .map(|op| op.id.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    report.already_applied = already_applied_ids.len();

    let _apply_permit = acquire_apply_permit(pool, mesh, peer).await?;
    vouch_fence(mesh, peer, required_vouch)?;
    let mut applied_ids = already_applied_ids;
    if !proxydb_ops.is_empty() {
        vouch_fence(mesh, peer, required_vouch)?;
        let refs = proxydb_ops.iter().map(|(_, op)| op).collect::<Vec<_>>();
        match NodeRowStore::try_new(pool.get()?)?.apply_remote_batch(&refs) {
            Ok(_) => {
                applied_ids.extend(proxydb_ops.iter().map(|(_, op)| op.id.as_bytes().to_vec()))
            }
            Err(_) => {
                for (candidate_id, op) in &proxydb_ops {
                    vouch_fence(mesh, peer, required_vouch)?;
                    match apply_proxydb_remote_with_progress(pool, mesh, op) {
                        Ok(_) => applied_ids.push(op.id.as_bytes().to_vec()),
                        Err(error) => {
                            errors.push(QuarantineReplayError {
                                candidate_id: candidate_id.clone(),
                                message: error.to_string(),
                                terminal: false,
                            });
                            report.retained_with_error += 1;
                        }
                    }
                }
            }
        }
    }
    if !trellis_ops.is_empty() {
        vouch_fence(mesh, peer, required_vouch)?;
        let refs = trellis_ops.iter().map(|(_, op)| op).collect::<Vec<_>>();
        match graph.apply_trellis_batch(pool, mesh, &refs, false) {
            Ok(_) => {
                applied_ids.extend(trellis_ops.iter().map(|(_, op)| op.id.as_bytes().to_vec()))
            }
            Err(_) => {
                for (candidate_id, op) in &trellis_ops {
                    vouch_fence(mesh, peer, required_vouch)?;
                    match apply_trellis_remote_with_progress(pool, graph, mesh, op) {
                        Ok(_) => applied_ids.push(op.id.as_bytes().to_vec()),
                        Err(error) => {
                            errors.push(QuarantineReplayError {
                                candidate_id: candidate_id.clone(),
                                message: error.to_string(),
                                terminal: false,
                            });
                            report.retained_with_error += 1;
                        }
                    }
                }
            }
        }
    }
    let applied_set = applied_ids.iter().cloned().collect::<HashSet<_>>();
    let verified_applied = proxydb_ops
        .iter()
        .chain(trellis_ops.iter())
        .filter(|(_, op)| applied_set.contains(op.id.as_bytes().as_slice()))
        .map(|(_, op)| op)
        .collect::<Vec<_>>();
    if !verified_applied.is_empty() {
        crate::mesh_sync::store::record_verified_remote_ops_conn(&verified_applied, |f| {
            pool.with_oplog_transaction("verified_quarantine", f)
        })?;
    }
    applied_ids.sort();
    applied_ids.dedup();
    out_of_scope_ids.sort();
    out_of_scope_ids.dedup();
    report.applied = applied_ids.len();
    report.retained_out_of_scope = out_of_scope_ids.len();
    let db = pool.get()?;
    db.with_immediate_transaction("finish quarantined mesh replay", || {
        finish_quarantine_replay(
            db.sqlite_conn(),
            peer,
            &scanned,
            &applied_ids,
            &out_of_scope_ids,
            &errors,
        )
    })?;
    Ok(report)
}
