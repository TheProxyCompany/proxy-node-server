#![allow(unused_imports)]
use std::sync::Arc;

use crate::{DeviceId, DeviceRegistry, RelayPage, SignedOp};

use super::super::quarantine::{log_quarantined_ops, quarantine_unattested_ops};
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

use super::{Admission, admit_completed_relayed_ops, admit_relayed_ops};

/// Admit a large transport page in fair writer quanta. Novel operations use
/// [`admit_relayed_ops`] under the shared writer permit; a completed duplicate
/// prefix validates outside the permit and checkpoints in one transport page.
#[allow(clippy::too_many_arguments)]
pub async fn admit_relayed_ops_bounded<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
    F,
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
    mut after_quantum: F,
) -> Result<Admission, SqliteError>
where
    F: FnMut(usize, usize) -> Result<(), SqliteError>,
{
    let mut admitted_total = 0usize;
    let mut claim_safe_total = 0usize;
    let mut claim_open = true;
    let classified = {
        let refs = ops.iter().collect::<Vec<_>>();
        let db = pool.get()?;
        crate::mesh_sync::store::classify_remote_ops(db.sqlite_conn(), &refs)?
    };

    let apply_quantum = if mesh.is_catchup_active() {
        MESH_CATCHUP_APPLY_QUANTUM
    } else {
        MESH_APPLY_QUANTUM
    };
    let mut offset = 0usize;
    while offset < ops.len() {
        let normal_end = (offset + apply_quantum).min(ops.len());
        let normal_candidate = &ops[offset..normal_end];
        let fast_end = (offset + MESH_FAST_FORWARD_QUANTUM).min(ops.len());
        let fast_candidate = &ops[offset..fast_end];
        let completed_prefix = fast_candidate
            .iter()
            .take_while(|op| classified.completed.contains(op.id.as_bytes().as_slice()))
            .count();

        let fast_forward = if completed_prefix >= normal_candidate.len() {
            let fast_candidate = &fast_candidate[..completed_prefix];
            Some((
                fast_candidate,
                admit_completed_relayed_ops(mesh, scope, peer, fast_candidate, required_vouch),
            ))
        } else {
            None
        };

        let (chunk, admission, apply_permit) =
            if let Some((fast_candidate, admission)) = fast_forward {
                let apply_permit = acquire_apply_permit(pool, mesh, peer).await?;
                vouch_fence(mesh, peer, required_vouch)?;
                (fast_candidate, admission, apply_permit)
            } else {
                let chunk = normal_candidate;
                let apply_permit = acquire_apply_permit(pool, mesh, peer).await?;
                vouch_fence(mesh, peer, required_vouch)?;
                let admission = admit_relayed_ops(
                    pool,
                    graph,
                    mesh,
                    registry,
                    scope,
                    peer,
                    chunk,
                    skip_unattested,
                    required_vouch,
                    Some(&classified),
                );
                (chunk, admission, apply_permit)
            };

        admitted_total += admission.admitted;
        if claim_open {
            claim_safe_total += admission.claim_safe;
            if admission.claim_safe < admission.admitted {
                claim_open = false;
            }
        }
        after_quantum(admitted_total, claim_safe_total)?;

        if admission.error.is_some() || admission.admitted < chunk.len() {
            return Ok(Admission {
                admitted: admitted_total,
                claim_safe: claim_safe_total,
                error: admission.error.or_else(|| {
                    Some(SqliteError::Other(
                        "mesh admission stopped before the end of a write quantum".to_string(),
                    ))
                }),
            });
        }
        offset += chunk.len();
        drop(apply_permit);
        if admitted_total < ops.len() {
            tokio::task::yield_now().await;
        }
    }

    Ok(Admission {
        admitted: admitted_total,
        claim_safe: claim_safe_total,
        error: None,
    })
}

/// Apply one authenticated insertion-ordered v2 relay page.
#[allow(clippy::too_many_arguments)]
pub async fn apply_relay_page<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &MeshContext,
    registry: &DeviceRegistry,
    scope: &MeshScope,
    peer: &DeviceId,
    cursor: &mut Option<oplog::RelayCursorState>,
    page: RelayPage,
    required_vouch: Option<[u8; 33]>,
    skip_unattested: bool,
) -> Result<(usize, bool), SqliteError> {
    let _apply_permit = acquire_apply_permit(pool, mesh, peer).await?;
    vouch_fence(mesh, peer, required_vouch)?;

    struct RelayCatchup<'a>(&'a MeshContext);
    impl Drop for RelayCatchup<'_> {
        fn drop(&mut self) {
            self.0.end_catchup();
        }
    }
    let _relay_catchup = (page.entries.len() >= MESH_CATCHUP_RELAY_MIN_OPS).then(|| {
        mesh.begin_catchup();
        RelayCatchup(mesh)
    });

    if page.reset {
        if page.floor > 0 {
            tracing::warn!(
                peer = %peer.to_hex(),
                floor = page.floor,
                "mesh relay: peer compacted past our cursor; resuming from its floor"
            );
        }
        let reset = oplog::RelayCursorState {
            stream_epoch: page.epoch,
            relay_seq: page.floor,
        };
        pool.with_oplog_transaction("mesh relay cursor reset", |conn| {
            oplog::reset_relay_cursor(conn, peer, reset.stream_epoch, reset.relay_seq)
        })?;
        *cursor = Some(reset);
        return Ok((0, true));
    }

    let mut current = match *cursor {
        Some(current) if current.stream_epoch == page.epoch => current,
        Some(_) => {
            return Err(SqliteError::Other(format!(
                "mesh relay peer={} changed stream epoch without a reset",
                peer.to_hex()
            )));
        }
        None => oplog::RelayCursorState {
            stream_epoch: page.epoch,
            relay_seq: 0,
        },
    };
    persist_relay_cursor(pool, peer, current)?;
    *cursor = Some(current);

    let mut seqs = Vec::with_capacity(page.entries.len());
    let mut ops = Vec::with_capacity(page.entries.len());
    let mut last_seq = current.relay_seq;
    for entry in page.entries {
        if entry.seq <= last_seq {
            return Err(SqliteError::Other(format!(
                "mesh relay peer={} returned non-advancing sequence {} at or behind {}",
                peer.to_hex(),
                entry.seq,
                last_seq
            )));
        }
        last_seq = entry.seq;
        seqs.push(entry.seq);
        ops.push(entry.op);
    }
    let Admission {
        admitted,
        error: admit_error,
        ..
    } = admit_relayed_ops(
        pool,
        graph,
        mesh,
        registry,
        scope,
        peer,
        &ops,
        skip_unattested,
        required_vouch,
        None,
    );
    if admitted > 0 {
        current.relay_seq = seqs[admitted - 1];
        *cursor = Some(current);
    }
    let advanced = admitted;
    if let Some(error) = admit_error {
        persist_relay_cursor(pool, peer, current)?;
        return Err(error);
    }

    if current.relay_seq != page.next {
        return Err(SqliteError::Other(format!(
            "mesh relay peer={} page cursor {} did not match applied sequence {}",
            peer.to_hex(),
            page.next,
            current.relay_seq
        )));
    }
    persist_relay_cursor(pool, peer, current)?;
    Ok((advanced, false))
}
