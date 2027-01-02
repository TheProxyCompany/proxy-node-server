#![allow(unused_imports)]
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(test)]
pub(in crate::mesh_sync::pull) use crate::net::preview_head_window;
pub(in crate::mesh_sync::pull) use crate::net::{
    MeshPullSocket, PullAdmission, PullOutcome, drain_pull_pages, sweep_store, unix_ms,
};
use crate::{
    CoverageVector, DeviceId, DeviceIdentity, DeviceRegistry, Hlc, HttpPullSource, OrderKey,
    PullPage, RelayCursor, SignedOp, WATCH_DEFAULT_WAIT, WATCH_EMPTY_BACKOFF,
};

use super::super::admit::{Admission, admit_relayed_ops_bounded, apply_relay_page};
use super::super::{
    MESH_AUDIT_ENV, TRELLIS_SWEEP_INTERVAL, WATCH_REPROBE_INTERVAL, acquire_apply_permit,
    persist_relay_cursor, vouch_fence,
};
use super::pull_peer_once;
use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost};
use crate::mesh_sync::retention::TRELLIS_STORE_ID;
use crate::mesh_sync::{MeshContext, coverage, oplog};
use crate::scope::MeshScope;
use crate::sqlite::SqliteError;

pub(in crate::mesh_sync::pull) fn to_pns_cursor(cursor: oplog::RelayCursorState) -> RelayCursor {
    RelayCursor {
        epoch: cursor.stream_epoch,
        after: cursor.relay_seq,
    }
}

pub(in crate::mesh_sync::pull) fn to_gc_cursor(cursor: RelayCursor) -> oplog::RelayCursorState {
    oplog::RelayCursorState {
        stream_epoch: cursor.epoch,
        relay_seq: cursor.after,
    }
}

pub(in crate::mesh_sync::pull) struct ClientSocket<
    'a,
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
> {
    pub(in crate::mesh_sync::pull) pool: &'a Arc<P>,
    pub(in crate::mesh_sync::pull) graph: &'a G,
    pub(in crate::mesh_sync::pull) mesh: &'a MeshContext,
    pub(in crate::mesh_sync::pull) registry: &'a DeviceRegistry,
    pub(in crate::mesh_sync::pull) scope: &'a MeshScope,
    pub(in crate::mesh_sync::pull) required_vouch: Option<[u8; 33]>,
}

impl<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
> MeshPullSocket for ClientSocket<'_, P, G>
{
    type Error = SqliteError;

    fn protocol_error(message: impl Into<String>) -> Self::Error {
        SqliteError::Other(message.into())
    }

    fn invalid_argument(message: impl Into<String>) -> Self::Error {
        SqliteError::Other(message.into())
    }

    fn local_identity(&self) -> &DeviceIdentity {
        self.mesh.identity.identity()
    }

    fn next_hlc(&self) -> Hlc {
        self.mesh.clock.now()
    }

    fn local_coverage(&self) -> Result<CoverageVector, SqliteError> {
        let db = self.pool.get()?;
        let cov = coverage::local_coverage(db.sqlite_conn())?;
        Ok(CoverageVector(cov.0))
    }

    fn known_origins(&self) -> Result<Vec<DeviceId>, SqliteError> {
        Ok(self
            .registry
            .entries()
            .into_iter()
            .map(|(origin, _)| origin)
            .collect())
    }

    fn advance_local_coverage(&self, origin: &DeviceId, key: OrderKey) -> Result<(), SqliteError> {
        self.pool
            .with_oplog_transaction("mesh origin coverage", |conn| {
                coverage::advance_local_coverage(conn, origin, key)
            })
    }

    #[allow(clippy::manual_async_fn)]
    fn commit_local_coverage(
        &self,
        peer: &DeviceId,
        origin: &DeviceId,
        key: OrderKey,
    ) -> impl Future<Output = Result<(), SqliteError>> + Send {
        async move {
            let _apply_permit = acquire_apply_permit(self.pool, self.mesh, peer).await?;
            vouch_fence(self.mesh, peer, self.required_vouch)?;
            self.advance_local_coverage(origin, key)
        }
    }

    fn save_relay_cursor(&self, peer: &DeviceId, cursor: RelayCursor) -> Result<(), SqliteError> {
        persist_relay_cursor(&**self.pool, peer, to_gc_cursor(cursor))
    }

    #[allow(clippy::manual_async_fn)]
    fn commit_relay_cursor(
        &self,
        peer: &DeviceId,
        cursor: RelayCursor,
    ) -> impl Future<Output = Result<(), SqliteError>> + Send {
        async move {
            let _apply_permit = acquire_apply_permit(self.pool, self.mesh, peer).await?;
            vouch_fence(self.mesh, peer, self.required_vouch)?;
            self.save_relay_cursor(peer, cursor)
        }
    }

    #[allow(clippy::manual_async_fn)]
    fn commit_pull_reset(
        &self,
        peer: &DeviceId,
        reset: RelayCursor,
    ) -> impl Future<Output = Result<(), SqliteError>> + Send {
        async move {
            let _apply_permit = acquire_apply_permit(self.pool, self.mesh, peer).await?;
            vouch_fence(self.mesh, peer, self.required_vouch)?;
            self.pool
                .with_oplog_transaction("mesh relay cursor reset", |conn| {
                    oplog::reset_relay_cursor(conn, peer, reset.epoch, reset.after)
                })?;
            if reset.after > 0 {
                tracing::warn!(
                    peer = %peer.to_hex(),
                    floor = reset.after,
                    "mesh pull: peer compacted past our cursor; resuming from its floor"
                );
            }
            Ok(())
        }
    }

    fn begin_catchup_drain(&self) {
        self.mesh.begin_catchup();
    }

    fn end_catchup_drain(&self) {
        self.mesh.end_catchup();
    }

    fn catchup_drain_active(&self) -> bool {
        self.mesh.is_catchup_active()
    }

    fn on_pull_page_applied(
        &self,
        peer: &DeviceId,
        page: &PullPage,
        pages: u64,
        applied_total: usize,
    ) {
        if let Ok(mut links) = self.mesh.links.lock()
            && let Some(status) = links.get_mut(peer)
        {
            status.last_pull_at = Some(unix_ms());
            status.behind = if page.complete {
                0
            } else {
                page.head_seq.saturating_sub(page.next_relay_seq)
            };
        }
        if pages == 1
            || page.complete
            || !page.keyed.is_empty()
            || !page.backfill.is_empty()
            || pages.is_multiple_of(64)
        {
            tracing::info!(
                peer = %peer.to_hex(),
                pages,
                keyed = page.keyed.len(),
                backfill = page.backfill.len(),
                applied_total,
                next_relay_seq = page.next_relay_seq,
                head_seq = page.head_seq,
                complete = page.complete,
                "mesh pull: page"
            );
        }
    }

    fn admit_ops<F>(
        &self,
        peer: &DeviceId,
        ops: &[SignedOp],
        skip_unattested: bool,
        enforce_vouch: bool,
        after_quantum: F,
    ) -> impl Future<Output = Result<PullAdmission<SqliteError>, SqliteError>> + Send
    where
        F: FnMut(usize, usize) -> Result<(), SqliteError> + Send,
    {
        let required_vouch = if enforce_vouch {
            self.required_vouch
        } else {
            None
        };
        async move {
            let Admission {
                admitted,
                claim_safe,
                error,
            } = admit_relayed_ops_bounded(
                self.pool,
                self.graph,
                self.mesh,
                self.registry,
                self.scope,
                peer,
                ops,
                skip_unattested,
                required_vouch,
                after_quantum,
            )
            .await?;
            Ok(PullAdmission {
                admitted,
                claim_safe,
                error,
            })
        }
    }
}
