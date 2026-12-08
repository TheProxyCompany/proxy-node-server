#[allow(unused_imports)]
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(test)]
pub(super) use crate::net::preview_head_window;
pub(super) use crate::net::{
    MeshPullSocket, PullAdmission, PullOutcome, drain_pull_pages, sweep_store, unix_ms,
};
use crate::{
    CoverageVector, DeviceId, DeviceIdentity, DeviceRegistry, Hlc, HttpPullSource, OrderKey,
    PullPage, RelayCursor, SignedOp, WATCH_DEFAULT_WAIT, WATCH_EMPTY_BACKOFF,
};

use super::admit::{Admission, admit_relayed_ops_bounded, apply_relay_page};
use super::{
    MESH_AUDIT_ENV, TRELLIS_SWEEP_INTERVAL, WATCH_REPROBE_INTERVAL, acquire_apply_permit,
    persist_relay_cursor, pull_peer_once, vouch_fence,
};
use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost};
use crate::mesh_sync::retention::TRELLIS_STORE_ID;
use crate::mesh_sync::{MeshContext, coverage, oplog};
use crate::scope::MeshScope;
use crate::sqlite::SqliteError;

pub(super) fn to_pns_cursor(cursor: oplog::RelayCursorState) -> RelayCursor {
    RelayCursor {
        epoch: cursor.stream_epoch,
        after: cursor.relay_seq,
    }
}

pub(super) fn to_gc_cursor(cursor: RelayCursor) -> oplog::RelayCursorState {
    oplog::RelayCursorState {
        stream_epoch: cursor.epoch,
        relay_seq: cursor.after,
    }
}

pub(super) struct ClientSocket<
    'a,
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
> {
    pub(super) pool: &'a Arc<P>,
    pub(super) graph: &'a G,
    pub(super) mesh: &'a MeshContext,
    pub(super) registry: &'a DeviceRegistry,
    pub(super) scope: &'a MeshScope,
    pub(super) required_vouch: Option<[u8; 33]>,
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

pub struct PeerLink {
    pub(super) source: HttpPullSource,
    base_url: Option<String>,
    pub(super) http_client: reqwest::Client,
    pub(super) peer: DeviceId,
    cursor: OrderKey,
    relay_sec1: Option<[u8; 33]>,
    pub(super) relay_cursor: Option<oplog::RelayCursorState>,
    poll_only_until: Option<Instant>,
    pull_unsupported_until: Option<Instant>,
    pub(super) skip_unattested_once: bool,
    pub(super) last_trellis_sweep: Option<Instant>,
}

impl PeerLink {
    pub fn new(source: HttpPullSource, peer: DeviceId, cursor: OrderKey) -> Self {
        Self {
            source,
            base_url: None,
            http_client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            peer,
            cursor,
            relay_sec1: None,
            relay_cursor: None,
            poll_only_until: None,
            pull_unsupported_until: None,
            skip_unattested_once: false,
            last_trellis_sweep: None,
        }
    }

    pub(super) fn new_authenticated(
        source: HttpPullSource,
        base_url: Option<String>,
        peer: DeviceId,
        cursor: OrderKey,
        relay_sec1: [u8; 33],
        relay_cursor: Option<oplog::RelayCursorState>,
    ) -> Self {
        Self {
            base_url,
            relay_sec1: Some(relay_sec1),
            relay_cursor,
            ..Self::new(source, peer, cursor)
        }
    }

    pub fn peer(&self) -> &DeviceId {
        &self.peer
    }

    pub fn cursor(&self) -> OrderKey {
        self.cursor
    }

    pub fn is_poll_only(&self) -> bool {
        self.poll_only_until.is_some()
    }

    fn suspend_pull(&mut self) {
        self.pull_unsupported_until = Some(Instant::now() + WATCH_REPROBE_INTERVAL);
    }

    pub(super) fn pull_suspended(&mut self) -> bool {
        if self
            .pull_unsupported_until
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.pull_unsupported_until = None;
        }
        self.pull_unsupported_until.is_some()
    }

    pub async fn drain<
        P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
        G: MeshGraphApplier<P>,
    >(
        &mut self,
        pool: &Arc<P>,
        graph: &G,
        mesh: &MeshContext,
        registry: &DeviceRegistry,
        required_vouch: Option<[u8; 33]>,
    ) -> Result<usize, SqliteError> {
        let skip_unattested = std::mem::take(&mut self.skip_unattested_once);
        let (scope, coverage_primed) = {
            let db = pool.get()?;
            let scope = db.mesh_scope_for(&self.peer.to_hex())?;
            let primed = coverage::is_primed(db.sqlite_conn())?;
            (scope, primed)
        };
        if let Some(sec1) = self.relay_sec1 {
            if self.base_url.is_some() && coverage_primed && !self.pull_suspended() {
                match self
                    .drain_pull(
                        pool,
                        graph,
                        mesh,
                        registry,
                        &scope,
                        &sec1,
                        required_vouch,
                        skip_unattested,
                    )
                    .await?
                {
                    PullOutcome::Applied(total) => return Ok(total),
                    PullOutcome::Unsupported => {
                        self.suspend_pull();
                    }
                    PullOutcome::Warming => {}
                }
            }

            let mut total = 0;
            let mut reset_seen = false;
            loop {
                let request_cursor = self
                    .relay_cursor
                    .map(to_pns_cursor)
                    .unwrap_or(RelayCursor::START);
                let page = match self
                    .source
                    .fetch_relay_ops(mesh.identity.identity(), self.peer, &sec1, request_cursor)
                    .await
                {
                    Ok(page) => page,
                    Err(error) => {
                        return Err(SqliteError::Other(format!(
                            "authenticated relay pull from peer {}: {error}",
                            self.peer.to_hex()
                        )));
                    }
                };
                let (advanced, reset) = apply_relay_page(
                    pool,
                    graph,
                    mesh,
                    registry,
                    &scope,
                    &self.peer,
                    &mut self.relay_cursor,
                    page,
                    required_vouch,
                    skip_unattested,
                )
                .await?;
                if reset {
                    if reset_seen {
                        return Err(SqliteError::Other(format!(
                            "mesh relay peer={} repeated its stream reset",
                            self.peer.to_hex()
                        )));
                    }
                    reset_seen = true;
                    continue;
                }
                total += advanced;
                if advanced == 0 {
                    return Ok(total);
                }
            }
        }

        let mut total = 0;
        loop {
            let advanced = pull_peer_once(
                pool,
                graph,
                &self.source,
                mesh,
                registry,
                &scope,
                &self.peer,
                &mut self.cursor,
                required_vouch,
            )
            .await?;
            total += advanced;
            if advanced == 0 {
                break;
            }
        }
        Ok(total)
    }

    #[allow(clippy::too_many_arguments)]
    async fn drain_pull<
        P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
        G: MeshGraphApplier<P>,
    >(
        &mut self,
        pool: &Arc<P>,
        graph: &G,
        mesh: &MeshContext,
        registry: &DeviceRegistry,
        scope: &MeshScope,
        sec1: &[u8; 33],
        required_vouch: Option<[u8; 33]>,
        skip_unattested: bool,
    ) -> Result<PullOutcome, SqliteError> {
        let Some(base_url) = self.base_url.clone() else {
            return Ok(PullOutcome::Unsupported);
        };
        let url = format!(
            "{}{}",
            base_url.trim_end_matches('/'),
            crate::pull::PULL_PATH
        );
        let audit = std::env::var(MESH_AUDIT_ENV).is_ok_and(|value| value == "1");

        if self
            .last_trellis_sweep
            .is_none_or(|at| at.elapsed() >= TRELLIS_SWEEP_INTERVAL)
        {
            self.last_trellis_sweep = Some(Instant::now());
            match self
                .sweep_store(
                    pool,
                    graph,
                    mesh,
                    registry,
                    scope,
                    sec1,
                    &url,
                    TRELLIS_STORE_ID,
                    required_vouch,
                )
                .await
            {
                Ok(applied) if applied > 0 => {
                    mesh.trellis_sweep_landed
                        .store(true, std::sync::atomic::Ordering::Release);
                    tracing::info!(
                        peer = %self.peer.to_hex(),
                        applied,
                        "mesh pull: trellis sweep delivered the graph slice"
                    );
                }
                Ok(_) => mesh
                    .trellis_sweep_landed
                    .store(true, std::sync::atomic::Ordering::Release),
                Err(error) => tracing::debug!(
                    peer = %self.peer.to_hex(),
                    %error,
                    "mesh pull: trellis sweep failed; the drain continues"
                ),
            }
        }

        let socket = ClientSocket {
            pool,
            graph,
            mesh,
            registry,
            scope,
            required_vouch,
        };
        let mut pns_cursor = self.relay_cursor.map(to_pns_cursor);
        let outcome = drain_pull_pages(
            &socket,
            &self.source,
            &self.peer,
            sec1,
            &mut pns_cursor,
            audit,
            skip_unattested,
        )
        .await;
        self.relay_cursor = pns_cursor.map(to_gc_cursor);
        outcome
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub async fn preview_head_window<
        P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
        G: MeshGraphApplier<P>,
    >(
        &mut self,
        pool: &Arc<P>,
        graph: &G,
        mesh: &MeshContext,
        registry: &DeviceRegistry,
        scope: &MeshScope,
        sec1: &[u8; 33],
        _url: &str,
        after_seq: u64,
    ) -> Result<(usize, u64), SqliteError> {
        let socket = ClientSocket {
            pool,
            graph,
            mesh,
            registry,
            scope,
            required_vouch: None,
        };
        let cursor = self.relay_cursor.map(to_pns_cursor);
        preview_head_window(&socket, &self.source, &self.peer, sec1, cursor, after_seq).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sweep_store<
        P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
        G: MeshGraphApplier<P>,
    >(
        &mut self,
        pool: &Arc<P>,
        graph: &G,
        mesh: &MeshContext,
        registry: &DeviceRegistry,
        scope: &MeshScope,
        sec1: &[u8; 33],
        _url: &str,
        store: &str,
        required_vouch: Option<[u8; 33]>,
    ) -> Result<usize, SqliteError> {
        let socket = ClientSocket {
            pool,
            graph,
            mesh,
            registry,
            scope,
            required_vouch,
        };
        let cursor = self.relay_cursor.map(to_pns_cursor);
        sweep_store(&socket, &self.source, &self.peer, sec1, cursor, store).await
    }

    pub async fn wait_for_next_trigger(
        &mut self,
        local_identity: &DeviceIdentity,
        fallback: Duration,
    ) {
        if self
            .poll_only_until
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.poll_only_until = None;
        }
        if self.poll_only_until.is_some() {
            tokio::time::sleep(fallback).await;
            return;
        }
        if let (Some(sec1), Some(cursor)) = (self.relay_sec1, self.relay_cursor) {
            let request_cursor = to_pns_cursor(cursor);
            let bounded = tokio::time::timeout(
                WATCH_DEFAULT_WAIT.saturating_mul(2),
                self.source.watch_relay_head(
                    local_identity,
                    self.peer,
                    &sec1,
                    request_cursor,
                    WATCH_DEFAULT_WAIT,
                ),
            )
            .await;
            match bounded {
                Err(_) => {}
                Ok(Ok(page)) if page.reset || page.head > cursor.relay_seq => {}
                Ok(Ok(_)) => tokio::time::sleep(WATCH_EMPTY_BACKOFF).await,
                Ok(Err(error)) => {
                    tracing::debug!(
                        peer = %self.peer.to_hex(),
                        %error,
                        "mesh relay watch failed; polling until re-probe"
                    );
                    self.poll_only_until = Some(Instant::now() + WATCH_REPROBE_INTERVAL);
                    tokio::time::sleep(fallback).await;
                }
            }
            return;
        }
        let bounded = tokio::time::timeout(
            WATCH_DEFAULT_WAIT.saturating_mul(2),
            self.source.watch_head(self.cursor, WATCH_DEFAULT_WAIT),
        )
        .await;
        match bounded {
            Err(_) => {}
            Ok(Ok(head)) if head > self.cursor => {}
            Ok(Ok(_)) => tokio::time::sleep(WATCH_EMPTY_BACKOFF).await,
            Ok(Err(error)) => {
                tracing::debug!(
                    peer = %self.peer.to_hex(),
                    %error,
                    "mesh watch: peer offers no push; polling until re-probe"
                );
                self.poll_only_until = Some(Instant::now() + WATCH_REPROBE_INTERVAL);
                tokio::time::sleep(fallback).await;
            }
        }
    }
}
