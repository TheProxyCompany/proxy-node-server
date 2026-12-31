#![allow(unused_imports)]
mod socket;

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

pub(in crate::mesh_sync::pull) use socket::{ClientSocket, to_gc_cursor, to_pns_cursor};

pub struct PeerLink {
    pub(in crate::mesh_sync::pull) source: HttpPullSource,
    base_url: Option<String>,
    pub(in crate::mesh_sync::pull) http_client: reqwest::Client,
    pub(in crate::mesh_sync::pull) peer: DeviceId,
    cursor: OrderKey,
    relay_sec1: Option<[u8; 33]>,
    pub(in crate::mesh_sync::pull) relay_cursor: Option<oplog::RelayCursorState>,
    poll_only_until: Option<Instant>,
    pull_unsupported_until: Option<Instant>,
    pub(in crate::mesh_sync::pull) skip_unattested_once: bool,
    pub(in crate::mesh_sync::pull) last_trellis_sweep: Option<Instant>,
    last_push_wake: Option<Instant>,
}

/// Coalesce back-to-back push wakes within 250ms so rapid background peer ops
/// (such as ~2 status/tool ops per second) batch into one pull page and one
/// SQLite transaction while the first push after quiet wakes with zero delay.
pub const WATCH_PUSH_COALESCE_WINDOW: Duration = Duration::from_millis(250);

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
            last_push_wake: None,
        }
    }

    pub(in crate::mesh_sync::pull) fn new_authenticated(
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

    pub(in crate::mesh_sync::pull) fn pull_suspended(&mut self) -> bool {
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
    pub(in crate::mesh_sync::pull) async fn sweep_store<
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
                Ok(Ok(page)) if page.reset || page.head > cursor.relay_seq => {
                    if !page.reset {
                        self.coalesce_rapid_push_wake().await;
                    } else {
                        self.last_push_wake = Some(Instant::now());
                    }
                }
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
            Ok(Ok(head)) if head > self.cursor => {
                self.coalesce_rapid_push_wake().await;
            }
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

    async fn coalesce_rapid_push_wake(&mut self) {
        if let Some(previous) = self.last_push_wake
            && let Some(remaining) = WATCH_PUSH_COALESCE_WINDOW.checked_sub(previous.elapsed())
        {
            tokio::time::sleep(remaining).await;
        }
        self.last_push_wake = Some(Instant::now());
    }
}
