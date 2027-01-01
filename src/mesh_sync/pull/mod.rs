//! Mesh serving (`/pull`) and N-peer incremental pull engine.

pub mod admit;
pub mod content_blobs;
pub mod driver;
pub mod link;
pub mod quarantine;

use std::sync::Arc;
use std::time::Duration;

use rusqlite::OptionalExtension;

use crate::mesh_sync::MeshContext;
use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost, WalCheckpointSnapshot};
use crate::mesh_sync::oplog;
use crate::mesh_sync::store::NodeRowStore;
use crate::net::PullAck;
pub(crate) use crate::net::{
    DISCOVERY_RESCAN_INTERVAL, MESH_AUDIT_ENV, PULL_FALLBACK_INTERVAL, REGISTER_RETRY_BACKOFF,
    TRELLIS_SWEEP_INTERVAL, WATCH_REPROBE_INTERVAL, unix_ms,
};
use crate::scope::MeshScope;
use crate::sqlite::SqliteError;
use crate::sqlite::pull_socket::SqlitePullServerSocket;
use crate::{DeviceId, DeviceRegistry, OrderKey, PullSource, SignedOp};

pub use driver::run_pull_driver;
pub use link::PeerLink;

pub const MESH_APPLY_QUANTUM: usize = 128;
pub const MESH_FAST_FORWARD_QUANTUM: usize = crate::pull::PAGE_LIMIT_MAX;
const WAL_BACKPRESSURE_FRAMES: i64 = 20_000;

pub fn persist_cursor<P: MeshPoolHost>(
    pool: &P,
    peer: &DeviceId,
    cursor: OrderKey,
) -> Result<(), SqliteError> {
    pool.with_oplog_transaction("mesh pull cursor", |conn| {
        oplog::save_cursor(conn, peer, cursor)
    })
}

pub fn persist_relay_cursor<P: MeshPoolHost>(
    pool: &P,
    peer: &DeviceId,
    cursor: oplog::RelayCursorState,
) -> Result<(), SqliteError> {
    pool.with_oplog_transaction("mesh relay cursor", |conn| {
        oplog::save_relay_cursor(conn, peer, cursor)
    })
}

pub fn apply_proxydb_remote_with_progress<
    P: MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
>(
    pool: &Arc<P>,
    mesh: &MeshContext,
    op: &SignedOp,
) -> Result<bool, SqliteError> {
    let mut store = NodeRowStore::try_new(pool.get()?)?;
    match store.apply_remote(op) {
        Ok(inserted) => Ok(inserted),
        Err(live_error) if live_error.is_transaction_timeout() => {
            tracing::warn!(
                op_id = %op.id.to_hex(),
                %live_error,
                "Mesh live proxy.db apply exhausted its writer quantum; staging isolated replay"
            );
            let staged = store
                .stage_slow_remote_projection(op)
                .map_err(|stage_error| {
                    SqliteError::Other(format!(
                        "bounded live proxy.db apply failed ({live_error}); durable replay stage failed: {stage_error}"
                    ))
                })?;
            mesh.request_row_reconcile();
            Ok(staged)
        }
        Err(error) => Err(error),
    }
}

pub fn apply_trellis_remote_with_progress<P: MeshPoolHost, G: MeshGraphApplier<P>>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &MeshContext,
    op: &SignedOp,
) -> Result<bool, SqliteError> {
    graph.apply_trellis_remote_with_progress(pool, mesh, op)
}

async fn yield_to_pool_pressure<P: MeshPoolHost>(pool: &P, peer: &DeviceId) {
    for _ in 0..20 {
        if !pool.pool_under_pressure() {
            return;
        }
        tracing::debug!(peer = %peer.to_hex(), "mesh apply yielding to pool pressure");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn wal_backpressure_required(snapshot: WalCheckpointSnapshot) -> bool {
    snapshot
        .unfolded_frames
        .is_some_and(|backlog| backlog > WAL_BACKPRESSURE_FRAMES)
}

async fn wal_backpressure<P: MeshPoolHost>(pool: &Arc<P>, peer: &DeviceId) -> bool {
    for attempt in 0..15 {
        let snapshot = pool.wal_checkpoint_snapshot();
        if !wal_backpressure_required(snapshot) {
            if !snapshot.telemetry_is_current() {
                pool.request_wal_checkpoint();
            }
            return false;
        }
        pool.request_wal_checkpoint();
        if let Some(backlog) = snapshot.unfolded_frames
            && (attempt == 0 || attempt % 5 == 4)
        {
            tracing::info!(
                peer = %peer.to_hex(),
                backlog_frames = backlog,
                "mesh drain paused for WAL checkpoint backlog"
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    tracing::warn!(
        peer = %peer.to_hex(),
        "mesh drain checkpoint backpressure limit reached; allowing one bounded page"
    );
    true
}

pub async fn acquire_apply_permit<'a, P: MeshPoolHost>(
    pool: &Arc<P>,
    mesh: &'a MeshContext,
    peer: &DeviceId,
) -> Result<tokio::sync::SemaphorePermit<'a>, SqliteError> {
    loop {
        yield_to_pool_pressure(&**pool, peer).await;
        let allow_one_high_backlog_page = wal_backpressure(pool, peer).await;
        let permit = mesh
            .apply_gate
            .acquire()
            .await
            .map_err(|_| SqliteError::Other("mesh apply gate closed".to_string()))?;
        if allow_one_high_backlog_page || !wal_backpressure_required(pool.wal_checkpoint_snapshot())
        {
            return Ok(permit);
        }
        drop(permit);
        pool.request_wal_checkpoint();
    }
}

pub fn vouch_fence(
    mesh: &MeshContext,
    peer: &DeviceId,
    required: Option<[u8; 33]>,
) -> Result<(), SqliteError> {
    let Some(expected) = required else {
        return Ok(());
    };
    let current = mesh
        .vouched_keys
        .lock()
        .map_err(|_| SqliteError::Other("vouched_keys lock poisoned".into()))?
        .get(peer)
        .copied();
    if current != Some(expected) {
        return Err(SqliteError::Other(format!(
            "mesh pull authority revoked for peer {}",
            peer.to_hex()
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn pull_peer_once<
    P: MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
    S: PullSource,
>(
    pool: &Arc<P>,
    graph: &G,
    source: &S,
    mesh: &MeshContext,
    registry: &DeviceRegistry,
    scope: &MeshScope,
    peer: &DeviceId,
    cursor: &mut OrderKey,
    required_vouch: Option<[u8; 33]>,
) -> Result<usize, SqliteError> {
    let ops = source
        .pull(*cursor)
        .await
        .map_err(|e| SqliteError::Other(format!("pull from peer: {e}")))?;

    let _apply_permit = acquire_apply_permit(pool, mesh, peer).await?;
    vouch_fence(mesh, peer, required_vouch)?;

    let mut ordered_len = 0usize;
    let mut order_error = None;
    let mut last_key = *cursor;
    for op in &ops {
        let key = op.order_key();
        if key <= last_key {
            order_error = Some(SqliteError::Other(format!(
                "mesh pull peer={} returned non-advancing op={} at or behind cursor",
                peer.to_hex(),
                op.id.to_hex()
            )));
            break;
        }
        last_key = key;
        ordered_len += 1;
    }

    let admit::Admission {
        admitted,
        error: admit_error,
        ..
    } = admit::admit_relayed_ops(
        pool,
        graph,
        mesh,
        registry,
        scope,
        peer,
        &ops[..ordered_len],
        false,
        required_vouch,
        None,
    );
    if admitted > 0 {
        *cursor = ops[admitted - 1].order_key();
    }
    persist_cursor(&**pool, peer, *cursor)?;
    if let Some(error) = admit_error.or(order_error) {
        return Err(error);
    }
    Ok(admitted)
}

#[derive(Clone)]
pub struct PullState<P: MeshPoolHost> {
    pub identity: Arc<crate::DeviceIdentity>,
    pub proxy_pool: Arc<P>,
    pub mesh: Arc<MeshContext>,
}

impl<P: MeshPoolHost> crate::net::PullHandler for PullState<P> {
    fn identity(&self) -> &crate::DeviceIdentity {
        &self.identity
    }

    fn response_hlc(&self) -> crate::Hlc {
        self.mesh.clock.now()
    }

    fn lookup_peer_sec1(&self, peer: &DeviceId) -> Result<Option<[u8; 33]>, String> {
        let db = self.proxy_pool.get().map_err(|e| e.to_string())?;
        Ok(db
            .verifying_key_for(&peer.to_hex())
            .map_err(|e| e.to_string())?
            .and_then(|key| <[u8; 33]>::try_from(key.as_slice()).ok()))
    }

    fn is_peer_trusted(&self, peer: &DeviceId) -> Result<bool, String> {
        let db = self.proxy_pool.get().map_err(|e| e.to_string())?;
        db.device_key_is_trusted(&peer.to_hex())
            .map_err(|e| e.to_string())
    }

    /// A suspended pairing sits at `trusted = 2`: not trusted today, not
    /// revoked either. It is read here, not through the boolean trust check,
    /// so the pull gate can offer the peer a retry instead of a dead end.
    fn peer_trust_is_suspended(&self, peer: &DeviceId) -> Result<bool, String> {
        let db = self.proxy_pool.get().map_err(|e| e.to_string())?;
        db.sqlite_conn()
            .query_row(
                "SELECT trusted = ?2 FROM devices WHERE device_id = ?1",
                rusqlite::params![peer.to_hex(), crate::sqlite::TRUST_SUSPENDED],
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .map(|suspended| suspended.unwrap_or(false))
            .map_err(|e| e.to_string())
    }

    /// The account feed clears this flag before each reconciliation pass and
    /// sets it again once the roster is settled, which also bounds the boot
    /// trust reset: a sibling demoted at startup is "priming", not "revoked",
    /// until the first pass completes.
    fn is_device_roster_primed(&self) -> Result<bool, String> {
        Ok(self.mesh.is_account_feed_reconciled())
    }

    fn is_coverage_primed(&self) -> Result<bool, String> {
        let db = self.proxy_pool.get().map_err(|e| e.to_string())?;
        crate::mesh_sync::coverage::is_primed(db.sqlite_conn()).map_err(|e| e.to_string())
    }

    fn admit_pull_ack(
        &self,
        peer: &DeviceId,
        request: &crate::PullRequest,
    ) -> impl std::future::Future<Output = Result<Option<crate::PullPage>, String>> + Send {
        let state = self.clone();
        let peer = *peer;
        let request = request.clone();
        async move {
            {
                let db = state.proxy_pool.get().map_err(|e| e.to_string())?;
                let socket = SqlitePullServerSocket::new(db.sqlite_conn(), &state.identity);
                match crate::net::pull_ack_decision(&socket, &peer, &request)
                    .map_err(|e| e.to_string())?
                {
                    PullAck::Reset(page) => return Ok(Some(page)),
                    PullAck::Covered => return Ok(None),
                    PullAck::Record(_) => {}
                }
            }
            state
                .proxy_pool
                .with_oplog_transaction("mesh peer ack", |conn| {
                    let socket = SqlitePullServerSocket::new(conn, &state.identity);
                    crate::admit_pull_ack(&socket, &peer, &request)
                })
                .map_err(|e| e.to_string())
        }
    }

    fn serve_pull(
        &self,
        peer: &DeviceId,
        request: crate::PullRequest,
    ) -> Result<crate::PullPage, String> {
        let db = self.proxy_pool.get().map_err(|e| e.to_string())?;
        let socket = SqlitePullServerSocket::new(db.sqlite_conn(), &self.identity);
        crate::build_pull_page(&socket, peer, &request).map_err(|e| e.to_string())
    }
}

pub fn pull_router<P: MeshPoolHost>(
    identity: Arc<crate::DeviceIdentity>,
    proxy_pool: Arc<P>,
) -> axum::Router {
    let Some(mesh) = proxy_pool.mesh_context() else {
        return axum::Router::new();
    };
    crate::net::pull_router(PullState {
        identity,
        proxy_pool,
        mesh,
    })
}
