#![allow(unused_imports)]
pub mod discovery;
pub mod loops;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use crate::{DeviceId, DeviceIdentity, HttpPullSource, RelayCursor};

use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost};
use crate::mesh_sync::pull::link::PeerLink;
use crate::mesh_sync::pull::quarantine::{
    QuarantineReplayCadence, replay_quarantined_ops_for_peer,
};
use crate::mesh_sync::pull::{
    DISCOVERY_RESCAN_INTERVAL, PULL_FALLBACK_INTERVAL, REGISTER_RETRY_BACKOFF,
    TRELLIS_SWEEP_INTERVAL, WATCH_REPROBE_INTERVAL, persist_cursor, persist_relay_cursor, unix_ms,
};
use crate::mesh_sync::pull_policy::{
    admit_device_key, endpoint_has_confidential_transport, live_production_sibling, mesh_allowed,
    parse_mesh_peers, register_peer,
};
use crate::mesh_sync::{
    CandidatePeer, MeshContext, MeshLinkStatus, PagesKick, decode_sec1, device_book, oplog,
    party_files,
};
use crate::ports;
use crate::sqlite::SqliteError;

/// Start background pull tasks for every peer configured via `PROXY_MESH_PEERS`,
/// plus a periodic candidate discovery sweep over the `.proxy.ing` account feed
/// and same-Mac local-ledger siblings.
pub async fn run_pull_driver<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: Arc<P>,
    graph: G,
    mesh: Arc<MeshContext>,
    data_root: std::path::PathBuf,
) {
    if !mesh_allowed(&data_root) {
        tracing::info!(
            root = %data_root.display(),
            "mesh pull: root is not mesh-enabled; not discovering or pulling"
        );
        return;
    }
    let peers = parse_mesh_peers();
    if !peers.is_empty() {
        tracing::info!(count = peers.len(), "mesh pull: starting peer pull loops");
    }
    party_files_pass(&pool, &graph, &data_root).await;
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(crate::pages::replicator::run_replicator(
        Arc::clone(&pool),
        Arc::clone(&mesh),
        data_root.clone(),
    ));
    tasks.spawn(super::content_blobs::run_content_blobs_worker(
        Arc::clone(&pool),
        graph.clone(),
        Arc::clone(&mesh),
        data_root.clone(),
    ));
    let mut discovered_tasks = HashMap::new();
    for base_url in peers {
        if !endpoint_has_confidential_transport(&base_url) {
            tracing::warn!(
                %base_url,
                "mesh pull: refusing plaintext non-tailnet peer endpoint"
            );
            continue;
        }
        let pool = Arc::clone(&pool);
        let graph = graph.clone();
        let mesh = Arc::clone(&mesh);
        tasks.spawn(async move { peer_pull_loop(pool, graph, mesh, base_url).await });
    }

    let mut tick = tokio::time::interval(DISCOVERY_RESCAN_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = mesh.candidates_changed.notified() => {}
            _ = tick.tick() => {}
        }
        if !mesh_allowed(&data_root) {
            tracing::warn!(
                root = %data_root.display(),
                production = ?live_production_sibling(&data_root),
                "mesh pull: root is no longer mesh-enabled; stopping discovery and peer pulls"
            );
            return;
        }
        discover_candidates(
            &pool,
            &graph,
            &mesh,
            &data_root,
            &mut tasks,
            &mut discovered_tasks,
        )
        .await;
        party_files_pass(&pool, &graph, &data_root).await;
        mesh.kick_content_blobs();
        mesh.kick_pages(PagesKick::Drain);
        while tasks.try_join_next().is_some() {}
    }
}

/// Mirror authored party/widget folders into replicated rows and materialize
/// replicated rows into folders on the blocking pool.
pub(crate) async fn party_files_pass<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: &Arc<P>,
    graph: &G,
    data_root: &std::path::Path,
) {
    let pool = Arc::clone(pool);
    let graph = graph.clone();
    let data_root = data_root.to_path_buf();
    let pass = tokio::task::spawn_blocking(move || {
        let db = pool.get()?;
        let policy = party_files::PartyAuthorPolicy::from_env();
        let swept = party_files::sweep_emit(&db, &data_root)?;
        if swept > 0 {
            tracing::info!(
                rows = swept,
                "mesh party files: authored folders swept to rows"
            );
        }
        for line in party_files::materialize(&db, &data_root, &policy) {
            tracing::info!(target: "standing_parties", "{line}");
        }
        graph.after_party_files_pass(&db, &data_root);
        Ok::<(), SqliteError>(())
    })
    .await;
    match pass {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, "mesh folder files pass failed"),
        Err(error) => tracing::warn!(%error, "mesh folder files pass panicked"),
    }
}

pub(crate) use discovery::discover_candidates;
pub(crate) use loops::*;
