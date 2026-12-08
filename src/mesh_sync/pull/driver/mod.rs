#![allow(unused_imports)]
pub mod discovery;
pub mod loops;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{DeviceId, DeviceIdentity, HttpPullSource, RelayCursor};

use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost};
use crate::mesh_sync::pull::link::PeerLink;
use crate::mesh_sync::pull::quarantine::{
    QuarantineReplayCadence, replay_quarantined_ops_for_peer,
};
use crate::mesh_sync::pull::{
    DISCOVERY_RESCAN_INTERVAL, PULL_FALLBACK_INTERVAL, REGISTER_RETRY_BACKOFF, unix_ms,
};
use crate::mesh_sync::pull_policy::{
    admit_device_key, endpoint_has_confidential_transport, live_production_sibling, mesh_allowed,
    parse_mesh_peers, register_peer, sibling_root_admissible,
};
use crate::mesh_sync::{
    CandidatePeer, MeshContext, MeshLinkStatus, PagesKick, decode_sec1, device_book, oplog,
    party_files,
};
use crate::ports;
use crate::sqlite::SqliteError;

/// The N-peer pull driver: an independent watch-then-pull loop per peer, plus
/// the registry-driven discovery loop.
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
        avatar_content_pass(&pool, &graph, &mesh, &data_root).await;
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

/// Fetch any missing `proxy://content/<sha256>.<ext>` avatar blobs referenced by
/// replicated `agents`, `agent_loadouts`, or user/entity `app_config` rows from
/// connected mesh peers.
pub(crate) async fn avatar_content_pass<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &Arc<MeshContext>,
    data_root: &std::path::Path,
) {
    let pool_clone = Arc::clone(pool);
    let root_clone = data_root.to_path_buf();
    let missing_info =
        tokio::task::spawn_blocking(move || -> Result<(Vec<String>, bool), SqliteError> {
            let db = pool_clone.get()?;
            let mut refs = HashSet::new();
            let mut agent_refs = HashSet::new();
            if let Ok(mut stmt) = db.sqlite_conn().prepare("SELECT avatar_ref FROM agents")
                && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                    for raw in rows.flatten() {
                        if let Some(r) = raw.strip_prefix("proxy://content/") {
                            let trimmed = r.trim().to_string();
                            refs.insert(trimmed.clone());
                            agent_refs.insert(trimmed);
                        }
                    }
                }
            if let Ok(mut stmt) = db.sqlite_conn().prepare(
                "SELECT display_avatar_ref FROM agent_loadouts WHERE display_avatar_ref IS NOT NULL",
            )
                && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                    for raw in rows.flatten() {
                        if let Some(r) = raw.strip_prefix("proxy://content/") {
                            refs.insert(r.trim().to_string());
                        }
                    }
                }
            let mut avatar_configs: Vec<(String, String)> = {
                let conn = db.sqlite_conn();
                let mut stmt = conn
                    .prepare(
                        "SELECT key, value FROM app_config
                     WHERE key = 'user.avatar_ref' OR key LIKE 'entity.avatar.%'",
                    )
                    .map_err(|e| SqliteError::Other(format!("avatar app_config query: {e}")))?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })
                    .map_err(|e| SqliteError::Other(format!("avatar app_config map: {e}")))?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| SqliteError::Other(format!("avatar app_config collect: {e}")))?
            };
            let mut has_user_avatar = avatar_configs.iter().any(|(k, v)| {
                (k == "user.avatar_ref" || k == "entity.avatar.me")
                    && v.starts_with("proxy://content/")
            });
            if !has_user_avatar {
                let home_dir = root_clone.join("pages/home");
                if let Ok(entries) = std::fs::read_dir(&home_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if let Some(rest) = name.strip_prefix("avatar-")
                            && !agent_refs.contains(rest) {
                                let content_dir = root_clone.join("content");
                                let _ = std::fs::create_dir_all(&content_dir);
                                let dst = content_dir.join(rest);
                                if !dst.is_file() {
                                    let _ = std::fs::copy(entry.path(), &dst);
                                }
                                let ref_uri = format!("proxy://content/{rest}");
                                let _ = db.set_app_config("entity.avatar.me", &ref_uri);
                                let _ = db.set_app_config("user.avatar_ref", &ref_uri);
                                avatar_configs
                                    .push(("entity.avatar.me".to_string(), ref_uri.clone()));
                                avatar_configs.push(("user.avatar_ref".to_string(), ref_uri));
                                has_user_avatar = true;
                                break;
                            }
                    }
                }
            }
            let mut emitted_any = false;
            for (key, value) in avatar_configs {
                if let Some(r) = value.trim().strip_prefix("proxy://content/") {
                    refs.insert(r.trim().to_string());
                }
                if db
                    .with_immediate_transaction("backfill avatar app_config op", || {
                        db.emit_row_upsert_keyed("app_config", &[("key", &key)])
                    })
                    .is_ok()
                {
                    emitted_any = true;
                }
            }
            if emitted_any {
                db.publish_mesh_head();
            }
            let content_dir = root_clone.join("content");
            let mut missing = Vec::new();
            for r in refs {
                let Some((sha, _ext)) = r.split_once('.') else {
                    continue;
                };
                if sha.len() == 64
                    && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    && !r.contains('/')
                    && !r.contains("..")
                    && !content_dir.join(&r).is_file()
                {
                    missing.push(r);
                }
            }
            Ok((missing, has_user_avatar))
        })
        .await;

    let Ok(Ok((mut missing, has_user_avatar))) = missing_info else {
        return;
    };
    let peers = mesh.peer_base_urls(data_root, &[]);
    if peers.is_empty() {
        return;
    }
    let Ok(client) = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return;
    };
    if !has_user_avatar {
        for peer in &peers {
            let url = format!("{}/v1/public-profile", peer.trim_end_matches('/'));
            let Ok(resp) = client.get(&url).send().await else {
                continue;
            };
            if resp.status() != reqwest::StatusCode::OK {
                continue;
            }
            let Ok(profile) = resp.json::<serde_json::Value>().await else {
                continue;
            };
            let Some(avatar_url) = profile.get("avatar_url").and_then(|v| v.as_str()) else {
                continue;
            };
            if let Some((_, filename)) = avatar_url.split_once("/p/home/avatar-") {
                let filename = filename.trim();
                if let Some((sha, _)) = filename.split_once('.')
                    && sha.len() == 64
                    && sha.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let ref_uri = format!("proxy://content/{filename}");
                    let pool_set = Arc::clone(pool);
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(db) = pool_set.get() {
                            let _ = db.set_app_config("entity.avatar.me", &ref_uri);
                            let _ = db.set_app_config("user.avatar_ref", &ref_uri);
                        }
                    })
                    .await;
                    if !data_root.join("content").join(filename).is_file()
                        && !missing.iter().any(|m| m == filename)
                    {
                        missing.push(filename.to_string());
                    }
                    break;
                }
            }
        }
    }
    if missing.is_empty() {
        return;
    }
    let content_dir = data_root.join("content");
    let _ = tokio::fs::create_dir_all(&content_dir).await;
    let mut downloaded_any = false;
    for reference in missing {
        let Some((expected_sha, _)) = reference.split_once('.') else {
            continue;
        };
        let expected_sha = expected_sha.to_ascii_lowercase();
        for peer in &peers {
            let base = peer.trim_end_matches('/');
            let mut found_bytes = None;
            for url in [
                format!("{base}/v1/content/{reference}"),
                format!("{base}/p/home/avatar-{reference}"),
            ] {
                let Ok(resp) = client.get(&url).send().await else {
                    continue;
                };
                if resp.status() != reqwest::StatusCode::OK {
                    continue;
                }
                let Ok(bytes) = resp.bytes().await else {
                    continue;
                };
                if bytes.len() <= 5 * 1024 * 1024 {
                    found_bytes = Some(bytes);
                    break;
                }
            }
            let Some(bytes) = found_bytes else {
                continue;
            };
            use sha2::Digest as _;
            let actual_sha = hex::encode(sha2::Sha256::digest(&bytes));
            if actual_sha != expected_sha {
                continue;
            }
            let tmp_path = content_dir.join(format!("{reference}.part-{}", uuid::Uuid::new_v4()));
            let target_path = content_dir.join(&reference);
            if tokio::fs::write(&tmp_path, &bytes).await.is_ok() {
                let _ = tokio::fs::rename(&tmp_path, &target_path).await;
                downloaded_any = true;
                tracing::info!(
                    %reference,
                    %peer,
                    "mesh content: replicated missing avatar blob"
                );
                break;
            }
        }
    }
    if downloaded_any {
        graph.on_avatar_blobs_hydrated();
    }
}

pub(crate) use discovery::discover_candidates;
pub(crate) use loops::*;
