#![allow(unused_imports)]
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

use super::loops::*;

/// Admit every candidate whose live `/identity` key derives its advertised
/// device id and matches the key pinned by its trust anchor, then spawn its
/// pull loop.
pub(crate) async fn discover_candidates<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &Arc<MeshContext>,
    data_root: &std::path::Path,
    tasks: &mut tokio::task::JoinSet<()>,
    discovered_tasks: &mut HashMap<DeviceId, tokio::task::AbortHandle>,
) {
    let our_key_hex = hex::encode(mesh.identity.public_key_sec1());
    let mut candidates = match mesh.candidates.lock().ok() {
        Some(candidates) => candidates.clone(),
        None => return,
    };
    let siblings: Vec<(String, ports::SiblingEntry)> = ports::live_siblings(data_root)
        .into_iter()
        .filter(|(root, sibling)| {
            let admissible = sibling_root_admissible(data_root, root);
            if !admissible {
                tracing::warn!(
                    sibling_root = %root,
                    device = %sibling.device_id,
                    "mesh discovery: ignoring ledger sibling from a non-canonical data root"
                );
            }
            admissible
        })
        .collect();
    let mut active_local_mesh_ids = HashSet::new();
    for (_root, sibling) in &siblings {
        let Some(sec1) = decode_sec1(&sibling.mesh_public_key) else {
            continue;
        };
        let Ok(peer) = DeviceIdentity::device_id_from_sec1(&sec1) else {
            continue;
        };
        if hex::encode(sec1) == our_key_hex {
            continue;
        }
        active_local_mesh_ids.insert(peer.to_hex());
        if let Err(error) = pool
            .get()
            .and_then(|db| admit_device_key(&db, &peer, &sec1, Some("local-ledger")))
        {
            tracing::warn!(peer = %peer.to_hex(), %error, "mesh discovery: local-ledger admission failed");
            return;
        }
    }
    if let Err(error) = pool.get().and_then(|db| {
        db.demote_device_trust_source_except("local-ledger", &active_local_mesh_ids)
            .map(|_| ())
    }) {
        tracing::warn!(%error, "mesh discovery: local-ledger revocation failed");
        return;
    }
    for (_root, sibling) in siblings {
        candidates.push(CandidatePeer {
            device_id: sibling.device_id,
            is_self: false,
            label: Some(sibling.label),
            hardware_model: None,
            device_kind: None,
            owner: false,
            mesh_public_key_hex: Some(sibling.mesh_public_key.to_lowercase()),
            owner_key_hex: None,
            endpoints: vec![format!("http://127.0.0.1:{}", sibling.port)],
            last_seen_at: None,
            chip: sibling.chip,
            memory_bytes: sibling.memory_bytes,
            gpu_core_count: sibling.gpu_core_count,
            tflops_fp16: sibling.tflops_fp16,
            always_on: None,
            always_on_ready: false,
            account_authenticated: false,
            features: Vec::new(),
        });
    }

    let vouched_keys = candidates
        .iter()
        .filter_map(|candidate| {
            let sec1 = decode_sec1(candidate.mesh_public_key_hex.as_deref()?)?;
            let device = DeviceIdentity::device_id_from_sec1(&sec1).ok()?;
            (hex::encode(sec1) != our_key_hex).then_some((device, sec1))
        })
        .collect::<HashMap<_, _>>();
    let desired_peers = vouched_keys.keys().copied().collect::<HashSet<_>>();
    let removed = discovered_tasks
        .iter()
        .filter_map(|(peer, handle)| {
            (!desired_peers.contains(peer) || handle.is_finished()).then_some(*peer)
        })
        .collect::<Vec<_>>();
    {
        let Ok(mut current_vouches) = mesh.vouched_keys.lock() else {
            return;
        };
        *current_vouches = vouched_keys;
        for peer in removed {
            if let Some(handle) = discovered_tasks.remove(&peer) {
                handle.abort();
            }
            if let Ok(mut links) = mesh.links.lock() {
                links.remove(&peer);
            }
            if let Ok(mut sessions) = mesh.sessions.lock() {
                sessions.remove(&peer);
            }
            if let Err(error) = pool
                .get()
                .and_then(|db| db.delete_device_vouches(&peer.to_hex()).map(|_| ()))
            {
                tracing::warn!(peer = %peer.to_hex(), %error, "mesh discovery: failed to remove revoked peer attestations");
            }
            tracing::info!(peer = %peer.to_hex(), "mesh discovery: revoked peer link stopped");
        }
    }

    for candidate in candidates {
        let Some(key_hex) = candidate.mesh_public_key_hex else {
            continue;
        };
        if key_hex == our_key_hex {
            if let Some(label) = &candidate.label {
                let trimmed = label.trim();
                if !trimmed.is_empty()
                    && let Err(error) = pool.get().and_then(|db| {
                        let Some(local) = party_files::local_device_hex(&db)? else {
                            return Ok(());
                        };
                        db.adopt_device_label_if_empty(&local, trimmed)
                    })
                {
                    tracing::warn!(%error, "mesh discovery: local label adoption failed");
                }
            }
            continue;
        }
        let Some(registry_sec1) = decode_sec1(&key_hex) else {
            continue;
        };
        let Ok(expected) = DeviceIdentity::device_id_from_sec1(&registry_sec1) else {
            continue;
        };
        if let Some(label) = &candidate.label
            && let Err(error) = pool
                .get()
                .and_then(|db| db.set_device_label(&expected.to_hex(), label))
        {
            tracing::warn!(device = %expected.to_hex(), %error, "mesh discovery: peer label update failed");
        }
        let linked = mesh
            .links
            .lock()
            .is_ok_and(|links| links.contains_key(&expected));
        if linked {
            continue;
        }
        for endpoint in &candidate.endpoints {
            let base_url = endpoint.trim().trim_end_matches('/').to_string();
            if base_url.is_empty() || !endpoint_has_confidential_transport(&base_url) {
                if !base_url.is_empty() {
                    tracing::warn!(
                        device = %candidate.device_id,
                        %base_url,
                        "mesh discovery: refusing plaintext non-tailnet endpoint"
                    );
                }
                continue;
            }
            let source = HttpPullSource::new(base_url.clone());
            let Ok(identity) = source.fetch_identity().await else {
                continue;
            };
            let advertised = DeviceId::from_bytes(identity.device_id);
            let Ok(live_sec1) = <[u8; 33]>::try_from(identity.public_key_sec1.as_slice()) else {
                continue;
            };
            let derives = DeviceIdentity::device_id_from_sec1(&live_sec1)
                .is_ok_and(|derived| derived == advertised);
            if !derives || live_sec1 != registry_sec1 {
                tracing::warn!(
                    device = %candidate.device_id,
                    %base_url,
                    "mesh discovery: /identity does not match registry candidate"
                );
                continue;
            }
            if let Err(error) = source
                .fetch_relay_head(
                    mesh.identity.identity(),
                    advertised,
                    &live_sec1,
                    RelayCursor::START,
                )
                .await
            {
                tracing::warn!(
                    device = %candidate.device_id,
                    %base_url,
                    %error,
                    "mesh discovery: endpoint failed authenticated relay probe"
                );
                continue;
            }

            if mesh
                .links
                .lock()
                .is_ok_and(|links| links.contains_key(&advertised))
            {
                break;
            }
            if let Err(error) = pool.get().and_then(|db| {
                admit_device_key(
                    &db,
                    &advertised,
                    &live_sec1,
                    candidate.account_authenticated.then_some("proxy.ing"),
                )?;
                if let Some(label) = &candidate.label {
                    db.set_device_label(&advertised.to_hex(), label)?;
                }
                Ok(())
            }) {
                tracing::warn!(device = %candidate.device_id, %error, "mesh discovery: trust_device_key failed");
                continue;
            }
            let account_guard = if candidate.account_authenticated {
                let Ok(guard) = mesh.candidates.lock() else {
                    continue;
                };
                let still_current = guard.iter().any(|current| {
                    current.device_id == candidate.device_id
                        && current.mesh_public_key_hex.as_deref() == Some(key_hex.as_str())
                });
                if !still_current {
                    drop(guard);
                    if let Err(error) = pool.get().and_then(|db| {
                        db.demote_device_trust_source_for(&advertised.to_hex(), "proxy.ing")
                    }) {
                        tracing::warn!(device = %candidate.device_id, %error, "mesh discovery: stale admission rollback failed");
                    }
                    continue;
                }
                Some(guard)
            } else {
                let still_current = ports::live_siblings(data_root)
                    .into_iter()
                    .any(|(_root, sibling)| sibling.mesh_public_key.eq_ignore_ascii_case(&key_hex));
                if !still_current {
                    if let Err(error) = pool.get().and_then(|db| {
                        db.demote_device_trust_source_for(&advertised.to_hex(), "proxy.ing")
                    }) {
                        tracing::warn!(device = %candidate.device_id, %error, "mesh discovery: stale admission rollback failed");
                    }
                    continue;
                }
                None
            };
            let link_reserved = mesh.links.lock().is_ok_and(|mut links| {
                if links.contains_key(&advertised) {
                    return false;
                }
                links.insert(
                    advertised,
                    MeshLinkStatus {
                        base_url: base_url.clone(),
                        registered: true,
                        last_pull_at: None,
                        applied_total: 0,
                        behind: 0,
                    },
                );
                true
            });
            if !link_reserved {
                drop(account_guard);
                break;
            }
            tracing::info!(peer = %advertised.to_hex(), %base_url, "mesh discovery: registry peer admitted; pull loop live");
            mesh.kick_pages(PagesKick::NewLink);
            graph.kick_party_wake(data_root, pool, mesh);
            let pool = Arc::clone(pool);
            let graph = graph.clone();
            let mesh = Arc::clone(mesh);
            let url = base_url.clone();
            let handle = tasks.spawn(async move {
                peer_link_loop(pool, graph, mesh, source, url, advertised).await
            });
            discovered_tasks.insert(advertised, handle);
            drop(account_guard);
            break;
        }
    }
}
