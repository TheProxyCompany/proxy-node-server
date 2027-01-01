//! Account-feed roster reconciliation delegated to `proxy-node-server::roster`.

use std::collections::HashSet;

use crate::DeviceId;
pub use crate::roster::{RECENT_PULL_GRACE, reconcile_roster};
use crate::roster::{
    always_on_mesh_ids, feed_carries_always_on, merge_shared_keys as pns_merge_shared_keys,
    validate_candidate_keys,
};

use super::context::{CandidatePeer, MeshContext, candidate_device_id, parse_seen_at};
use super::host::{MeshDbHost, MeshPoolHost};
use super::pull_policy as pull;
use crate::sqlite::SqliteError;

pub fn recently_pulled(mesh: &MeshContext, now_ms: u64) -> HashSet<DeviceId> {
    let grace_ms = RECENT_PULL_GRACE.as_millis() as u64;
    mesh.links
        .lock()
        .map(|links| {
            links
                .iter()
                .filter(|(_, status)| {
                    status
                        .last_pull_at
                        .is_some_and(|last| now_ms.saturating_sub(last) <= grace_ms)
                })
                .map(|(peer, _)| *peer)
                .collect()
        })
        .unwrap_or_default()
}

pub fn merge_shared_keys(candidates: Vec<CandidatePeer>) -> Vec<CandidatePeer> {
    pns_merge_shared_keys(candidates, parse_seen_at)
}

pub fn apply_account_feed(
    pool: &impl MeshPoolHost,
    mesh: &MeshContext,
    incoming: Vec<CandidatePeer>,
    now_ms: u64,
) -> Result<bool, SqliteError> {
    let _reconcile_guard = mesh
        .feed_reconcile_lock
        .lock()
        .map_err(|_| SqliteError::Busy("database is locked".into()))?;
    let was_reconciled = mesh.is_account_feed_reconciled();
    let before_trusted = active_trusted_ids(pool, "proxy.ing")?;
    let before_always_on = always_on_device_ids(pool)?;
    mesh.set_account_feed_reconciled(false);
    let previous = mesh
        .candidates
        .lock()
        .map_err(|_| SqliteError::Busy("database is locked".into()))?
        .clone();
    let incoming = merge_shared_keys(incoming);
    let candidates = reconcile_roster(incoming, &previous, &recently_pulled(mesh, now_ms));

    trust_candidate_keys(pool, &candidates)?;
    if feed_carries_always_on(&candidates) {
        pool.get()?.set_always_on_devices(&always_on_mesh_ids(
            &candidates,
            &mesh.identity.device_id_hex(),
        ))?;
    }
    let active_mesh_ids = candidates
        .iter()
        .filter_map(|candidate| candidate.mesh_public_key_hex.as_deref())
        .filter_map(candidate_device_id)
        .map(|device| device.to_hex())
        .collect::<HashSet<_>>();
    let revocable = pool
        .get()?
        .device_ids_for_trust_source("proxy.ing")?
        .into_iter()
        .filter(|device_id| !active_mesh_ids.contains(device_id))
        .collect::<Vec<_>>();
    mesh.publish_roster(candidates, &revocable)?;
    let revoked = pool
        .get()?
        .demote_device_trust_source_except("proxy.ing", &active_mesh_ids)?;
    if !revoked.is_empty() {
        tracing::info!(
            count = revoked.len(),
            "Removed proxy.ing authority from devices absent from the current account feed"
        );
    }
    let after_trusted = active_trusted_ids(pool, "proxy.ing")?;
    let after_always_on = always_on_device_ids(pool)?;
    mesh.set_account_feed_reconciled(true);
    Ok(!was_reconciled
        || !revoked.is_empty()
        || before_trusted != after_trusted
        || before_always_on != after_always_on)
}

fn active_trusted_ids(
    pool: &impl MeshPoolHost,
    source: &str,
) -> Result<HashSet<String>, SqliteError> {
    let db = pool.get()?;
    let mut active = HashSet::new();
    for id in db.device_ids_for_trust_source(source)? {
        if db.device_key_is_trusted(&id)? {
            active.insert(id);
        }
    }
    Ok(active)
}

fn always_on_device_ids(pool: &impl MeshPoolHost) -> Result<HashSet<String>, SqliteError> {
    let db = pool.get()?;
    let mut stmt = db
        .sqlite_conn()
        .prepare("SELECT device_id FROM devices WHERE COALESCE(always_on, 0) != 0")
        .map_err(|error| SqliteError::Other(format!("always_on lookup prepare: {error}")))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| SqliteError::Other(format!("always_on lookup query: {error}")))?;
    rows.collect::<Result<HashSet<_>, _>>()
        .map_err(|error| SqliteError::Other(format!("always_on lookup row: {error}")))
}

pub fn trust_candidate_keys(
    pool: &impl MeshPoolHost,
    candidates: &[CandidatePeer],
) -> Result<(), SqliteError> {
    let keys = validate_candidate_keys(candidates).map_err(SqliteError::Other)?;
    let db = pool.get()?;
    for (mesh_device_id, sec1) in keys {
        pull::admit_device_key(&db, &mesh_device_id, &sec1, Some("proxy.ing"))?;
    }
    Ok(())
}
