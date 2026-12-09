//! Always-on role fallback and fleet waterfall device load-balancing.

use std::collections::HashSet;

use rusqlite::OptionalExtension;

use super::{FireTarget, local_device_hex};
use crate::mesh_sync::host::MeshDbHost;
use crate::sqlite::SqliteError;

/// The device type a file asks for in place of a machine's name. Each
/// person's registry says which of their machines holds it.
pub const ALWAYS_ON: &str = "always-on";
pub const WATERFALL: &str = "waterfall";

/// Whether a `device` value asks for the always-on type.
pub fn is_always_on(spec: &str) -> bool {
    spec.trim().eq_ignore_ascii_case(ALWAYS_ON)
}

/// Whether a `device` value asks for fleet waterfall load-balancing.
pub fn is_waterfall(spec: &str) -> bool {
    let trimmed = spec.trim();
    trimmed.eq_ignore_ascii_case(WATERFALL) || trimmed.eq_ignore_ascii_case("any")
}

/// Pick the least-loaded online trusted Mac across the mesh (including this
/// Mac) for `party_id`, preferring Macs with 0 active open firings of
/// `party_id`, then fewest total open firings across all parties.
pub fn resolve_waterfall_device(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<Option<String>, SqliteError> {
    let local = local_device_hex(db)?;
    let mut candidates: Vec<(String, bool)> = Vec::new();
    if let Some(ref l) = local {
        let is_ao: bool = db
            .sqlite_conn()
            .query_row(
                "SELECT COALESCE(always_on, 0) FROM devices WHERE device_id = ?1",
                rusqlite::params![l],
                |r| r.get::<_, i64>(0).map(|v| v != 0),
            )
            .unwrap_or(false);
        candidates.push((l.clone(), is_ao));
    }
    if let Some(mesh) = db.mesh_context()
        && let Ok(links) = mesh.links.lock()
    {
        for peer_id in links.keys() {
            let hex = peer_id.to_hex();
            if candidates.iter().any(|(c, _)| c == &hex) {
                continue;
            }
            let trusted_ao: Option<bool> = db
                    .sqlite_conn()
                    .query_row(
                        "SELECT COALESCE(always_on, 0) FROM devices WHERE device_id = ?1 AND (trusted = 1 OR is_local = 1)",
                        rusqlite::params![&hex],
                        |r| r.get::<_, i64>(0).map(|v| v != 0),
                    )
                    .optional()
                    .ok()
                    .flatten();
            if let Some(is_ao) = trusted_ao {
                candidates.push((hex, is_ao));
            }
        }
    }
    if candidates.is_empty() {
        return Ok(local);
    }
    let conn = db.sqlite_conn();
    let mut best: Option<((i64, i64, i64, String), String)> = None;
    for (dev_hex, is_ao) in candidates {
        let party_active: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM conversations
                 WHERE json_extract(metadata, '$.party_id') = ?1
                   AND json_extract(metadata, '$.open_firing') IS NOT NULL
                   AND json_extract(metadata, '$.party_dispatch.fired_on_device') = ?2",
                rusqlite::params![party_id, &dev_hex],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let total_active: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM conversations
                 WHERE json_extract(metadata, '$.open_firing') IS NOT NULL
                   AND json_extract(metadata, '$.party_dispatch.fired_on_device') = ?1",
                rusqlite::params![&dev_hex],
                |r| r.get(0),
            )
            .unwrap_or(0);
        // Prefer worker Macs (is_ao = false -> 0) over always_on (1) when load is tied
        let ao_rank = if is_ao { 1 } else { 0 };
        let key = (party_active, total_active, ao_rank, dev_hex.clone());
        if best.as_ref().is_none_or(|(b_key, _)| &key < b_key) {
            best = Some((key, dev_hex));
        }
    }
    Ok(best.map(|(_, dev)| dev))
}

/// Whether a party asking for the always-on type may run here although no
/// Mac holds the role: when this is the person's only Mac, there is no other
/// machine the party could mean, so refusing would only leave it run nowhere
/// (a fresh Mac starts with no always-on pick). With several Macs and no
/// pick, it still fails closed: each of them would otherwise fire it.
pub fn always_on_falls_to_this_mac(db: &impl MeshDbHost, party_id: &str) -> bool {
    // The tick asks every minute; say why once per party and answer.
    static TOLD: std::sync::Mutex<Option<HashSet<(String, bool)>>> = std::sync::Mutex::new(None);
    let first_time = |here: bool| {
        TOLD.lock()
            .map(|mut told| {
                told.get_or_insert_with(HashSet::new)
                    .insert((party_id.to_string(), here))
            })
            .unwrap_or(true)
    };
    match crate::mesh_sync::machines::mac_count(db) {
        Ok(count) if count <= 1 => {
            if first_time(true) {
                tracing::info!(
                    party = %party_id,
                    "No Mac holds the always-on role and this is the only Mac; running here"
                );
            }
            true
        }
        Ok(count) => {
            if first_time(false) {
                tracing::warn!(
                    party = %party_id,
                    macs = count,
                    "No Mac holds the always-on role, so this runs nowhere; \
                     pick one with `proxy ing always-on <mac>`"
                );
            }
            false
        }
        Err(error) => {
            tracing::warn!(party = %party_id, %error, "could not count this person's Macs");
            false
        }
    }
}

/// Where a fire a person asked for on this Mac lands. A party that asks for
/// the always-on Mac while no Mac holds that role runs here, where they fired
/// it: they meant it to run. Only a scheduled tick has to fail closed on
/// that, since every Mac ticks.
pub fn fired_by_hand(target: FireTarget, party_id: &str) -> FireTarget {
    match target {
        FireTarget::Unresolved(spec) if is_always_on(&spec) => {
            tracing::info!(
                party = %party_id,
                "No Mac holds the always-on role; firing here, where it was fired"
            );
            FireTarget::Local
        }
        target => target,
    }
}
