//! Device targeting and scheduler routing for mesh-replicated standing parties.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use rusqlite::OptionalExtension;

use super::replica_here;
use crate::mesh_sync::context::candidate_device_id;
use crate::mesh_sync::host::{MeshDbHost, PartyTargetSpec};
use crate::sqlite::SqliteError;

/// Where a definition should fire, resolved against the local `devices` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FireTarget {
    /// No `device:` in the manifest, or it resolves to this device.
    Local,
    /// Targets another known device (lowercase device-id hex).
    Remote(String),
    /// Declares a device this instance cannot resolve to any known row.
    Unresolved(String),
}

/// Who owns a specific standing-party run, resolved from the conversation's
/// `party_dispatch.fired_on_device` stamp rather than the definition's
/// current `device:` pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOwner {
    /// Stamped with this Mac's device id (mesh signing identity or `is_local = 1` row).
    Local,
    /// Stamped with another device's id (lowercase hex).
    Remote(String),
    /// Legacy or non-firing conversation with no `fired_on_device` stamp.
    Unstamped,
}

/// The `device:` value out of a definition's stored manifest (`config_json`),
/// read leniently so this works before and after the manifest struct itself
/// carries the field.
pub fn definition_device_spec(definition: &impl PartyTargetSpec) -> Option<String> {
    let manifest: serde_json::Value = serde_json::from_str(definition.config_json()).ok()?;
    manifest
        .get("device")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|spec| !spec.is_empty())
        .map(str::to_string)
}

/// The local device's id (lowercase hex) from its `is_local = 1` row, written
/// at startup by [`crate::database::ProxyDb::register_local_device`].
pub fn local_device_hex(db: &impl MeshDbHost) -> Result<Option<String>, SqliteError> {
    // The mesh signing identity is ground truth on any device that
    // replicates; the is_local flag is derived data that can sit on a stale
    // half-identity row. On The Black Pearl a stale flagged row made a party
    // pinned to the machine's own registry id resolve Remote - every fire
    // skipped - while the flagged row had stopped heartbeating entirely.
    if let Some(mesh) = db.mesh_context() {
        return Ok(Some(mesh.identity.device_id_hex()));
    }
    db.sqlite_conn()
        .query_row(
            "SELECT device_id FROM devices WHERE is_local = 1 LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("local device query: {error}")))
}

/// A device's label (`display_name`) from the local `devices` table, when it
/// has one.
pub fn device_label(db: &impl MeshDbHost, device_id: &str) -> Option<String> {
    let row = db
        .sqlite_conn()
        .query_row(
            "SELECT display_name, is_local FROM devices WHERE device_id = ?1",
            rusqlite::params![device_id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, i64>(1).unwrap_or(0),
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    if let Some((Some(label), _)) = &row {
        let trimmed = label.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let is_local = row.map(|(_, l)| l == 1).unwrap_or(false)
        || local_device_hex(db).ok().flatten().as_deref() == Some(device_id);
    if is_local {
        return std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .ok()
            .map(|h| {
                h.trim_end_matches(".local")
                    .trim_end_matches(".localdomain")
                    .to_string()
            })
            .filter(|h| !h.is_empty())
            .or_else(|| Some("This Mac".to_string()));
    }
    None
}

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

/// The one local or trusted machine the registry marks always on. Nothing
/// when no machine holds the role, or when several rows claim it.
fn always_on_device(db: &impl MeshDbHost) -> Result<Option<String>, SqliteError> {
    let holders: Vec<String> = {
        let mut stmt = db
            .sqlite_conn()
            .prepare(
                "SELECT device_id FROM devices WHERE always_on = 1 AND (is_local = 1 OR trusted = 1)",
            )
            .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
        let rows = stmt
            .query_map([], |row| row.get(0))
            .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?
    };
    match holders.as_slice() {
        [device_id] => Ok(Some(device_id.clone())),
        [] => Ok(None),
        _ => {
            tracing::warn!("several device rows are marked always on");
            Ok(None)
        }
    }
}

/// Resolve a manifest `device:` spec to a device-id (lowercase hex) against
/// the local `devices` table: the always-on type first, then an exact
/// device-id match, then case-insensitive `display_name` (label) match, then
/// a unique hex prefix of at least 8 characters. Only local or trusted rows
/// participate. An untrusted gossiped row cannot claim a label or the role.
pub fn resolve_device(db: &impl MeshDbHost, spec: &str) -> Result<Option<String>, SqliteError> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Ok(None);
    }
    if is_always_on(spec) {
        return always_on_device(db);
    }
    let conn = db.sqlite_conn();
    let exact_sql =
        "SELECT device_id FROM devices WHERE device_id = ?1 AND (is_local = 1 OR trusted = 1)";
    let exact: Option<String> = conn
        .query_row(exact_sql, rusqlite::params![spec.to_lowercase()], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
    if exact.is_some() {
        return Ok(exact);
    }
    let by_label: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT device_id FROM devices WHERE LOWER(display_name) = LOWER(?1) AND (is_local = 1 OR trusted = 1)",
            )
            .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
        let rows = stmt
            .query_map(rusqlite::params![spec], |row| row.get(0))
            .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?
    };
    match by_label.as_slice() {
        [device_id] => return Ok(Some(device_id.clone())),
        [] => {}
        _ => {
            tracing::warn!(spec, "device label matches multiple device rows");
            return Ok(None);
        }
    }
    if spec.len() >= 8 && spec.chars().all(|c| c.is_ascii_hexdigit()) {
        let prefix = format!("{}%", spec.to_lowercase());
        let by_prefix: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT device_id FROM devices WHERE device_id LIKE ?1 AND (is_local = 1 OR trusted = 1)",
                )
                .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
            let rows = stmt
                .query_map(rusqlite::params![prefix], |row| row.get(0))
                .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?
        };
        if let [device_id] = by_prefix.as_slice() {
            return Ok(Some(device_id.clone()));
        }
    }
    if let Some(mesh) = db.mesh_context()
        && let Ok(candidates) = mesh.candidates.lock()
    {
        for candidate in candidates.iter() {
            if candidate.device_id.eq_ignore_ascii_case(spec)
                && let Some(ref key_hex) = candidate.mesh_public_key_hex
                && let Some(mesh_id) = candidate_device_id(key_hex).map(|id| id.to_hex())
            {
                let matched: Option<String> = conn
                    .query_row(exact_sql, rusqlite::params![mesh_id], |row| row.get(0))
                    .optional()
                    .map_err(|error| SqliteError::Other(format!("device resolve: {error}")))?;
                if matched.is_some() {
                    return Ok(matched);
                }
            }
        }
    }
    Ok(None)
}

/// Where `definition` should fire, from this device's point of view. A
/// built-in id is always local: its `device:` pin is ignored with a warning,
/// matching [`sweep_emit`].
pub fn fire_target(db: &impl MeshDbHost, definition: &impl PartyTargetSpec) -> FireTarget {
    let Some(spec) = definition_device_spec(definition) else {
        return FireTarget::Local;
    };
    if is_waterfall(&spec) {
        if let Ok(Some(target)) = resolve_waterfall_device(db, definition.party_id()) {
            return classify_resolved_target(db, target, definition.party_id());
        }
        return FireTarget::Local;
    }
    let resolved = match resolve_device(db, &spec) {
        Ok(resolved) => resolved,
        Err(error) => {
            tracing::warn!(party = %definition.party_id(), %error, "device target resolution failed");
            return FireTarget::Unresolved(spec);
        }
    };
    let Some(target) = resolved else {
        if is_always_on(&spec) && always_on_falls_to_this_mac(db, definition.party_id()) {
            return FireTarget::Local;
        }
        return FireTarget::Unresolved(spec);
    };
    // Local when the target matches EITHER identity surface: the devices
    // table's is_local row, or the mesh signing identity. The two can
    // disagree - PT1 carried a stale is_local id after an identity change,
    // so a pin naming its true wire id resolved Remote on PT1 itself and
    // the schedule fired nowhere.
    classify_resolved_target(db, target, definition.party_id())
}

/// Where a fire lands when the caller names the device explicitly
/// (`proxy party fire -d <label|id>`): the manifest's `device:` pin is
/// bypassed for this one firing. The spec resolves like a manifest pin -
/// device id, label, or unique hex prefix against trusted rows.
pub fn fire_target_for_device(db: &impl MeshDbHost, spec: &str, party_id: &str) -> FireTarget {
    if is_waterfall(spec) {
        if let Ok(Some(target)) = resolve_waterfall_device(db, party_id) {
            return classify_resolved_target(db, target, party_id);
        }
        return FireTarget::Local;
    }
    let resolved = match resolve_device(db, spec) {
        Ok(resolved) => resolved,
        Err(error) => {
            tracing::warn!(party = %party_id, %error, "device override resolution failed");
            return FireTarget::Unresolved(spec.to_string());
        }
    };
    let Some(target) = resolved else {
        if is_always_on(spec) && always_on_falls_to_this_mac(db, party_id) {
            return FireTarget::Local;
        }
        return FireTarget::Unresolved(spec.to_string());
    };
    classify_resolved_target(db, target, party_id)
}

/// True when `candidate_hex` matches either local identity surface: the active
/// mesh signing key or any `devices` row flagged `is_local = 1`.
pub(super) fn is_local_device_id(
    db: &impl MeshDbHost,
    candidate_hex: &str,
) -> Result<bool, SqliteError> {
    if let Some(mesh) = db.mesh_context()
        && mesh
            .identity
            .device_id_hex()
            .eq_ignore_ascii_case(candidate_hex)
    {
        return Ok(true);
    }
    Ok(db
        .sqlite_conn()
        .query_row(
            "SELECT 1 FROM devices WHERE is_local = 1 AND LOWER(device_id) = LOWER(?1) LIMIT 1",
            [candidate_hex],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("local device query: {error}")))?
        .is_some())
}

/// Classify a `party_dispatch.fired_on_device` stamp against both local
/// identity surfaces (mesh signing identity and `devices.is_local = 1`).
pub fn run_owner_for_stamp(db: &impl MeshDbHost, stamp: Option<&str>) -> RunOwner {
    let Some(raw) = stamp.map(str::trim).filter(|value| !value.is_empty()) else {
        return RunOwner::Unstamped;
    };
    let normalized = raw.to_ascii_lowercase();
    match is_local_device_id(db, &normalized) {
        Ok(true) => RunOwner::Local,
        Ok(false) => RunOwner::Remote(normalized),
        Err(error) => {
            tracing::warn!(%error, "run owner local device lookup failed");
            RunOwner::Remote(normalized)
        }
    }
}

/// Resolve [`RunOwner`] from a parsed conversation `metadata` JSON value.
pub fn conversation_run_owner(db: &impl MeshDbHost, metadata: &serde_json::Value) -> RunOwner {
    run_owner_for_stamp(
        db,
        metadata
            .pointer("/party_dispatch/fired_on_device")
            .and_then(serde_json::Value::as_str),
    )
}

/// Local when the resolved target matches either identity surface (the mesh
/// signing identity or the `devices` table's `is_local` row), otherwise Remote.
/// See the comment in [`fire_target`] for why both are checked.
fn classify_resolved_target(db: &impl MeshDbHost, target: String, party_id: &str) -> FireTarget {
    match is_local_device_id(db, &target) {
        Ok(true) => FireTarget::Local,
        Ok(false) => FireTarget::Remote(target),
        Err(error) => {
            tracing::warn!(party = %party_id, %error, "local device lookup failed");
            FireTarget::Remote(target)
        }
    }
}

/// The scheduler seam: whether the local recurrence tick should fire this
/// definition. See [`local_fire_skip_reason`] for the cases.
pub fn should_fire_locally(
    db: &impl MeshDbHost,
    data_root: &Path,
    definition: &impl PartyTargetSpec,
) -> bool {
    local_fire_skip_reason(db, data_root, definition).is_none()
}

/// Single source of truth for which Mac owns interactive turns and replicated
/// mesh wakes for a conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConversationOwner {
    Here,
    There(String),
}

fn is_trusted_peer(db: &impl MeshDbHost, peer_hex: &str) -> bool {
    db.device_key_is_trusted(peer_hex).unwrap_or(false)
}

/// Whether `peer_hex` currently has a live mesh link from this Mac.
pub fn is_peer_linked(db: &impl MeshDbHost, peer_hex: &str) -> bool {
    let Some(mesh) = db.mesh_context() else {
        return false;
    };
    crate::DeviceId::from_hex(peer_hex)
        .ok()
        .and_then(|peer_id| {
            mesh.links
                .lock()
                .ok()
                .map(|links| links.contains_key(&peer_id))
        })
        .unwrap_or(false)
}

fn owner_from_resolved_target(target: FireTarget) -> ConversationOwner {
    match target {
        FireTarget::Remote(peer_hex) => ConversationOwner::There(peer_hex),
        FireTarget::Local | FireTarget::Unresolved(_) => ConversationOwner::Here,
    }
}

/// Single precedence for standing party ownership shared with scheduled fires:
/// explicit `device:` pin -> configured `always_on` Mac -> replicated
/// `party_files` author -> `Here`.
pub fn scheduled_owner(db: &impl MeshDbHost, def: &impl PartyTargetSpec) -> ConversationOwner {
    if db.mesh_context().is_none() {
        return ConversationOwner::Here;
    }
    if definition_device_spec(def).is_some() {
        return match fire_target(db, def) {
            FireTarget::Local => ConversationOwner::Here,
            FireTarget::Remote(target) | FireTarget::Unresolved(target) => {
                ConversationOwner::There(target)
            }
        };
    }
    if let Ok(Some(always_on_id)) = always_on_device(db) {
        return owner_from_resolved_target(classify_resolved_target(
            db,
            always_on_id,
            def.party_id(),
        ));
    }
    if let Some(author_hex) = super::row_author_device_hex(db, def.party_id()) {
        return owner_from_resolved_target(classify_resolved_target(
            db,
            author_hex,
            def.party_id(),
        ));
    }
    ConversationOwner::Here
}

/// Resolve the owner of a standing party definition by id.
pub fn party_owner(db: &impl MeshDbHost, party_id: &str) -> ConversationOwner {
    if db.mesh_context().is_none() {
        return ConversationOwner::Here;
    }
    let Some(cfg): Option<String> = db
        .sqlite_conn()
        .query_row(
            "SELECT config_json FROM party_definitions WHERE id = ?1",
            rusqlite::params![party_id],
            |row| row.get(0),
        )
        .optional()
        .ok()
        .flatten()
    else {
        return ConversationOwner::Here;
    };
    scheduled_owner(db, &(party_id.to_string(), cfg))
}

/// Resolve conversation owner directly from already-loaded metadata JSON,
/// memoizing per-party definition lookups and checking a pre-resolved local
/// device hex before hitting `devices`.
pub fn conversation_owner_from_metadata(
    db: &impl MeshDbHost,
    metadata_raw: Option<&str>,
    local_hex: Option<&str>,
    party_owner_cache: &mut std::collections::HashMap<String, ConversationOwner>,
) -> ConversationOwner {
    if db.mesh_context().is_none() {
        return ConversationOwner::Here;
    }
    let Some(metadata) =
        metadata_raw.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
    else {
        return ConversationOwner::Here;
    };
    let stamped = metadata
        .pointer("/party_dispatch/fired_on_device")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let run_owner = match stamped {
        Some(stamp) if local_hex.is_some_and(|local| local.eq_ignore_ascii_case(stamp)) => {
            RunOwner::Local
        }
        other => run_owner_for_stamp(db, other),
    };
    match run_owner {
        RunOwner::Local => ConversationOwner::Here,
        RunOwner::Remote(peer_hex) => {
            if metadata.get("open_firing").is_some() || is_trusted_peer(db, &peer_hex) {
                ConversationOwner::There(peer_hex)
            } else {
                ConversationOwner::Here
            }
        }
        RunOwner::Unstamped => {
            let Some(party_id) = metadata
                .get("party_id")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|id| !id.is_empty())
            else {
                return ConversationOwner::Here;
            };
            if let Some(cached) = party_owner_cache.get(party_id) {
                return cached.clone();
            }
            let owner = party_owner(db, party_id);
            party_owner_cache.insert(party_id.to_string(), owner.clone());
            owner
        }
    }
}

/// Determine whether this Mac (`Here`) or a concrete peer Mac (`There(hex)`)
/// owns interactive turns and mesh wakes for `conversation_id`.
pub fn conversation_owner(db: &impl MeshDbHost, conversation_id: &str) -> ConversationOwner {
    if db.mesh_context().is_none() {
        return ConversationOwner::Here;
    }
    let Some(meta): Option<Option<String>> = db
        .sqlite_conn()
        .query_row(
            "SELECT metadata FROM conversations WHERE id = ?1",
            rusqlite::params![conversation_id],
            |row| row.get(0),
        )
        .optional()
        .ok()
    else {
        return ConversationOwner::Here;
    };
    let local_hex = local_device_hex(db).ok().flatten();
    let mut cache = std::collections::HashMap::new();
    conversation_owner_from_metadata(db, meta.as_deref(), local_hex.as_deref(), &mut cache)
}

pub fn remote_owner_for_conversation(
    db: &impl MeshDbHost,
    conversation_id: &str,
) -> Option<String> {
    match conversation_owner(db, conversation_id) {
        ConversationOwner::There(peer_hex) => Some(peer_hex),
        ConversationOwner::Here => None,
    }
}

/// Why the local recurrence tick must not fire this definition, or `None`
/// when it may: `pinned to <label>` for a definition targeting another device
/// (skipped with a report line, never an error, so `run_recurrence_tick`
/// needs exactly one extra filter clause), `unknown device <spec>` for an
/// explicit target this instance cannot resolve (fails closed: running on no
/// device is recoverable, while running on the wrong device violates the
/// user's routing choice and can duplicate work), and `mesh replica` for a
/// device-less definition materialized from the mesh ([`replica_here`]: rows
/// authored elsewhere, marker as the tie-break cache) - only the author's
/// copy fires, so a party replicated to N devices still runs exactly once.
/// The tick records the reason on the definition for the definitions
/// surface.
pub fn local_fire_skip_reason(
    db: &impl MeshDbHost,
    data_root: &Path,
    definition: &impl PartyTargetSpec,
) -> Option<String> {
    let folder = data_root.join("parties").join(definition.party_id());
    if definition_device_spec(definition).is_none() {
        match always_on_device(db) {
            Ok(Some(always_on_id)) => {
                return match classify_resolved_target(db, always_on_id, definition.party_id()) {
                    FireTarget::Local => None,
                    FireTarget::Remote(target) => {
                        let label = device_label(db, &target).unwrap_or(target);
                        Some(format!("pinned to {label}"))
                    }
                    FireTarget::Unresolved(spec) => Some(format!("unknown device {spec}")),
                };
            }
            Ok(None) => match super::row_author_device_hex(db, definition.party_id()) {
                Some(author_hex) => {
                    return if is_local_device_id(db, &author_hex).unwrap_or(false) {
                        None
                    } else {
                        tracing::debug!(
                            party = %definition.party_id(),
                            "Standing party is a mesh replica here; skipping local fire"
                        );
                        Some("mesh replica".to_string())
                    };
                }
                None if !always_on_falls_to_this_mac(db, definition.party_id()) => {
                    return Some("no always-on Mac configured".to_string());
                }
                None => return None,
            },
            Err(_) => {}
        }
    }
    if definition_device_spec(definition).is_none()
        && replica_here(db, &folder, definition.party_id())
    {
        tracing::debug!(
            party = %definition.party_id(),
            "Standing party is a mesh replica here; skipping local fire"
        );
        return Some("mesh replica".to_string());
    }
    match fire_target(db, definition) {
        FireTarget::Local => None,
        FireTarget::Remote(target) => {
            tracing::info!(
                party = %definition.party_id(),
                target = %target,
                "Standing party targets another device; skipping local fire"
            );
            let label = device_label(db, &target).unwrap_or(target);
            Some(format!("pinned to {label}"))
        }
        FireTarget::Unresolved(spec) => {
            tracing::debug!(
                party = %definition.party_id(),
                device = %spec,
                "Standing party targets an unknown device; skipping local fire"
            );
            Some(format!("unknown device {spec}"))
        }
    }
}

/// The `device:` value out of raw `party.yaml` text, read as plain YAML so
/// this works on folder files and replicated row bytes alike.
pub(super) fn device_spec_of(raw: &str) -> Option<String> {
    let value: serde_yaml::Value = serde_yaml::from_str(raw).ok()?;
    value
        .get("device")
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        .filter(|spec| !spec.is_empty())
        .map(str::to_string)
}

pub(super) fn stored_job_device_specs(rows: &BTreeMap<String, (Vec<u8>, u32)>) -> Vec<String> {
    rows.iter()
        .filter(|(path, _)| path.starts_with("jobs/") && path.ends_with(".json"))
        .filter_map(|(_, (content, _))| serde_json::from_slice::<serde_json::Value>(content).ok())
        .filter_map(|document| {
            document
                .get("device")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|device| !device.is_empty())
                .map(str::to_string)
        })
        .collect()
}
