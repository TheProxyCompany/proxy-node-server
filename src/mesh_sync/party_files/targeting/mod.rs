//! Device targeting and scheduler routing for mesh-replicated standing parties.

use std::collections::BTreeMap;

use rusqlite::OptionalExtension;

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

pub mod ownership;
pub mod waterfall;

pub use ownership::{
    ConversationOwner, RunOwner, conversation_owner, conversation_owner_from_metadata,
    conversation_run_owner, is_peer_linked, local_fire_skip_reason, party_owner,
    remote_owner_for_conversation, run_owner_for_stamp, scheduled_owner, should_fire_locally,
};
pub use waterfall::{
    ALWAYS_ON, WATERFALL, always_on_falls_to_this_mac, fired_by_hand, is_always_on, is_waterfall,
    resolve_waterfall_device,
};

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
