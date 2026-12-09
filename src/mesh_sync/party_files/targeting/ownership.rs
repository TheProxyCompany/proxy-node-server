//! Standing-party run ownership and interactive conversation ownership routing.

use std::path::Path;

use rusqlite::OptionalExtension;

use super::{
    FireTarget, always_on_device, always_on_falls_to_this_mac, classify_resolved_target,
    definition_device_spec, device_label, fire_target, is_local_device_id, local_device_hex,
};
use crate::mesh_sync::host::{MeshDbHost, PartyTargetSpec};
use crate::mesh_sync::party_files::{replica_here, row_author_device_hex};
use crate::sqlite::SqliteError;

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
    if let Some(author_hex) = row_author_device_hex(db, def.party_id()) {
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
            Ok(None) => match row_author_device_hex(db, definition.party_id()) {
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
