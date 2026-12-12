//! Cursor persistence, completion markers, restore backfill gate, and table order.

use rusqlite::{OptionalExtension, params};

use crate::DeviceId;
use crate::mesh_sync::MeshDbHost;
use crate::sqlite::SqliteError;
use crate::sqlite::rows::{ROW_RECONCILE_REPAIR_VERSION, RowReconcileCursor};

const RESTORE_GATE_TIMEOUT: chrono::Duration = chrono::Duration::minutes(10);

/// A pairing awaiting feed confirmation: wait for its drain, but grant no authority.
pub use crate::sqlite::TRUST_SUSPENDED;

/// Whether this device has completed the current row-store repair. A restore
/// marker always wins over the completion marker; old snapshots can contain a
/// copied `schema_meta` value, while their oplog was intentionally excluded.
pub fn row_reconcile_complete(conn: &rusqlite::Connection) -> Result<bool, SqliteError> {
    let restore_pending: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM app_config WHERE key = ?1)",
            params![RESTORE_BACKFILL_MARKER_KEY],
            |row| row.get(0),
        )
        .map_err(|e| SqliteError::Other(format!("row reconcile restore marker read: {e}")))?;
    if restore_pending {
        return Ok(false);
    }
    let recorded: Option<String> = conn
        .query_row(
            "SELECT value FROM schema_meta WHERE key = ?1 LIMIT 1",
            params![ROW_RECONCILE_VERSION_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| SqliteError::Other(format!("row reconcile version read: {e}")))?;
    Ok(recorded
        .and_then(|raw| raw.parse::<u32>().ok())
        .is_some_and(|version| version >= ROW_RECONCILE_REPAIR_VERSION))
}

pub fn mark_row_reconcile_complete(conn: &rusqlite::Connection) -> Result<(), SqliteError> {
    conn.execute(
        "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![
            ROW_RECONCILE_VERSION_KEY,
            ROW_RECONCILE_REPAIR_VERSION.to_string()
        ],
    )
    .map_err(|e| SqliteError::Other(format!("row reconcile version write: {e}")))?;
    conn.execute(
        "DELETE FROM schema_meta WHERE key = ?1",
        params![ROW_RECONCILE_CURSOR_KEY],
    )
    .map_err(|e| SqliteError::Other(format!("row reconcile cursor clear: {e}")))?;
    Ok(())
}

pub(super) fn load_row_reconcile_cursor(
    conn: &rusqlite::Connection,
) -> Result<RowReconcileCursor, SqliteError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM schema_meta WHERE key = ?1 LIMIT 1",
            params![ROW_RECONCILE_CURSOR_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| SqliteError::Other(format!("row reconcile cursor read: {e}")))?;
    let Some(raw) = raw else {
        return Ok(RowReconcileCursor::initial());
    };
    match serde_json::from_str::<RowReconcileCursor>(&raw) {
        Ok(cursor) if cursor.is_valid(REPLICATED_TABLES) => Ok(cursor),
        Ok(_) => {
            tracing::warn!("Ignoring stale or invalid row reconcile cursor");
            Ok(RowReconcileCursor::initial())
        }
        Err(error) => {
            tracing::warn!(%error, "Ignoring unreadable row reconcile cursor");
            Ok(RowReconcileCursor::initial())
        }
    }
}

pub(super) fn save_row_reconcile_cursor(
    conn: &rusqlite::Connection,
    cursor: &RowReconcileCursor,
) -> Result<(), SqliteError> {
    let value = serde_json::to_string(cursor)
        .map_err(|e| SqliteError::Other(format!("row reconcile cursor encode: {e}")))?;
    conn.execute(
        "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![ROW_RECONCILE_CURSOR_KEY, value],
    )
    .map_err(|e| SqliteError::Other(format!("row reconcile cursor write: {e}")))?;
    Ok(())
}

/// Whether the boot backfill sweep may run, given the restore marker
/// ([`RESTORE_BACKFILL_MARKER_KEY`]).
///
/// A restored device boots with rows and an empty log; the unconditional
/// sweep would re-mint every restored row at FRESH HLCs, beating peers'
/// genuinely newer pre-restore writes at LWW and resurrecting fleet-deleted
/// rows (their tombstones died with the excluded log). So while the marker is
/// set, the sweep waits until every trusted peer has completed a pull drain
/// AFTER the marker was stamped -- a drain runs to the peer's head, so its
/// pre-restore history has landed and every still-Uncovered row is genuinely
/// local-only. The gate then clears the marker and opens. Two escapes keep it
/// bounded: a device with no pairings opens immediately (there is no fleet to
/// converge from), and unreachable peers stop blocking after
/// [`RESTORE_GATE_TIMEOUT`] -- an offline restore still backfills, accepting
/// the pre-gate semantics for whatever that device re-joins later.
pub fn restore_backfill_gate_open(
    db: &impl MeshDbHost,
    local_device: &DeviceId,
) -> Result<bool, SqliteError> {
    let key = RESTORE_BACKFILL_MARKER_KEY;
    let Some(marker) = db.get_app_config(key)? else {
        return Ok(true);
    };
    let Ok(marked_at) = chrono::DateTime::parse_from_rfc3339(&marker) else {
        // An unreadable stamp cannot be aged; re-stamp it so the timeout is
        // measured from now instead of opening the gate on garbage.
        db.set_app_config(key, &chrono::Utc::now().to_rfc3339())?;
        return Ok(false);
    };
    let conn = db.sqlite_conn();
    let peers: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT device_id FROM devices WHERE trusted IN (1, ?2) AND device_id != ?1")
            .map_err(|e| SqliteError::Other(format!("restore gate peers prepare: {e}")))?;
        let rows = stmt
            .query_map(params![local_device.to_hex(), TRUST_SUSPENDED], |row| {
                row.get(0)
            })
            .map_err(|e| SqliteError::Other(format!("restore gate peers query: {e}")))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| SqliteError::Other(format!("restore gate peers row: {e}")))?
    };
    let marker_stamp = marked_at.to_utc().to_rfc3339();
    let all_caught_up = peers.iter().try_fold(true, |all, peer| {
        let Ok(peer) = DeviceId::from_hex(peer) else {
            return Ok::<bool, SqliteError>(false);
        };
        // RFC3339 UTC stamps compare lexicographically.
        let drained: Option<String> = conn
            .query_row(
                "SELECT drained_at FROM oplog_db.mesh_pull_drains WHERE peer_device_id = ?1",
                params![peer.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SqliteError::Other(format!("restore gate drain read: {e}")))?;
        Ok(all && drained.is_some_and(|at| at > marker_stamp))
    })?;
    let timed_out = chrono::Utc::now() - marked_at.to_utc() > RESTORE_GATE_TIMEOUT;
    if peers.is_empty() || all_caught_up || timed_out {
        if timed_out && !all_caught_up && !peers.is_empty() {
            tracing::warn!(
                peers = peers.len(),
                "restore backfill gate timed out before every peer caught up; sweeping anyway"
            );
        }
        db.delete_app_config(key)?;
        return Ok(true);
    }
    Ok(false)
}

/// Record that a pull drain just ran `peer` to exhaustion (the drain loops
/// until a batch advances nothing, i.e. the peer's current head). Written from
/// the pull driver after every successful drain; the restore gate compares
/// this stamp against the marker to know the peer's pre-restore history has
/// fully landed.
pub fn note_peer_drained(conn: &rusqlite::Connection, peer: &DeviceId) -> Result<(), SqliteError> {
    crate::sqlite::rows::note_peer_drained(conn, peer, &chrono::Utc::now().to_rfc3339())
}

/// The replicated proxy.db tables with their primary-key columns, in
/// topological parent-before-child order so a replica applying a fresh
/// backfill resolves FKs naturally. Cycles inside the party set
/// (conversations <-> items <-> participants) still lean on the apply-side FK
/// suspension, as they do for live emission.
pub(super) const REPLICATED_TABLES: &[(&str, &[&str])] = &[
    // Config roots
    ("formats", &["id"]),
    ("agents", &["id"]),
    ("models", &["id"]),
    ("model_families", &["id"]),
    ("harnesses", &["id"]),
    ("mcps", &["id"]),
    ("skillsets", &["id"]),
    // Config children
    ("format_roles", &["id"]),
    ("agent_loadouts", &["id"]),
    ("default_assignments", &["id"]),
    ("harness_settings_schema", &["id"]),
    ("skillset_skills", &["skillset_id", "skill_slug"]),
    ("loadout_skills", &["loadout_id", "skill_id"]),
    ("loadout_skillsets", &["loadout_id", "skillset_id"]),
    // What the user took off a loadout, so a registry sync on any device
    // leaves it off (see `database::equipment_removals`)
    (
        "loadout_equipment_removals",
        &["loadout_id", "kind", "item_id"],
    ),
    ("thread_source_endpoints", &["id"]),
    ("external_thread_send_receipts", &["client_message_id"]),
    // Device-targeted standing-party folders as rows (see `super::party_files`)
    ("party_files", &["party_id", "path"]),
    // Fleet-replicated Live widget folders as rows (see `super::widget_files`)
    ("widget_files", &["widget_id", "path"]),
    // One replicated manifest row per published Proxy Page (see
    // `crate::pages::manifest`); the bundle bytes travel content-addressed.
    ("page_manifests", &["slug"]),
    // Fleet-visible worksite metadata; paths and leases stay device-local
    ("worksite_metadata", &["worksite_id"]),
    // The address's OAuth server (see `database::oauth`): the edge may hand a
    // request to any of the person's Macs, so what registered, what was let
    // in and the tokens out are known on all of them. No FKs between them.
    ("oauth_clients", &["id"]),
    ("oauth_asks", &["id"]),
    ("proxy_connections", &["id"]),
    ("address_connections", &["id"]),
    // Party set
    ("conversations", &["id"]),
    // Device-targeted schedules and jobs follow their conversation. Every
    // replica sees progress, but only target_device_id is eligible to fire.
    ("conversation_jobs", &["id"]),
    ("conversation_participants", &["id"]),
    ("items", &["id"]),
    ("sequences", &["id"]),
    ("message_attachments", &["id"]),
    ("party_reactions", &["id"]),
];

pub const RESTORE_BACKFILL_MARKER_KEY: &str = "restore.pending_backfill";
pub const ROW_RECONCILE_VERSION_KEY: &str = "mesh.row_reconcile_version";
pub const ROW_RECONCILE_CURSOR_KEY: &str = "mesh.row_reconcile_cursor";
