//! Row-store reconcile sweep (the proxy.db counterpart of [`super::trellis`]'s
//! `reconcile`): re-mint an op for any live row of a replicated table the log
//! does not already describe as it now stands. This is both the one-shot
//! backfill that puts pre-mesh rows on the wire and the safety net for writes
//! that bypassed emission (snapshot merges, migrations). Divergence is decided
//! by comparing images, not timestamps -- a pure function of observable state --
//! so the sweep is idempotent: a second pass over a covering log changes
//! nothing.
//!
//! Tombstone rule: a live row whose newest logged op is a `Delete` is *not*
//! re-minted -- the sweep finishes the delete locally instead. Emission is
//! transactional with every sanctioned write, so a sanctioned re-create always
//! leaves an `Upsert` as the newest op; a live row under a tombstone can only
//! be an out-of-band resurrection (an additive snapshot merge replaying a row
//! the user has since deleted). Re-minting would stamp that stale row with a
//! fresh HLC and make the resurrection the LWW winner mesh-wide; deleting it
//! restores agreement with the already-replicated tombstone, with no new op
//! (peers hold the tombstone). A device holding a genuinely newer re-create
//! still wins later through its own upsert op under LWW.
//!
//! Since the oplog moved into the attached oplog.db, this sweep is also the
//! healer for cross-file commit tears (rows in proxy.db, ops in oplog.db;
//! WAL commits are atomic per file, not across them). Row-survives-op is the
//! by-design direction: re-mint, the write survives. Op-survives-row
//! converges to the pre-write image -- the crash swallowed the write, same as
//! a single-file crash-loss -- except on the remote-apply path, where the row
//! image belongs to a peer; that path pins its tear direction instead by
//! running `main` at `synchronous = FULL` on the store connection
//! ([`crate::mesh::store::ProxyDbStore::try_new`]).
//!
//! The one state where re-minting is WRONG is a restore: backups exclude the
//! log, so a restored device has every row Uncovered at once, and sweeping
//! immediately would stamp pre-restore images with fresh HLCs that beat the
//! fleet's newer writes. [`restore_backfill_gate_open`] holds the boot sweep
//! until pull catch-up makes Uncovered mean local-only again.

#[allow(unused_imports)]
use super::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use crate::{DeviceId, DeviceIdentity, NodeClock};
use rusqlite::{OptionalExtension, params};

use super::emit::{self, OpBatch};
use super::host::{MeshDbHost, MeshPoolHost};
use super::op::{Column, STORE_ID, row_pk_of};
use super::oplog;
use crate::sqlite::SqliteError;

/// How long a restored device with unreachable peers holds the backfill sweep
/// before proceeding anyway -- the offline-solo case must still backfill.
const RESTORE_GATE_TIMEOUT: chrono::Duration = chrono::Duration::minutes(10);

use crate::sqlite::rows::{
    CHUNK_ROWS, RowDivergence, delete_row, key_fields, read_row_images_chunk, row_divergence,
    table_key_page,
};
pub use crate::sqlite::rows::{
    ROW_RECONCILE_REPAIR_VERSION, RowReconcileCursor, RowReconcilePhase, RowSweep, RowSweepStep,
};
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

fn load_row_reconcile_cursor(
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

fn save_row_reconcile_cursor(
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
            .prepare("SELECT device_id FROM devices WHERE trusted = 1 AND device_id != ?1")
            .map_err(|e| SqliteError::Other(format!("restore gate peers prepare: {e}")))?;
        let rows = stmt
            .query_map(params![local_device.to_hex()], |row| row.get(0))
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
const REPLICATED_TABLES: &[(&str, &[&str])] = &[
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

const CHUNK_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
const CHUNK_PAUSE_UNDER_PRESSURE: std::time::Duration = std::time::Duration::from_millis(250);
const CONTENTION_RETRY_START: std::time::Duration = std::time::Duration::from_millis(25);
const CONTENTION_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(2);
const CONTENTION_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

enum RowPage {
    Advanced {
        cursor: RowReconcileCursor,
        minted: usize,
        deleted: usize,
    },
    Complete,
    Deferred,
}

/// Sweep every replicated table: mint a fresh full-row upsert for each live row
/// with no covering op or a covering upsert whose image diverges, and finish
/// the delete for each live row shadowed by a retained `Delete` tombstone (see
/// the module doc for why the tombstone wins). Tombstones are finished across
/// *all* tables before anything is minted: a finish's FK cascade deletes rows,
/// and minting first would let a cascade invalidate an image this same sweep
/// already put on the wire (a self-referencing parent like
/// `conversations.parent_id` can tombstone-cascade a child re-minted one chunk
/// earlier, leaving peers with a resurrected orphan the local store no longer
/// holds). The caller owns the mesh gate: this takes the attached
/// identity/clock, so with mesh off it is never invoked.
pub fn reconcile_rows(
    db: &impl MeshDbHost,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowSweep, SqliteError> {
    let mut sweep = RowSweep::default();
    let mut cursor = RowReconcileCursor::initial();
    loop {
        let page = db.with_immediate_transaction("mesh_row_reconcile", || {
            let conn = db.sqlite_conn();
            if super::store::has_pending_row_projection_work(conn)? {
                return Ok(RowPage::Deferred);
            }
            reconcile_row_page(conn, &cursor, identity, clock)
        })?;
        match page {
            RowPage::Advanced {
                cursor: next,
                minted,
                deleted,
            } => {
                cursor = next;
                sweep.minted += minted;
                sweep.deleted += deleted;
            }
            RowPage::Complete => {
                db.reconcile_skillset_files()?;
                return Ok(sweep);
            }
            RowPage::Deferred => {
                sweep.deferred = true;
                return Ok(sweep);
            }
        }
    }
}

/// [`reconcile_rows`] for the boot sweep: same two-phase pass, but each chunk
/// checks a connection out of `pool` and returns it, then pauses, before the
/// next chunk. On a large oplog the sweep runs for hours; holding one pooled
/// connection across it pinned a pool row for the whole run, and the tight
/// per-chunk write-mutex loop starved every interactive writer (fanout,
/// party dispatch) behind the unfair mutex. Per-chunk checkout plus the pause
/// bounds any single hold to one chunk and lets waiters interleave.
pub fn reconcile_rows_pooled(
    pool: &impl MeshPoolHost,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowSweep, SqliteError> {
    let mut sweep = RowSweep::default();
    loop {
        let step = retry_contention(|| reconcile_rows_pooled_step(pool, identity, clock))?;
        match step {
            RowSweepStep::Advanced { minted, deleted } => {
                sweep.minted += minted;
                sweep.deleted += deleted;
                pause_between_chunks(pool);
            }
            RowSweepStep::Complete => return Ok(sweep),
            RowSweepStep::Deferred => {
                sweep.deferred = true;
                return Ok(sweep);
            }
        }
    }
}

/// Process exactly one persisted keyset page without sleeping or retrying.
/// The async supervisor owns backoff and cancellation; keeping this call
/// finite prevents a GrandCentral runtime from retaining immortal blocking
/// workers during teardown.
pub fn reconcile_rows_pooled_step(
    pool: &impl MeshPoolHost,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowSweepStep, SqliteError> {
    let db = pool.get()?;
    if super::store::has_pending_row_projection_work(db.sqlite_conn())? {
        return Ok(RowSweepStep::Deferred);
    }
    let page = db.with_immediate_transaction("mesh_row_reconcile", || {
        let conn = db.sqlite_conn();
        if super::store::has_pending_row_projection_work(conn)? {
            return Ok(RowPage::Deferred);
        }
        let cursor = load_row_reconcile_cursor(conn)?;
        let page = reconcile_row_page(conn, &cursor, identity, clock)?;
        match &page {
            RowPage::Advanced { cursor, .. } => save_row_reconcile_cursor(conn, cursor)?,
            RowPage::Complete => mark_row_reconcile_complete(conn)?,
            RowPage::Deferred => {}
        }
        Ok(page)
    })?;
    if matches!(page, RowPage::Complete) {
        db.reconcile_skillset_files()?;
    }
    Ok(match page {
        RowPage::Advanced {
            minted, deleted, ..
        } => RowSweepStep::Advanced { minted, deleted },
        RowPage::Complete => RowSweepStep::Complete,
        RowPage::Deferred => RowSweepStep::Deferred,
    })
}

/// Process one bounded keyset page inside the caller's immediate transaction.
/// The page read, row repair, and next cursor commit atomically, so a crash
/// repeats at most one idempotent page and a concurrent projector can never
/// slip between classification and repair.
fn reconcile_row_page(
    conn: &rusqlite::Connection,
    cursor: &RowReconcileCursor,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowPage, SqliteError> {
    if cursor.table_index == REPLICATED_TABLES.len() {
        return match cursor.phase {
            RowReconcilePhase::Tombstones => Ok(RowPage::Advanced {
                cursor: RowReconcileCursor {
                    phase: RowReconcilePhase::Mint,
                    ..RowReconcileCursor::initial()
                },
                minted: 0,
                deleted: 0,
            }),
            RowReconcilePhase::Mint => Ok(RowPage::Complete),
        };
    }

    let (table, key_cols) = REPLICATED_TABLES[cursor.table_index];
    let keys = table_key_page(conn, table, key_cols, &cursor.after, CHUNK_ROWS)?;
    if keys.is_empty() {
        let mut next = cursor.clone();
        next.table_index += 1;
        next.after.clear();
        return Ok(RowPage::Advanced {
            cursor: next,
            minted: 0,
            deleted: 0,
        });
    }

    let (minted, deleted) = match cursor.phase {
        RowReconcilePhase::Tombstones => {
            let mut deleted = 0;
            for_each_live_row(
                conn,
                table,
                key_cols,
                &keys,
                |conn, key, _, _, divergence| {
                    if matches!(divergence, RowDivergence::Tombstoned) {
                        delete_row(conn, table, key)?;
                        deleted += 1;
                    }
                    Ok(())
                },
            )?;
            (0, deleted)
        }
        RowReconcilePhase::Mint => {
            let local_device = identity.device_id();
            let mut batch = OpBatch::new();
            for_each_live_row(
                conn,
                table,
                key_cols,
                &keys,
                |conn, key, live, head, divergence| {
                    if matches!(divergence, RowDivergence::Uncovered)
                        && !skip_derived_row(conn, table, &live, head, local_device)?
                    {
                        let mut live = live;
                        emit::strip_device_local_columns(table, &mut live);
                        batch.upsert(table, key_fields(key), live);
                    }
                    Ok(())
                },
            )?;
            let minted = batch.len();
            if !batch.is_empty() {
                emit::emit(conn, identity, clock, &batch)?;
            }
            (minted, 0)
        }
    };

    let mut next = cursor.clone();
    next.after = keys.last().cloned().unwrap_or_default();
    Ok(RowPage::Advanced {
        cursor: next,
        minted,
        deleted,
    })
}

fn retry_contention<T>(
    mut operation: impl FnMut() -> Result<T, SqliteError>,
) -> Result<T, SqliteError> {
    retry_contention_with_budget(CONTENTION_RETRY_BUDGET, &mut operation)
}

fn retry_contention_with_budget<T>(
    budget: std::time::Duration,
    mut operation: impl FnMut() -> Result<T, SqliteError>,
) -> Result<T, SqliteError> {
    let started = std::time::Instant::now();
    let mut delay = CONTENTION_RETRY_START;
    let mut attempt = 0u32;
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(error) if error.is_transient_database_contention() => {
                attempt = attempt.saturating_add(1);
                if started.elapsed() >= budget {
                    return Err(SqliteError::Other(format!(
                        "Row backfill exhausted its database contention retry budget after {attempt} attempts: {error}"
                    )));
                }
                tracing::debug!(
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    %error,
                    "Row backfill yielded to database contention"
                );
                std::thread::sleep(delay.min(budget.saturating_sub(started.elapsed())));
                delay = delay.saturating_mul(2).min(CONTENTION_RETRY_MAX);
            }
            Err(error) => return Err(error),
        }
    }
}

fn pause_between_chunks(pool: &impl MeshPoolHost) {
    let pause = if pool.pool_under_pressure() {
        CHUNK_PAUSE_UNDER_PRESSURE
    } else {
        CHUNK_PAUSE
    };
    std::thread::sleep(pause);
}

fn col_text<'a>(columns: &'a [Column], name: &str) -> Option<&'a str> {
    columns
        .iter()
        .find_map(|col| match (col.name.as_str(), &col.value) {
            (n, super::op::Scalar::Text(val)) if n == name => Some(val.as_str()),
            _ => None,
        })
}

/// Skip CDN/registry rows, shipped file rows whose head is absent or
/// CDN/registry, and peer-originated `:self` participant placeholders so boot
/// backfill never stamps derived or local-only rows with a fresh HLC.
fn skip_derived_row(
    conn: &rusqlite::Connection,
    table: &str,
    live: &[Column],
    head: Option<&[u8]>,
    local_device: DeviceId,
) -> Result<bool, SqliteError> {
    if table == "conversation_participants" {
        // Replicated conversations seed a local-only `:self` placeholder with
        // no oplog head so the originating device's signed participant op wins
        // on arrival. Skip minting that placeholder when another device
        // originated the parent conversation; locally originated pre-oplog
        // conversations still backfill normally.
        if head.is_none()
            && col_text(live, "kind") == Some("self")
            && let Some(conversation_id) = col_text(live, "conversation_id")
        {
            let parent_pk = row_pk_of(&[("id", conversation_id)]);
            if let Some(origin) = oplog::origin_device(conn, STORE_ID, "conversations", &parent_pk)?
            {
                return Ok(origin != local_device);
            }
        }
        return Ok(false);
    }
    let parent_source: Option<String> = if table == "skillset_skills" {
        match col_text(live, "skillset_id") {
            Some(skillset_id) => conn
                .query_row(
                    "SELECT source FROM skillsets WHERE id = ?1",
                    params![skillset_id],
                    |row| row.get(0),
                )
                .optional()?,
            None => None,
        }
    } else {
        None
    };
    let source = col_text(live, "source").or(parent_source.as_deref());
    let origin_table = if table == "skillset_skills" {
        "skillsets"
    } else {
        table
    };
    if matches!(
        (origin_table, source),
        ("agents" | "agent_loadouts", Some("cdn"))
            | ("loadout_skills" | "loadout_skillsets", Some("registry"))
            | ("skillsets", Some("builtin"))
    ) {
        return Ok(true);
    }
    if source != Some("file")
        || !matches!(
            table,
            "agents" | "agent_loadouts" | "loadout_skills" | "loadout_skillsets"
        )
    {
        return Ok(false);
    }
    if let Some(bytes) = head {
        let previous = super::ProxyDbOp::decode(bytes)?;
        let super::Mutation::Upsert { columns } = previous.mutation else {
            return Ok(false);
        };
        let expected = if matches!(table, "loadout_skills" | "loadout_skillsets") {
            "registry"
        } else {
            "cdn"
        };
        if col_text(&columns, "source") != Some(expected) {
            return Ok(false);
        }
    }
    Ok(match table {
        "agents" => col_text(live, "id").is_some_and(is_builtin_agent_id_default),
        "agent_loadouts" => is_shipped_loadout_name_default(
            col_text(live, "agent_id").unwrap_or_default(),
            col_text(live, "name").unwrap_or_default(),
        ),
        "loadout_skills" | "loadout_skillsets" => {
            let Some(id) = col_text(live, "loadout_id") else {
                return Ok(false);
            };
            let parent: Option<Vec<u8>> = conn.query_row(
                "SELECT payload FROM oplog_db.oplog_heads WHERE store_id=?1 AND table_name='agent_loadouts' AND row_pk=?2",
                params![STORE_ID, row_pk_of(&[("id", id)])], |row| row.get(0),
            ).optional()?;
            match parent {
                None => true,
                Some(bytes) => matches!(super::ProxyDbOp::decode(&bytes)?.mutation,
                    super::Mutation::Upsert { columns } if col_text(&columns, "source") == Some("cdn")),
            }
        }
        _ => false,
    })
}

/// Visit each still-live row of `chunk` with its image and divergence. A row
/// deleted since the scan (or by a tombstone finish's FK cascade earlier in
/// this sweep) is skipped: its delete owns the log.
fn for_each_live_row(
    conn: &rusqlite::Connection,
    table: &str,
    key_cols: &[&str],
    chunk: &[Vec<String>],
    mut visit: impl FnMut(
        &rusqlite::Connection,
        &[(&str, &str)],
        Vec<Column>,
        Option<&[u8]>,
        &RowDivergence,
    ) -> Result<(), SqliteError>,
) -> Result<(), SqliteError> {
    let keys: Vec<Vec<(&str, &str)>> = chunk
        .iter()
        .map(|key_vals| {
            key_cols
                .iter()
                .zip(key_vals)
                .map(|(col, val)| (*col, val.as_str()))
                .collect()
        })
        .collect();
    let row_pks: Vec<String> = keys.iter().map(|key| row_pk_of(key)).collect();
    let row_pk_refs: Vec<&str> = row_pks.iter().map(String::as_str).collect();
    let newest = oplog::newest_ops_in_store(conn, STORE_ID, table, &row_pk_refs)?;
    let mut live_rows = read_row_images_chunk(conn, table, key_cols, chunk)?;

    for (key, row_pk) in keys.iter().zip(&row_pks) {
        let Some(live) = live_rows.remove(row_pk) else {
            continue;
        };
        let newest_bytes = newest.get(row_pk).map(Vec::as_slice);
        let divergence = row_divergence(newest_bytes, &live, emit::volatile_columns(table))?;
        visit(conn, key, live, newest_bytes, &divergence)?;
    }
    Ok(())
}

pub const RESTORE_BACKFILL_MARKER_KEY: &str = "mesh.restore_backfill_pending";
pub const ROW_RECONCILE_VERSION_KEY: &str = "mesh.row_reconcile_repair_version";
pub const ROW_RECONCILE_CURSOR_KEY: &str = "mesh.row_reconcile_cursor";

fn is_builtin_agent_id_default(id: &str) -> bool {
    matches!(id, "proxy" | "the-mogul" | "my-quant" | "the-savant")
}

fn is_shipped_loadout_name_default(_agent_id: &str, name: &str) -> bool {
    name == "Default"
}
