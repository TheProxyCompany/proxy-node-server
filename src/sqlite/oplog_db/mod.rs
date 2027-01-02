//! The attached replication-log database (`oplog.db`, schema name `oplog_db`).
//!
//! The oplog family -- the replicated log and the device-local mesh bookkeeping
//! that must stay crash-atomic with it -- lives in its own database file so the
//! log (formerly ~96% of proxy.db) stops dominating proxy.db checkpoints, the
//! page cache, snapshots, and the connection pool. Every pooled connection
//! ATTACHes the sibling `oplog.db` as `oplog_db` at configure time, and every
//! SQL statement touching the family carries the `oplog_db.` schema prefix.
//!
//! ## Placement rule (which tables moved, and why)
//!
//! A table moved here iff it transacts atomically with the log more than with
//! app-state rows. In WAL mode a transaction spanning two attached files is
//! atomic per-file but NOT crash-atomic across files, so any pair of tables
//! whose tear does not heal must share a file:
//!
//! - `oplog`, `oplog_arrivals`, `oplog_heads` -- the log itself, its transport
//!   arrival order (FK to `oplog`, deleted with it in compaction), and its
//!   materialized LWW winners (maintained inside every append transaction,
//!   rebuildable from the log by the heads backfill).
//! - `sync_cursors`, `mesh_relay_cursors`, `mesh_origin_coverage` -- pull
//!   cursors and per-origin claims persisted only after pulled ops are durable
//!   *in the same WAL*. In a separate file a power loss could keep the cursor
//!   and lose the ops, leaving a permanent hole no re-pull ever fills.
//! - `mesh_relay_state`, `mesh_peer_acks` -- the compaction floor advances in
//!   the same transaction as the oplog/arrival deletes; a floor torn from its
//!   deletes either resets every puller or exposes a mid-stream hole, and
//!   neither direction heals. Peer acks are pure serve-side stream bookkeeping
//!   keyed to the same epoch.
//! - `pending_graph_edges`, `trellis_projection_failures`,
//!   `move_callback_fires`, `external_row_pending_ops`,
//!   `external_row_pending_dependencies`, `proxydb_projection_queue`,
//!   `mesh_verified_ops`, `mesh_unverified_ops`
//!   -- durable intents keyed on op ids, written in the same transaction as the
//!   append that logs those ops and read back out of the log after commit. An
//!   op that survives without its intent row silently drops a buffered edge, a
//!   failed graph projection, a move's callbacks, or a deferred
//!   canonicalization, and nothing re-derives them (the gates key on "newly
//!   logged"). An unverified envelope must share the cursor's file so a cursor
//!   can never survive a crash while the deferred envelope it crossed does not.
//!
//! Deliberately NOT here: `app_config` (replicated app table; the retention
//! scan cursor and the coverage primed flag it carries are resume hints with
//! documented re-verification), `schema_meta` (versions proxy.db itself; the
//! heads-backfill flag re-probes heads emptiness), `external_row_id_aliases`
//! (app-derived alias map that also serves app-row paths; its log fold is
//! idempotently re-run -- see `remember_alias`), and `devices` (replicated
//! app-state roster; compaction only reads it, cross-schema, never in a shared
//! write).
//!
//! ## Fresh create and restore
//!
//! [`ensure_oplog_db_schema`] is the fresh-create authority for this file and
//! runs on every schema check, so a data root whose `oplog.db` is missing (a
//! restored snapshot, which deliberately excludes the log; a corrupt log file
//! that was deleted) comes back with empty family tables and rebuilds its log
//! via mesh pull plus the row/graph reconcile sweeps -- the log is the mesh's
//! authority and every family row re-derives from it or from peers.

use rusqlite::Connection;
use std::path::{Path, PathBuf};

use crate::sqlite::SqliteError;

/// The schema name every family statement is prefixed with.
pub const OPLOG_DB_SCHEMA: &str = "oplog_db";

/// The oplog database file that lives beside a proxy.db file. The production
/// root gets `oplog.db`; any other main file name (temp-file tests share one
/// directory) gets a name derived from its own, so two databases never collide
/// on one sibling.
pub fn oplog_db_path(proxy_db_path: &Path) -> PathBuf {
    if proxy_db_path.as_os_str() == ":memory:" {
        return PathBuf::from(":memory:");
    }
    let file_name = proxy_db_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("proxy.db");
    let sibling = if file_name == "proxy.db" {
        "oplog.db".to_string()
    } else {
        format!("{file_name}.oplog.db")
    };
    proxy_db_path.with_file_name(sibling)
}

/// Whether `oplog_db` is already attached on this connection.
pub(super) fn is_attached(conn: &Connection) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare("PRAGMA database_list")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(1)? == OPLOG_DB_SCHEMA {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The file backing this connection's `main` schema, or `None` for an
/// in-memory database.
fn main_db_file(conn: &Connection) -> rusqlite::Result<Option<PathBuf>> {
    let mut stmt = conn.prepare("PRAGMA database_list")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(1)? == "main" {
            let file: String = row.get(2)?;
            return Ok((!file.is_empty()).then(|| PathBuf::from(file)));
        }
    }
    Ok(None)
}

/// Cap WAL file retention at 64 MiB after a checkpoint resets the log so
/// writers truncate oversized WAL files instead of holding multi-GB files open.
pub const WAL_JOURNAL_SIZE_LIMIT_BYTES: i64 = 64 * 1024 * 1024;

/// Attach `oplog.db` as `oplog_db` and mirror the main database's WAL and
/// synchronous settings onto it (busy_timeout, foreign_keys, and
/// wal_autocheckpoint are per-connection and already cover the attached file).
/// Idempotent: an already-attached connection is left alone.
pub fn attach_oplog_db(conn: &Connection, path: &Path) -> rusqlite::Result<()> {
    if is_attached(conn)? {
        return Ok(());
    }
    let target = path.to_string_lossy();
    conn.execute(
        &format!("ATTACH DATABASE ?1 AS {OPLOG_DB_SCHEMA}"),
        [target.as_ref()],
    )?;
    if conn.is_readonly(OPLOG_DB_SCHEMA)? {
        return Ok(());
    }
    let is_fresh_empty = conn
        .query_row(&format!("PRAGMA {OPLOG_DB_SCHEMA}.page_count"), [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap_or(1)
        == 0;
    if is_fresh_empty {
        conn.execute_batch(&format!(
            "PRAGMA {OPLOG_DB_SCHEMA}.auto_vacuum = INCREMENTAL;"
        ))?;
    }
    if target.as_ref() != ":memory:" {
        conn.execute_batch(&format!(
            "PRAGMA {OPLOG_DB_SCHEMA}.journal_mode = WAL;
             PRAGMA {OPLOG_DB_SCHEMA}.synchronous = NORMAL;
             PRAGMA {OPLOG_DB_SCHEMA}.journal_size_limit = {WAL_JOURNAL_SIZE_LIMIT_BYTES};"
        ))?;
    }
    Ok(())
}

/// [`attach_oplog_db`] for a connection whose main file location decides the
/// sibling path -- the seam schema checks and repair paths share, so a raw
/// `Connection::open(proxy.db)` caller gets the attached family without
/// knowing the pool's wiring. An in-memory main gets an in-memory `oplog_db`.
pub fn attach_sibling_oplog_db(conn: &Connection) -> Result<(), SqliteError> {
    let path = main_db_file(conn)
        .map_err(|error| SqliteError::Other(format!("oplog_db: read database list: {error}")))?
        .map(|main| oplog_db_path(&main))
        .unwrap_or_else(|| PathBuf::from(":memory:"));
    attach_oplog_db(conn, &path).map_err(|error| {
        SqliteError::Other(format!("oplog_db: attach '{}': {error}", path.display()))
    })
}

/// Create the family tables in the attached file. Runs on every schema check,
/// which is what lets a missing or deleted `oplog.db` regenerate empty on any
/// database whose version is already current -- the restore path. Oplog query
/// indexes are created only while the log is empty: SQLite's `CREATE INDEX` is
/// one unchunkable writer transaction, so repairing a missing optional index
/// over a populated production log here would prevent the app from booting.
/// `idx_oplog_origin` remains deliberately absent; the background coverage
/// priming task owns that protocol-v3 optimization.
///
/// `mesh_pull_drains` records, per peer, when a pull drain last ran that peer
/// to exhaustion. Device-local pull observability; the post-restore backfill
/// gate ([`reconcile_rows`]) reads it to know every paired peer's
/// pre-restore history has landed before the sweep may re-mint restored rows.
pub fn ensure_oplog_db_schema(conn: &Connection) -> Result<(), SqliteError> {
    conn.execute_batch(&format!(
        r#"
        CREATE TABLE IF NOT EXISTS {s}.oplog (
            op_id        BLOB PRIMARY KEY,
            hlc          INTEGER NOT NULL,
            device_id    BLOB NOT NULL,
            store_id     TEXT NOT NULL,
            payload      BLOB NOT NULL,
            envelope     BLOB NOT NULL,
            table_name   TEXT NOT NULL,
            row_pk       TEXT NOT NULL,
            origin       INTEGER NOT NULL,
            applied      INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS {s}.oplog_arrivals (
            relay_seq  INTEGER PRIMARY KEY AUTOINCREMENT,
            op_id      BLOB NOT NULL UNIQUE REFERENCES oplog(op_id) ON DELETE CASCADE,
            arrived_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.proxydb_projection_queue (
            projection_seq INTEGER PRIMARY KEY AUTOINCREMENT,
            op_id           BLOB NOT NULL UNIQUE REFERENCES oplog(op_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS {s}.oplog_heads (
            store_id      TEXT NOT NULL,
            table_name    TEXT NOT NULL,
            row_pk        TEXT NOT NULL,
            hlc           INTEGER NOT NULL,
            device_id     BLOB NOT NULL,
            op_id         BLOB NOT NULL,
            payload       BLOB NOT NULL,
            origin_device BLOB,
            PRIMARY KEY (store_id, table_name, row_pk)
        );

        CREATE TABLE IF NOT EXISTS {s}.conversation_images (
            row_id TEXT PRIMARY KEY, registers BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.conversation_checkpoints (
            row_id TEXT PRIMARY KEY, registers BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.sync_cursors (
            peer_device_id BLOB PRIMARY KEY,
            cursor         BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.mesh_relay_state (
            singleton             INTEGER PRIMARY KEY CHECK (singleton = 1),
            stream_epoch          BLOB NOT NULL CHECK (length(stream_epoch) = 32),
            compacted_through_seq INTEGER NOT NULL DEFAULT 0 CHECK (compacted_through_seq >= 0)
        );

        CREATE TABLE IF NOT EXISTS {s}.mesh_relay_cursors (
            peer_device_id   BLOB PRIMARY KEY,
            protocol_version INTEGER NOT NULL DEFAULT 1 CHECK (protocol_version IN (1, 2)),
            stream_epoch     BLOB CHECK (stream_epoch IS NULL OR length(stream_epoch) = 32),
            relay_seq        INTEGER NOT NULL DEFAULT 0 CHECK (relay_seq >= 0),
            updated_at       TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.mesh_origin_coverage (
            origin_device_id BLOB PRIMARY KEY,
            coverage         BLOB NOT NULL CHECK (length(coverage) = 72),
            updated_at       TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.mesh_peer_acks (
            peer_device_id  BLOB PRIMARY KEY,
            stream_epoch    BLOB NOT NULL CHECK (length(stream_epoch) = 32),
            acked_relay_seq INTEGER NOT NULL DEFAULT 0 CHECK (acked_relay_seq >= 0),
            updated_at      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.pending_graph_edges (
            endpoint_id TEXT NOT NULL,
            edge_op_id  BLOB NOT NULL,
            PRIMARY KEY (endpoint_id, edge_op_id)
        );
        CREATE INDEX IF NOT EXISTS {s}.idx_pending_graph_edges_endpoint
            ON pending_graph_edges(endpoint_id);

        CREATE TABLE IF NOT EXISTS {s}.pending_graph_endpoint_wakes (
            wake_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint_id  TEXT NOT NULL UNIQUE,
            queued_at    TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.pending_graph_edge_failures (
            endpoint_id TEXT NOT NULL,
            edge_op_id  BLOB NOT NULL,
            last_error  TEXT NOT NULL,
            failed_at   TEXT NOT NULL,
            PRIMARY KEY (endpoint_id, edge_op_id)
        );

        CREATE TABLE IF NOT EXISTS {s}.trellis_projection_failures (
            table_name      TEXT NOT NULL CHECK (table_name IN ('node', 'edge')),
            row_pk          TEXT NOT NULL,
            last_error      TEXT NOT NULL,
            attempts        INTEGER NOT NULL DEFAULT 1 CHECK (attempts > 0),
            first_failed_at TEXT NOT NULL,
            last_failed_at  TEXT NOT NULL,
            PRIMARY KEY (table_name, row_pk)
        );
        CREATE INDEX IF NOT EXISTS {s}.idx_trellis_projection_schedule
            ON trellis_projection_failures(last_failed_at, table_name, row_pk);

        CREATE TABLE IF NOT EXISTS {s}.move_callback_fires (
            move_id          TEXT PRIMARY KEY,
            resolution_op_id BLOB NOT NULL,
            fired_at         TEXT NOT NULL,
            dispatched       INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS {s}.external_row_pending_ops (
            op_id      BLOB PRIMARY KEY,
            envelope   BLOB,
            origin     INTEGER NOT NULL DEFAULT 0,
            verified_digest BLOB,
            replay_floor INTEGER,
            queued_at  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.mesh_unverified_ops (
            candidate_id      BLOB NOT NULL CHECK (length(candidate_id) = 32),
            claimed_op_id     BLOB NOT NULL CHECK (length(claimed_op_id) = 32),
            signer_device_id  BLOB NOT NULL CHECK (length(signer_device_id) = 32),
            source_peer_id    BLOB NOT NULL CHECK (length(source_peer_id) = 32),
            envelope          BLOB NOT NULL,
            envelope_bytes    INTEGER NOT NULL CHECK (envelope_bytes >= 0),
            first_seen        TEXT NOT NULL,
            last_seen         TEXT NOT NULL,
            attempts          INTEGER NOT NULL DEFAULT 0,
            last_error        TEXT,
            state             TEXT NOT NULL DEFAULT 'pending'
                              CHECK (state IN ('pending', 'out_of_scope', 'invalid')),
            PRIMARY KEY (candidate_id, source_peer_id)
        );
        CREATE TABLE IF NOT EXISTS {s}.mesh_pull_drains (
            peer_device_id BLOB PRIMARY KEY,
            drained_at     TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS {s}.app_oplog_checkpoints (
            store_id   TEXT NOT NULL,
            doc_id     TEXT NOT NULL,
            op_id      BLOB NOT NULL,
            hlc        INTEGER NOT NULL,
            device_id  BLOB NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (store_id, doc_id)
        );
        CREATE INDEX IF NOT EXISTS {s}.idx_app_oplog_checkpoints_op
            ON app_oplog_checkpoints(op_id);

        CREATE INDEX IF NOT EXISTS {s}.idx_oplog_app_doc
            ON oplog(store_id, table_name, hlc, device_id, op_id)
            WHERE store_id >= 'app.' AND store_id < 'app/';

        INSERT OR IGNORE INTO {s}.mesh_relay_state (
            singleton, stream_epoch, compacted_through_seq
        ) VALUES (1, randomblob(32), 0);
    "#,
        s = OPLOG_DB_SCHEMA
    ))
    .map_err(|error| SqliteError::Other(format!("Failed to init oplog.db schema: {error}")))?;

    ensure_external_row_pending_dependency_schema(conn)?;
    ensure_oplog_query_indexes_if_empty(conn)?;
    pending_schema::upgrade(conn)?;
    conn.execute_batch("CREATE INDEX IF NOT EXISTS oplog_db.idx_pending_row_handoff ON external_row_pending_ops(op_id) WHERE replay_floor IS NOT NULL")?;
    validate_proxydb_projection_queue_schema(conn)?;
    ensure_mesh_unverified_indexes(conn)
}

mod pending_schema;
pub(crate) use pending_schema::retract_logged_op;
mod schema_validation;
use schema_validation::{
    ensure_external_row_pending_dependency_schema, validate_proxydb_projection_queue_schema,
};

pub fn oplog_is_empty(conn: &Connection) -> Result<bool, SqliteError> {
    conn.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM oplog_db.oplog LIMIT 1)",
        [],
        |row| row.get(0),
    )
    .map_err(|error| SqliteError::Other(format!("probe oplog contents: {error}")))
}

pub fn oplog_index_exists(conn: &Connection, name: &str) -> Result<bool, SqliteError> {
    conn.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM oplog_db.sqlite_master
            WHERE type = 'index' AND name = ?1
         )",
        [name],
        |row| row.get(0),
    )
    .map_err(|error| SqliteError::Other(format!("probe oplog index {name}: {error}")))
}

/// Install the query indexes only when doing so is constant-time with respect
/// to user history. Existing populated databases retain whatever compatible
/// index generation they already have. A populated database with a missing
/// required index fails closed instead of blocking startup to rebuild it.
pub fn ensure_oplog_query_indexes_if_empty(conn: &Connection) -> Result<bool, SqliteError> {
    if !oplog_is_empty(conn)? {
        if !oplog_index_exists(conn, "idx_oplog_lww")? {
            return Err(SqliteError::Other(
                "populated oplog.db: required idx_oplog_lww is missing; refusing to build a full-history index during startup"
                    .to_string(),
            ));
        }
        return Ok(false);
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS oplog_db.idx_oplog_order
             ON oplog(hlc, device_id, op_id);
         CREATE INDEX IF NOT EXISTS oplog_db.idx_oplog_lww
             ON oplog(store_id, table_name, row_pk, hlc, device_id, op_id);
         CREATE INDEX IF NOT EXISTS oplog_db.idx_oplog_applied
             ON oplog(store_id, table_name, row_pk, hlc, device_id, op_id)
             WHERE applied = 1;
         CREATE INDEX IF NOT EXISTS oplog_db.idx_oplog_store
             ON oplog(store_id, hlc, device_id, op_id);
         CREATE INDEX IF NOT EXISTS oplog_db.idx_oplog_heads_op
             ON oplog_heads(op_id);
         CREATE INDEX IF NOT EXISTS oplog_db.idx_oplog_arrivals_arrived_at
             ON oplog_arrivals(arrived_at, relay_seq);",
    )
    .map_err(|error| SqliteError::Other(format!("create empty-oplog query indexes: {error}")))?;
    Ok(true)
}

fn ensure_mesh_unverified_indexes(conn: &Connection) -> Result<(), SqliteError> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS oplog_db.idx_mesh_unverified_signer
             ON mesh_unverified_ops(signer_device_id, state);
         CREATE INDEX IF NOT EXISTS oplog_db.idx_mesh_unverified_replay
             ON mesh_unverified_ops(source_peer_id, state, attempts, first_seen);
         CREATE INDEX IF NOT EXISTS oplog_db.idx_mesh_unverified_claimed_op
             ON mesh_unverified_ops(claimed_op_id);",
    )
    .map_err(|error| SqliteError::Other(format!("create mesh quarantine indexes: {error}")))
}
