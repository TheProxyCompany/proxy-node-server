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
             PRAGMA {OPLOG_DB_SCHEMA}.synchronous = NORMAL;"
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
            op_id      BLOB PRIMARY KEY REFERENCES oplog(op_id) ON DELETE CASCADE,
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

        INSERT OR IGNORE INTO {s}.mesh_relay_state (
            singleton, stream_epoch, compacted_through_seq
        ) VALUES (1, randomblob(32), 0);
    "#,
        s = OPLOG_DB_SCHEMA
    ))
    .map_err(|error| SqliteError::Other(format!("Failed to init oplog.db schema: {error}")))?;

    ensure_external_row_pending_dependency_schema(conn)?;
    validate_proxydb_projection_queue_schema(conn)?;
    ensure_oplog_query_indexes_if_empty(conn)?;
    ensure_mesh_unverified_indexes(conn)
}

/// Install and verify the dependency index used to wake deferred external-row
/// operations. This table was added after `external_row_pending_ops`, so it is
/// an explicit every-start invariant for databases created by older binaries.
/// Creating it is constant-time with respect to the oplog: the table starts
/// empty and pending rows are classified incrementally after startup.
fn ensure_external_row_pending_dependency_schema(conn: &Connection) -> Result<(), SqliteError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS oplog_db.external_row_pending_dependencies (
             op_id       BLOB NOT NULL REFERENCES external_row_pending_ops(op_id) ON DELETE CASCADE,
             table_name  TEXT NOT NULL,
             row_id      TEXT NOT NULL,
             PRIMARY KEY (op_id, table_name, row_id)
         );
         CREATE INDEX IF NOT EXISTS oplog_db.idx_external_row_pending_dependency
             ON external_row_pending_dependencies(table_name, row_id, op_id);
         CREATE TABLE IF NOT EXISTS oplog_db.mesh_verified_ops (
             op_id            BLOB PRIMARY KEY REFERENCES oplog(op_id) ON DELETE CASCADE,
             envelope_sha256  BLOB NOT NULL CHECK (length(envelope_sha256) = 32)
         );",
    )
    .map_err(|error| {
        SqliteError::Other(format!(
            "create external-row pending dependency schema: {error}"
        ))
    })?;

    let (table_exists, index_exists, index_owner): (bool, bool, Option<String>) = conn
        .query_row(
            "SELECT
                 EXISTS (
                     SELECT 1 FROM oplog_db.sqlite_master
                     WHERE type = 'table' AND name = 'external_row_pending_dependencies'
                 ),
                 EXISTS (
                     SELECT 1 FROM oplog_db.sqlite_master
                     WHERE type = 'index' AND name = 'idx_external_row_pending_dependency'
                 ),
                 (
                     SELECT tbl_name FROM oplog_db.sqlite_master
                     WHERE type = 'index' AND name = 'idx_external_row_pending_dependency'
                 )",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| {
            SqliteError::Other(format!(
                "verify external-row pending dependency schema: {error}"
            ))
        })?;
    let table_columns = conn
        .prepare("PRAGMA oplog_db.table_info('external_row_pending_dependencies')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency table: {error}"
            ))
        })?;
    let expected_table_columns = vec![
        ("op_id".to_string(), "BLOB".to_string(), 1, 1),
        ("table_name".to_string(), "TEXT".to_string(), 1, 2),
        ("row_id".to_string(), "TEXT".to_string(), 1, 3),
    ];
    let index_columns = conn
        .prepare("PRAGMA oplog_db.index_info('idx_external_row_pending_dependency')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| row.get::<_, String>(2))?
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency index: {error}"
            ))
        })?;
    let expected_index_columns = vec![
        "table_name".to_string(),
        "row_id".to_string(),
        "op_id".to_string(),
    ];
    let index_key_shape = conn
        .prepare("PRAGMA oplog_db.index_xinfo('idx_external_row_pending_dependency')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency index key shape: {error}"
            ))
        })?
        .into_iter()
        .filter(|(_, _, _, key)| *key == 1)
        .collect::<Vec<_>>();
    let expected_index_key_shape = vec![
        (Some("table_name".to_string()), 0, "BINARY".to_string(), 1),
        (Some("row_id".to_string()), 0, "BINARY".to_string(), 1),
        (Some("op_id".to_string()), 0, "BINARY".to_string(), 1),
    ];
    let index_flags = conn
        .prepare("PRAGMA oplog_db.index_list('external_row_pending_dependencies')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency index flags: {error}"
            ))
        })?
        .into_iter()
        .find(|(name, _, _, _)| name == "idx_external_row_pending_dependency");
    let dependency_fks = conn
        .prepare("PRAGMA oplog_db.foreign_key_list('external_row_pending_dependencies')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency foreign key: {error}"
            ))
        })?;
    let expected_dependency_fks = vec![(
        "external_row_pending_ops".to_string(),
        "op_id".to_string(),
        "op_id".to_string(),
        "NO ACTION".to_string(),
        "CASCADE".to_string(),
        "NONE".to_string(),
    )];
    let verified_columns = conn
        .prepare("PRAGMA oplog_db.table_info('mesh_verified_ops')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("inspect verified-op table: {error}")))?;
    let expected_verified_columns = vec![
        ("op_id".to_string(), "BLOB".to_string(), 0, 1),
        ("envelope_sha256".to_string(), "BLOB".to_string(), 1, 0),
    ];
    let verified_fks = conn
        .prepare("PRAGMA oplog_db.foreign_key_list('mesh_verified_ops')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("inspect verified-op foreign key: {error}")))?;
    let expected_verified_fks = vec![(
        "oplog".to_string(),
        "op_id".to_string(),
        "op_id".to_string(),
        "NO ACTION".to_string(),
        "CASCADE".to_string(),
        "NONE".to_string(),
    )];
    if !table_exists
        || !index_exists
        || index_owner.as_deref() != Some("external_row_pending_dependencies")
        || table_columns != expected_table_columns
        || index_columns != expected_index_columns
        || index_key_shape != expected_index_key_shape
        || index_flags
            != Some((
                "idx_external_row_pending_dependency".to_string(),
                0,
                "c".to_string(),
                0,
            ))
        || dependency_fks != expected_dependency_fks
        || verified_columns != expected_verified_columns
        || verified_fks != expected_verified_fks
    {
        return Err(SqliteError::Other(format!(
            "mesh runtime schema incomplete: table={table_exists} index={index_exists} index_owner={index_owner:?} table_columns={table_columns:?} index_columns={index_columns:?} index_key_shape={index_key_shape:?} index_flags={index_flags:?} dependency_fks={dependency_fks:?} verified_columns={verified_columns:?} verified_fks={verified_fks:?}"
        )));
    }
    Ok(())
}

/// Validate the append-ordered projection queue without attempting to repair
/// its unique index. The uniqueness constraint is created with a brand-new
/// table; if a populated queue later drifts, startup fails closed instead of
/// constructing an unbounded full-history index while the app is opening.
fn validate_proxydb_projection_queue_schema(conn: &Connection) -> Result<(), SqliteError> {
    let table_sql: String = conn
        .query_row(
            "SELECT COALESCE((
                 SELECT sql FROM oplog_db.sqlite_master
                 WHERE type = 'table' AND name = 'proxydb_projection_queue'
             ), '')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| SqliteError::Other(format!("inspect projection queue SQL: {error}")))?;
    let columns = conn
        .prepare("PRAGMA oplog_db.table_info('proxydb_projection_queue')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("inspect projection queue columns: {error}"))
        })?;
    let expected_columns = vec![
        (
            "projection_seq".to_string(),
            "INTEGER".to_string(),
            0,
            None,
            1,
        ),
        ("op_id".to_string(), "BLOB".to_string(), 1, None, 0),
    ];
    let indexes = conn
        .prepare("PRAGMA oplog_db.index_list('proxydb_projection_queue')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("inspect projection queue indexes: {error}"))
        })?;
    let expected_indexes = vec![(
        "sqlite_autoindex_proxydb_projection_queue_1".to_string(),
        1,
        "u".to_string(),
        0,
    )];
    let index_keys = conn
        .prepare("PRAGMA oplog_db.index_xinfo('sqlite_autoindex_proxydb_projection_queue_1')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("inspect projection queue index: {error}")))?
        .into_iter()
        .filter(|(_, _, _, key)| *key == 1)
        .collect::<Vec<_>>();
    let expected_index_keys = vec![(Some("op_id".to_string()), 0, "BINARY".to_string(), 1)];
    let foreign_keys = conn
        .prepare("PRAGMA oplog_db.foreign_key_list('proxydb_projection_queue')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("inspect projection queue foreign key: {error}"))
        })?;
    let expected_foreign_keys = vec![(
        "oplog".to_string(),
        "op_id".to_string(),
        "op_id".to_string(),
        "NO ACTION".to_string(),
        "CASCADE".to_string(),
        "NONE".to_string(),
    )];
    let compact_sql = table_sql
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .flat_map(char::to_lowercase)
        .collect::<String>();

    if !compact_sql.contains("integerprimarykeyautoincrement")
        || columns != expected_columns
        || indexes != expected_indexes
        || index_keys != expected_index_keys
        || foreign_keys != expected_foreign_keys
    {
        return Err(SqliteError::Other(format!(
            "invalid proxydb projection queue schema: sql={table_sql:?} columns={columns:?} indexes={indexes:?} index_keys={index_keys:?} foreign_keys={foreign_keys:?}"
        )));
    }
    Ok(())
}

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

#[cfg(test)]
mod tests;
