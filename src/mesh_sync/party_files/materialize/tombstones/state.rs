#![allow(unused_imports)]
use super::*;
use crate::mesh_sync::party_files::materialize::*;
use rusqlite::OptionalExtension;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Whether every newest applied mutation ever seen for this party is a
/// delete. At least one matching row must exist: no history is an
/// unconverged replica, not evidence of withdrawal.
pub(crate) fn party_files_explicitly_tombstoned(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<bool, SqliteError> {
    let lower = format!("{party_id}\u{1f}");
    let upper = format!("{party_id}\u{20}");
    let sql = "SELECT payload FROM oplog_db.oplog_heads
         WHERE store_id = ?1 AND table_name = 'party_files'
           AND row_pk >= ?2 AND row_pk < ?3";
    let mut stmt = db
        .sqlite_conn()
        .prepare(sql)
        .map_err(|error| SqliteError::Other(format!("prepare party tombstones: {error}")))?;
    let rows = stmt
        .query_map(rusqlite::params![op::STORE_ID, lower, upper], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .map_err(|error| SqliteError::Other(format!("query party tombstones: {error}")))?;
    let mut seen = false;
    for payload in rows {
        let payload = payload
            .map_err(|error| SqliteError::Other(format!("read party tombstone: {error}")))?;
        seen = true;
        if payload.is_empty()
            || !matches!(
                op::ProxyDbOp::decode(&payload)?.mutation,
                op::Mutation::Delete
            )
        {
            return Ok(false);
        }
    }
    Ok(seen)
}

/// Whether an inventoried disk file for `(party_id, path)` is allowed to be
/// inserted when no live `party_files` row currently exists for `path`.
/// If the newest head op for `(party_id, path)` is a delete tombstone, require
/// the file's local timestamp to be strictly newer than the local delete cutoff
/// (Rung 1: `party_files.path_tombstoned_ns.<party_id>\x1f<path>`, Rung 2:
/// legacy `oplog_arrivals.arrived_at` for that head op).
pub(crate) fn path_tombstone_allows_insert(
    db: &impl MeshDbHost,
    party_id: &str,
    path: &str,
    file_ns: Option<u128>,
) -> Result<bool, SqliteError> {
    let row_pk = format!("{party_id}\u{1f}{path}");
    let head: Option<(Vec<u8>, Vec<u8>)> = db
        .sqlite_conn()
        .query_row(
            "SELECT op_id, payload FROM oplog_db.oplog_heads
             WHERE store_id = ?1 AND table_name = 'party_files' AND row_pk = ?2",
            rusqlite::params![op::STORE_ID, row_pk],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| {
            SqliteError::Other(format!("query path tombstone head {path}: {error}"))
        })?;
    let Some((op_id, payload)) = head else {
        return Ok(true);
    };
    if payload.is_empty()
        || !matches!(
            op::ProxyDbOp::decode(&payload)?.mutation,
            op::Mutation::Delete
        )
    {
        return Ok(true);
    }
    let Some(file_ns) = file_ns else {
        return Ok(false);
    };
    let path_cutoff_key = format!("party_files.path_tombstoned_ns.{party_id}\u{1f}{path}");
    let party_cutoff_key = format!("party_files.tombstoned_ns.{party_id}");
    let path_cutoff = parse_config_u128(db, &path_cutoff_key)?;
    let party_cutoff = parse_config_u128(db, &party_cutoff_key)?;
    if let Some(cutoff_ns) = match (party_cutoff, path_cutoff) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    } {
        return Ok(file_ns > cutoff_ns);
    }
    let arrived_sec: Option<i64> = db
        .sqlite_conn()
        .query_row(
            "SELECT arrived_at FROM oplog_db.oplog_arrivals WHERE op_id = ?1",
            rusqlite::params![op_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| {
            SqliteError::Other(format!("query path tombstone arrival {path}: {error}"))
        })?;
    let Some(arrived_sec) = arrived_sec.filter(|&sec| sec >= 0).map(|sec| sec as u128) else {
        return Ok(false);
    };
    Ok((file_ns / 1_000_000_000) > arrived_sec)
}

/// Whether `party.yaml` itself has a delete tombstone head in `oplog_heads`.
/// Deleting a sub-file (`loadouts/*.md`, `roles/*.md`) while editing a live
/// party must never withdraw or globally tombstone the party.
pub(crate) fn party_manifest_tombstoned(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<bool, SqliteError> {
    let manifest_pk = format!("{party_id}\u{1f}party.yaml");
    let sql = "SELECT payload FROM oplog_db.oplog_heads
         WHERE store_id = ?1 AND table_name = 'party_files' AND row_pk = ?2";
    let payload: Option<Vec<u8>> = db
        .sqlite_conn()
        .query_row(sql, rusqlite::params![op::STORE_ID, manifest_pk], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .optional()
        .map_err(|error| SqliteError::Other(format!("query party manifest tombstone: {error}")))?;
    let Some(payload) = payload else {
        return Ok(false);
    };
    if payload.is_empty() {
        return Ok(false);
    }
    Ok(matches!(
        op::ProxyDbOp::decode(&payload)?.mutation,
        op::Mutation::Delete
    ))
}

/// Remove a mesh-owned party folder and its imported definition -- the target
/// side of an author's deletion, a retarget, or an author-policy refusal.
pub(crate) fn withdraw(
    db: &impl MeshDbHost,
    folder: &Path,
    party_id: &str,
) -> Result<(), SqliteError> {
    let withdrawn_key = format!("party_files.withdrawn.{party_id}");
    let state_key = format!("party_files.materialized.{party_id}");
    let dir_id_key = format!("party_files.tombstoned_dir_id.{party_id}");
    let dir_id = folder_identity(folder);
    let now_ns = local_unix_nanos();
    let record_withdrawal = |conn: &rusqlite::Connection| -> Result<(), SqliteError> {
        app_config_sql::set_app_config_in_txn(conn, &withdrawn_key, "1")?;
        app_config_sql::delete_app_config_in_txn(conn, &state_key)?;
        stamp_tombstone_in_txn(conn, party_id, now_ns)?;
        if let Some((dev, ino)) = dir_id {
            app_config_sql::set_app_config_in_txn(conn, &dir_id_key, &format!("{dev}:{ino}"))?;
        } else {
            app_config_sql::delete_app_config_in_txn(conn, &dir_id_key)?;
        }
        Ok(())
    };
    if db.sqlite_conn().is_autocommit() {
        db.with_immediate_transaction("party_files_withdraw_stamp", || {
            record_withdrawal(db.sqlite_conn())
        })?;
    } else {
        record_withdrawal(db.sqlite_conn())?;
    }
    fs::remove_dir_all(folder)
        .map_err(|error| SqliteError::Other(format!("remove '{}': {error}", folder.display())))?;
    // The only row a withdraw preserves is a legacy folderless `cdn` seed
    // (the pre-folder builtin representation, which no folder ever backed).
    // Any folder-backed row for this id was imported from the folder just
    // removed; keeping it would leave a dangling definition that lists but
    // never resolves -- and, on a reserved id, blocks the builtin's
    // re-scaffold at the next boot.
    let legacy_seed = db
        .sqlite_conn()
        .query_row(
            "SELECT COALESCE(folder_path, ''), COALESCE(source, '') FROM party_definitions WHERE id = ?1",
            rusqlite::params![party_id],
            |row| Ok(row.get::<_, String>(0)?.is_empty() && row.get::<_, String>(1)? == "cdn"),
        )
        .optional()?
        .unwrap_or(false);
    if !legacy_seed {
        db.remove_imported_party_definition(party_id)?;
    }
    Ok(())
}

pub fn local_unix_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

pub fn stamp_tombstone_in_txn(
    conn: &rusqlite::Connection,
    party_id: &str,
    now_ns: u128,
) -> Result<(), SqliteError> {
    let key = format!("party_files.tombstoned_ns.{party_id}");
    let merged = app_config_sql::get_app_config_in_txn(conn, &key)?
        .and_then(|raw| raw.parse::<u128>().ok())
        .map_or(now_ns, |existing| existing.max(now_ns));
    app_config_sql::set_app_config_in_txn(conn, &key, &merged.to_string())?;
    clear_all_path_tombstones_in_txn(conn, party_id)
}

pub fn clear_all_path_tombstones_in_txn(
    conn: &rusqlite::Connection,
    party_id: &str,
) -> Result<(), SqliteError> {
    let lower = format!("party_files.path_tombstoned_ns.{party_id}\u{1f}");
    let upper = format!("party_files.path_tombstoned_ns.{party_id}\u{20}");
    app_config_sql::delete_app_config_range_in_txn(conn, &lower, &upper)
}

pub fn stamp_tombstone_if_empty_in_txn(
    conn: &rusqlite::Connection,
    party_id: &str,
) -> Result<(), SqliteError> {
    let has_rows: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM party_files WHERE party_id = ?1)",
            rusqlite::params![party_id],
            |row| row.get(0),
        )
        .map_err(|error| SqliteError::Other(format!("party_files count {party_id}: {error}")))?;
    if !has_rows {
        stamp_tombstone_in_txn(conn, party_id, local_unix_nanos())?;
    }
    Ok(())
}

pub fn clear_tombstone_in_txn(
    conn: &rusqlite::Connection,
    party_id: &str,
) -> Result<(), SqliteError> {
    app_config_sql::delete_app_config_in_txn(
        conn,
        &format!("party_files.tombstoned_ns.{party_id}"),
    )?;
    app_config_sql::delete_app_config_in_txn(
        conn,
        &format!("party_files.tombstoned_dir_id.{party_id}"),
    )
}

pub fn stamp_path_tombstone_in_txn(
    conn: &rusqlite::Connection,
    party_id: &str,
    path: &str,
    now_ns: u128,
) -> Result<(), SqliteError> {
    let key = format!("party_files.path_tombstoned_ns.{party_id}\u{1f}{path}");
    let merged = app_config_sql::get_app_config_in_txn(conn, &key)?
        .and_then(|raw| raw.parse::<u128>().ok())
        .map_or(now_ns, |existing| existing.max(now_ns));
    app_config_sql::set_app_config_in_txn(conn, &key, &merged.to_string())
}

pub fn clear_path_tombstone_in_txn(
    conn: &rusqlite::Connection,
    party_id: &str,
    path: &str,
) -> Result<(), SqliteError> {
    app_config_sql::delete_app_config_in_txn(
        conn,
        &format!("party_files.path_tombstoned_ns.{party_id}\u{1f}{path}"),
    )
}
