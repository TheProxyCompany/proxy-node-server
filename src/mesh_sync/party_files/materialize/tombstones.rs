#![allow(unused_imports)]
use super::*;
use rusqlite::OptionalExtension;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TombstonedFolderVerdict {
    Restore,
    Withdraw,
    Inert,
}

pub(crate) fn folder_identity(folder: &Path) -> Option<(u64, u64)> {
    fs::metadata(folder)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

pub(crate) fn parse_dir_identity(raw: &str) -> Option<(u64, u64)> {
    let (dev, ino) = raw.trim().split_once(':')?;
    Some((dev.parse::<u64>().ok()?, ino.parse::<u64>().ok()?))
}

pub(crate) fn metadata_mtime_unix_nanos(meta: &fs::Metadata) -> Option<u128> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
}

pub(crate) fn metadata_ctime_unix_nanos(meta: &fs::Metadata) -> Option<u128> {
    let ctime_sec = meta.ctime();
    let ctime_nsec = meta.ctime_nsec();
    (ctime_sec >= 0 && ctime_nsec >= 0)
        .then(|| (ctime_sec as u128) * 1_000_000_000 + (ctime_nsec as u128))
}

pub(crate) fn metadata_created_unix_nanos(meta: &fs::Metadata) -> Option<u128> {
    meta.created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
}

/// Whether `folder` is a confirmed whole-folder replacement (e.g. a parked
/// directory `mv`'d back into `parties/<id>` or freshly copied) rather than an
/// edit inside surviving debris. When `party_files.tombstoned_dir_id.<id>` was
/// recorded at withdrawal, a matching `(dev, ino)` proves surviving debris and
/// enforces per-file cutoffs; a different `(dev, ino)` with directory timestamp
/// strictly after the tombstone cutoff confirms replacement. When no prior
/// directory identity was recorded, replacement requires the directory to be
/// freshly created (`birthtime > cutoff`) or moved in (`ctime > cutoff` while
/// `mtime <= cutoff`).
pub(crate) fn is_whole_folder_replacement(
    db: &impl MeshDbHost,
    folder: &Path,
    party_id: &str,
) -> Result<bool, SqliteError> {
    if !folder.join("party.yaml").is_file() {
        return Ok(false);
    }
    let Some(cutoff_ns) = parse_config_u128(db, &format!("party_files.tombstoned_ns.{party_id}"))?
    else {
        return Ok(false);
    };
    let meta = match fs::metadata(folder) {
        Ok(meta) if meta.is_dir() => meta,
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let Some(dir_latest_ns) = metadata_latest_unix_nanos(&meta) else {
        return Ok(false);
    };
    if dir_latest_ns <= cutoff_ns {
        return Ok(false);
    }
    let current_id = (meta.dev(), meta.ino());
    let recorded_id = db
        .get_app_config(&format!("party_files.tombstoned_dir_id.{party_id}"))?
        .and_then(|raw| parse_dir_identity(&raw));
    if let Some(old_id) = recorded_id {
        return Ok(current_id != old_id);
    }
    let created_fresh = metadata_created_unix_nanos(&meta).is_some_and(|b| b > cutoff_ns);
    let moved_in = metadata_ctime_unix_nanos(&meta).is_some_and(|c| c > cutoff_ns)
        && metadata_mtime_unix_nanos(&meta).is_some_and(|m| m <= cutoff_ns);
    Ok(created_fresh || moved_in)
}

pub(crate) fn rowless_tombstoned_folder_verdict(
    db: &impl MeshDbHost,
    folder: &Path,
    party_id: &str,
) -> Result<TombstonedFolderVerdict, SqliteError> {
    if is_whole_folder_replacement(db, folder, party_id)? {
        return Ok(TombstonedFolderVerdict::Restore);
    }
    let Some(folder_ns) = folder_latest_unix_nanos(folder)? else {
        return Ok(TombstonedFolderVerdict::Inert);
    };
    let verdict = rowless_tombstoned_folder_verdict_at(db, folder_ns, party_id)?;
    if verdict == TombstonedFolderVerdict::Restore {
        let manifest_ns = fs::metadata(folder.join("party.yaml"))
            .ok()
            .and_then(|meta| metadata_latest_unix_nanos(&meta));
        if !path_tombstone_allows_insert(db, party_id, "party.yaml", manifest_ns)? {
            return Ok(TombstonedFolderVerdict::Inert);
        }
    }
    Ok(verdict)
}

pub(crate) fn rowless_tombstoned_folder_verdict_at(
    db: &impl MeshDbHost,
    folder_ns: u128,
    party_id: &str,
) -> Result<TombstonedFolderVerdict, SqliteError> {
    if let Some(cutoff_ns) =
        parse_config_u128(db, &format!("party_files.tombstoned_ns.{party_id}"))?
    {
        return Ok(match folder_ns.cmp(&cutoff_ns) {
            std::cmp::Ordering::Greater => TombstonedFolderVerdict::Restore,
            std::cmp::Ordering::Less => TombstonedFolderVerdict::Withdraw,
            std::cmp::Ordering::Equal => TombstonedFolderVerdict::Inert,
        });
    }
    let lower = format!("{party_id}\u{1f}");
    let upper = format!("{party_id}\u{20}");
    let (head_count, arrival_count, max_arrived_sec): (i64, i64, Option<i64>) = db
        .sqlite_conn()
        .query_row(
            "SELECT COUNT(*), COUNT(a.op_id), MAX(a.arrived_at)
             FROM oplog_db.oplog_heads h
             LEFT JOIN oplog_db.oplog_arrivals a ON a.op_id = h.op_id
             WHERE h.store_id = ?1 AND h.table_name = 'party_files'
               AND h.row_pk >= ?2 AND h.row_pk < ?3",
            rusqlite::params![op::STORE_ID, lower, upper],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| SqliteError::Other(format!("query tombstone arrivals: {error}")))?;
    let Some(max_sec) = max_arrived_sec
        .filter(|&sec| sec >= 0)
        .map(|sec| sec as u128)
    else {
        return Ok(TombstonedFolderVerdict::Inert);
    };
    // Arrivals are pruned per device (`src/database/device_trust.rs:383-387`), so when
    // `arrival_count < head_count`, `MAX(arrived_at)` is only a lower bound and cannot
    // prove freshness; leave partial legacy arrival history `Inert` until a local edit.
    let folder_sec = folder_ns / 1_000_000_000;
    if folder_sec < max_sec {
        Ok(TombstonedFolderVerdict::Withdraw)
    } else if folder_sec > max_sec && head_count > 0 && arrival_count == head_count {
        Ok(TombstonedFolderVerdict::Restore)
    } else {
        Ok(TombstonedFolderVerdict::Inert)
    }
}

pub(crate) fn parse_config_u128(
    db: &impl MeshDbHost,
    key: &str,
) -> Result<Option<u128>, SqliteError> {
    match db.get_app_config(key)? {
        Some(raw) => Ok(raw.trim().parse::<u128>().ok()),
        None => Ok(None),
    }
}

pub(crate) fn metadata_latest_unix_nanos(meta: &fs::Metadata) -> Option<u128> {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    let ctime_sec = meta.ctime();
    let ctime_nsec = meta.ctime_nsec();
    let ctime_ns = (ctime_sec >= 0 && ctime_nsec >= 0)
        .then(|| (ctime_sec as u128) * 1_000_000_000 + (ctime_nsec as u128));
    match (mtime_ns, ctime_ns) {
        (Some(m), Some(c)) => Some(m.max(c)),
        (Some(m), None) => Some(m),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

pub(crate) fn folder_latest_unix_nanos(folder: &Path) -> Result<Option<u128>, SqliteError> {
    let mut latest = match fs::metadata(folder) {
        Ok(meta) => metadata_latest_unix_nanos(&meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(SqliteError::Other(format!(
                    "read {}: {error}",
                    dir.display()
                )));
            }
        };
        for entry in entries {
            let entry =
                entry.map_err(|error| SqliteError::Other(format!("read dir entry: {error}")))?;
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if let Some(ts) = metadata_latest_unix_nanos(&meta) {
                latest = Some(latest.map_or(ts, |cur| cur.max(ts)));
            }
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(latest)
}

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
