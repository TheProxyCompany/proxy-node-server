#![allow(unused_imports)]
mod state;

use super::*;
use rusqlite::OptionalExtension;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub use state::{
    clear_all_path_tombstones_in_txn, clear_path_tombstone_in_txn, clear_tombstone_in_txn,
    local_unix_nanos, stamp_path_tombstone_in_txn, stamp_tombstone_if_empty_in_txn,
    stamp_tombstone_in_txn,
};
pub(crate) use state::{
    party_files_explicitly_tombstoned, party_manifest_tombstoned, path_tombstone_allows_insert,
    withdraw,
};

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
