#![allow(unused_imports)]
use super::*;
use crate::mesh_sync::host::MeshDbHost;
use crate::mesh_sync::{app_config_sql, emit, op};
use crate::sqlite::SqliteError;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Author-side sweep: mirror every device-targeted, marker-less
/// `parties/<id>/` folder into `party_files` rows, emitting covering ops in
/// the same transaction. Unchanged files are left untouched (the emission gate
/// makes a no-op pass mint nothing); files deleted from the folder tombstone
/// their rows, and an authored folder that is gone entirely -- or no longer
/// declares a `device:` -- tombstones every row, withdrawing the party from the
/// target. Returns the number of rows written or deleted.
pub fn sweep_emit(db: &impl MeshDbHost, data_root: &Path) -> Result<usize, SqliteError> {
    let parties_dir = data_root.join("parties");
    let mut folders: Vec<PathBuf> = fs::read_dir(&parties_dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.join("party.yaml").is_file())
        .filter(|path| !path.join(REGISTRY_MARKER).is_file())
        .collect();
    folders.sort();

    let mut changed = 0;
    for folder in folders {
        let Some(party_id) = folder
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|id| safe_party_id(id))
        else {
            continue;
        };
        if !live_folder_may_claim(db, &folder, &party_id)? {
            continue;
        }
        match emit_rows_for_folder(db, &folder, &party_id, false) {
            Ok(touched) => changed += touched,
            Err(error) => {
                tracing::warn!(party = %party_id, %error, "party files sweep: folder scan failed");
                continue;
            }
        }
    }

    // Withdrawal: a party that still has rows but no longer has an authored
    // folder here was deleted locally. Only a non-withdrawn party whose newest
    // row authority is local may tombstone rows across the mesh.
    for party_id in party_ids_with_rows(db)? {
        if !safe_party_id(&party_id) {
            continue;
        }
        let folder = parties_dir.join(&party_id);
        if folder.join(REGISTRY_MARKER).is_file() || folder.join("party.yaml").is_file() {
            continue;
        }
        let removed = tombstone_rows_if_local_authored(db, &party_id)?;
        if removed > 0 {
            changed += removed;
            tracing::info!(
                party = %party_id,
                "mesh party files: authored folder gone; rows tombstoned to withdraw the party"
            );
        }
    }

    if changed > 0 {
        db.publish_mesh_head();
    }
    Ok(changed)
}

pub(crate) fn party_file_row_covered(
    db: &impl MeshDbHost,
    party_id: &str,
    path: &str,
) -> Result<bool, SqliteError> {
    if db.mesh_context().is_none() {
        return Ok(true);
    }
    let conn = db.sqlite_conn();
    let key: &[(&str, &str)] = &[("party_id", party_id), ("path", path)];
    let Some(columns) = emit::read_row_image_keyed(conn, "party_files", key)? else {
        return Ok(false);
    };
    emit::upsert_covered_by_newest(conn, "party_files", key, &columns)
}

/// Diff one authored folder against its stored rows: upsert and emit changed
/// files, tombstone rows whose files are gone. Returns the touched count; the
/// caller publishes the mesh head.
pub(crate) fn emit_rows_for_folder(
    db: &impl MeshDbHost,
    folder: &Path,
    party_id: &str,
    claim_local_edit: bool,
) -> Result<usize, SqliteError> {
    let files = folder_files(folder)?;
    let folder_ns = materialize::folder_latest_unix_nanos(folder)?;
    let folder_replacement = materialize::is_whole_folder_replacement(db, folder, party_id)?;

    // Read-only fast path: evaluate stored rows, periodic-sweep authority,
    // tombstone gates, and per-row covering ops inside one deferred read
    // snapshot before taking a writer lock.
    let needs_write = {
        let conn = db.sqlite_conn();
        let _read_tx = conn
            .is_autocommit()
            .then(|| conn.unchecked_transaction())
            .transpose()
            .map_err(|error| SqliteError::Other(format!("party_files read snapshot: {error}")))?;
        let stored = stored_files(db, party_id)?;
        if !claim_local_edit
            && matches!(
                authority_of(db, party_id, &stored)?,
                Some(RowAuthority::Remote)
            )
        {
            return Ok(0);
        }
        let mut admit_all_tombstoned = false;
        if stored.is_empty() && materialize::party_files_explicitly_tombstoned(db, party_id)? {
            let Some(manifest) = files
                .binary_search_by(|file| file.path.as_str().cmp("party.yaml"))
                .ok()
                .map(|idx| &files[idx])
                .filter(|file| file.content.is_some())
            else {
                return Ok(0);
            };
            if folder_replacement {
                admit_all_tombstoned = true;
            } else {
                let Some(ts_ns) = folder_ns else {
                    return Ok(0);
                };
                if materialize::rowless_tombstoned_folder_verdict_at(db, ts_ns, party_id)?
                    != materialize::TombstonedFolderVerdict::Restore
                {
                    return Ok(0);
                }
                if !materialize::path_tombstone_allows_insert(
                    db,
                    party_id,
                    "party.yaml",
                    manifest.latest_ns,
                )? {
                    return Ok(0);
                }
            }
        }
        let withdrawn_key = format!("party_files.withdrawn.{party_id}");
        let tombstoned_key = format!("party_files.tombstoned_ns.{party_id}");
        let dir_id_key = format!("party_files.tombstoned_dir_id.{party_id}");
        let mut needs_write = false;
        let mut would_have_rows = false;
        for FolderFile {
            path,
            content,
            mode,
            latest_ns,
        } in &files
        {
            let Some(bytes) = content else { continue };
            if !safe_relative_path(path) {
                continue;
            }
            if !admit_all_tombstoned
                && !stored.contains_key(path)
                && !materialize::path_tombstone_allows_insert(db, party_id, path, *latest_ns)?
            {
                continue;
            }
            would_have_rows = true;
            let unchanged = stored.get(path).is_some_and(|(stored_bytes, stored_mode)| {
                stored_bytes == bytes && stored_mode == mode
            });
            if !unchanged || !party_file_row_covered(db, party_id, path)? {
                needs_write = true;
                break;
            }
        }
        if !needs_write {
            for path in stored.keys() {
                let on_disk = files
                    .binary_search_by(|file| file.path.as_str().cmp(path.as_str()))
                    .ok()
                    .map(|idx| &files[idx]);
                if !on_disk.is_some_and(|file| file.content.is_some()) {
                    needs_write = true;
                    break;
                }
            }
        }
        if !needs_write && would_have_rows {
            needs_write = app_config_sql::get_app_config_in_txn(conn, &withdrawn_key)?.is_some()
                || app_config_sql::get_app_config_in_txn(conn, &tombstoned_key)?.is_some()
                || app_config_sql::get_app_config_in_txn(conn, &dir_id_key)?.is_some();
        }
        needs_write
    };
    if !needs_write {
        return Ok(0);
    }

    db.with_immediate_transaction("mesh_party_files_sweep", || {
        let stored = stored_files(db, party_id)?;
        if !claim_local_edit
            && matches!(
                authority_of(db, party_id, &stored)?,
                Some(RowAuthority::Remote)
            )
        {
            return Ok(0);
        }
        let mut admit_all_tombstoned = false;
        if stored.is_empty() && materialize::party_files_explicitly_tombstoned(db, party_id)? {
            let Some(manifest) = files
                .binary_search_by(|file| file.path.as_str().cmp("party.yaml"))
                .ok()
                .map(|idx| &files[idx])
                .filter(|file| file.content.is_some())
            else {
                return Ok(0);
            };
            if folder_replacement {
                admit_all_tombstoned = true;
            } else {
                let Some(ts_ns) = folder_ns else {
                    return Ok(0);
                };
                if materialize::rowless_tombstoned_folder_verdict_at(db, ts_ns, party_id)?
                    != materialize::TombstonedFolderVerdict::Restore
                {
                    return Ok(0);
                }
                if !materialize::path_tombstone_allows_insert(
                    db,
                    party_id,
                    "party.yaml",
                    manifest.latest_ns,
                )? {
                    return Ok(0);
                }
            }
        }
        let now = chrono::Utc::now().to_rfc3339();
        let conn = db.sqlite_conn();
        let mut touched = 0;
        let mut upserted_any = false;
        let mut kept_any = false;
        for FolderFile {
            path,
            content,
            mode,
            latest_ns,
        } in &files
        {
            let Some(bytes) = content else { continue };
            if !safe_relative_path(path) {
                tracing::warn!(party = %party_id, path, "party files sweep: unsafe path skipped");
                continue;
            }
            if !admit_all_tombstoned
                && !stored.contains_key(path)
                && !materialize::path_tombstone_allows_insert(db, party_id, path, *latest_ns)?
            {
                continue;
            }
            let unchanged = stored
                .get(path)
                .is_some_and(|(content, stored_mode)| content == bytes && stored_mode == mode);
            if !unchanged {
                conn.execute(
                    "INSERT INTO party_files (party_id, path, content, mode, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (party_id, path) DO UPDATE SET
                         content = excluded.content,
                         mode = excluded.mode,
                         updated_at = excluded.updated_at",
                    rusqlite::params![party_id, path, bytes, *mode as i64, now],
                )
                .map_err(|error| {
                    SqliteError::Other(format!("party_files upsert {path}: {error}"))
                })?;
                clear_path_tombstone_in_txn(conn, party_id, path)?;
                db.emit_row_upsert_keyed("party_files", &[("party_id", party_id), ("path", path)])?;
                touched += 1;
                upserted_any = true;
            } else {
                kept_any = true;
                if !party_file_row_covered(db, party_id, path)? {
                    // The row image is current on disk but uncovered in the op-log
                    // (pre-mesh row, delete tombstone head, or stale-bytes upsert).
                    db.emit_row_upsert_keyed(
                        "party_files",
                        &[("party_id", party_id), ("path", path)],
                    )?;
                    touched += 1;
                }
            }
        }
        let delete_ns = local_unix_nanos();
        for path in stored.keys() {
            let on_disk = files
                .binary_search_by(|file| file.path.as_str().cmp(path.as_str()))
                .ok()
                .map(|idx| &files[idx]);
            if !on_disk.is_some_and(|file| file.content.is_some()) {
                if on_disk.is_some() {
                    tracing::warn!(
                        party = %party_id,
                        path,
                        "party file over 16 MiB withdrawn from mesh; local copy kept"
                    );
                }
                conn.execute(
                    "DELETE FROM party_files WHERE party_id = ?1 AND path = ?2",
                    rusqlite::params![party_id, path],
                )
                .map_err(|error| {
                    SqliteError::Other(format!("party_files delete {path}: {error}"))
                })?;
                db.emit_row_delete_keyed("party_files", &[("party_id", party_id), ("path", path)])?;
                stamp_path_tombstone_in_txn(conn, party_id, path, delete_ns)?;
                touched += 1;
            }
        }
        let has_rows: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM party_files WHERE party_id = ?1)",
                rusqlite::params![party_id],
                |row| row.get(0),
            )
            .map_err(|error| {
                SqliteError::Other(format!("party_files exists {party_id}: {error}"))
            })?;
        // Clear lingering withdrawal/tombstone markers only when a row was written
        // or genuinely kept; an all-skipped stale inventory leaves the cutoff intact.
        if has_rows && (upserted_any || kept_any) {
            clear_tombstone_in_txn(conn, party_id)?;
            app_config_sql::delete_app_config_in_txn(
                conn,
                &format!("party_files.withdrawn.{party_id}"),
            )?;
        } else if !has_rows && touched > 0 {
            stamp_tombstone_if_empty_in_txn(conn, party_id)?;
        }
        Ok(touched)
    })
}

/// Whether a live folder on disk may be imported/claimed by the file watcher,
/// `sweep_emit`, or `claim_and_emit`. When no rows exist and the party was
/// explicitly tombstoned, only a folder strictly newer than the local tombstone
/// cutoff (`Restore`) may be imported and claimed; stale or ambiguous folders
/// stay inert until withdrawn.
pub fn live_folder_may_claim(
    db: &impl MeshDbHost,
    folder: &Path,
    party_id: &str,
) -> Result<bool, SqliteError> {
    if !safe_party_id(party_id)
        || !folder.join("party.yaml").is_file()
        || folder.join(REGISTRY_MARKER).is_file()
    {
        return Ok(false);
    }
    if row_authority(db, party_id)?.is_none()
        && materialize::party_files_explicitly_tombstoned(db, party_id)?
    {
        return Ok(
            materialize::rowless_tombstoned_folder_verdict(db, folder, party_id)?
                == materialize::TombstonedFolderVerdict::Restore,
        );
    }
    Ok(true)
}

/// A local edit to any non-registry party folder claims fleet authorship:
/// the freshly minted ops out-order everyone else's, so the edited files
/// become fleet truth (last writer wins by HLC). This is the active/active
/// contract: there is no owning device; the rows are the one ground truth
/// and every device's edits gossip into them. Replica folders claim too:
/// the emit is image-gated, so a materialize write (folder == rows) mints
/// nothing, while a human edit differs from the rows and replicates. Called
/// from the live file watcher after a party folder import; the periodic sweep
/// keeps its author gate so steady-state content differences between same-id
/// folders never oscillate, and only actual edits move the rows.
pub fn claim_and_emit(
    db: &impl MeshDbHost,
    data_root: &Path,
    party_id: &str,
) -> Result<usize, SqliteError> {
    let folder = data_root.join("parties").join(party_id);
    if !live_folder_may_claim(db, &folder, party_id)? {
        return Ok(0);
    }
    let changed = emit_rows_for_folder(db, &folder, party_id, true)?;
    if changed > 0 {
        db.publish_mesh_head();
        tracing::info!(party = %party_id, changed, "mesh party files: local edit claimed authorship");
    }
    Ok(changed)
}

pub(crate) fn delete_stored_rows_in_txn(
    db: &impl MeshDbHost,
    party_id: &str,
    stored: &BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<usize, SqliteError> {
    let conn = db.sqlite_conn();
    let now_ns = local_unix_nanos();
    for path in stored.keys() {
        conn.execute(
            "DELETE FROM party_files WHERE party_id = ?1 AND path = ?2",
            rusqlite::params![party_id, path],
        )
        .map_err(|error| SqliteError::Other(format!("party_files delete {path}: {error}")))?;
        db.emit_row_delete_keyed("party_files", &[("party_id", party_id), ("path", path)])?;
    }
    stamp_tombstone_in_txn(conn, party_id, now_ns)?;
    Ok(stored.len())
}

pub(crate) fn tombstone_rows(db: &impl MeshDbHost, party_id: &str) -> Result<usize, SqliteError> {
    db.with_immediate_transaction("mesh_party_files_withdraw", || {
        let stored = stored_files(db, party_id)?;
        if stored.is_empty() {
            return Ok(0);
        }
        delete_stored_rows_in_txn(db, party_id, &stored)
    })
}

/// Atomically verify the party is not machine-withdrawn and its current
/// row authority is `RowAuthority::Local` inside the same write transaction
/// that emits the delete tombstones. Used by both `sweep_emit` and the live
/// file watcher so neither can tombstone a remote-authored or machine-withdrawn
/// party when its local folder is absent.
pub(crate) fn tombstone_rows_if_local_authored(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<usize, SqliteError> {
    let withdrawn_key = format!("party_files.withdrawn.{party_id}");
    db.with_immediate_transaction("mesh_party_files_withdraw_checked", || {
        let conn = db.sqlite_conn();
        let stored = stored_files(db, party_id)?;
        if app_config_sql::get_app_config_in_txn(conn, &withdrawn_key)?.is_some() {
            if stored.is_empty() {
                app_config_sql::delete_app_config_in_txn(conn, &withdrawn_key)?;
            }
            return Ok(0);
        }
        if stored.is_empty() {
            return Ok(0);
        }
        if !matches!(
            authority_of(db, party_id, &stored)?,
            Some(RowAuthority::Local)
        ) {
            return Ok(0);
        }
        delete_stored_rows_in_txn(db, party_id, &stored)
    })
}

/// Watcher-side withdrawal when a party folder stays missing past the grace
/// period: checks the withdrawal marker and `RowAuthority::Local` atomically
/// inside the delete transaction, then publishes the mesh head if rows were
/// tombstoned.
pub fn withdraw_missing_local_party(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<usize, SqliteError> {
    let removed = tombstone_rows_if_local_authored(db, party_id)?;
    if removed > 0 {
        db.publish_mesh_head();
    }
    Ok(removed)
}

/// Author-side withdrawal at the moment of an explicit delete: tombstone the
/// party's replicated rows immediately so no materialize pass can resurrect
/// the just-deleted party from its own not-yet-tombstoned rows, and so the
/// fleet withdraws without waiting for the next sweep to notice the folder is
/// gone.
pub fn withdraw_authored_rows(db: &impl MeshDbHost, party_id: &str) -> Result<usize, SqliteError> {
    let removed = tombstone_rows(db, party_id)?;
    if removed > 0 {
        db.publish_mesh_head();
    }
    Ok(removed)
}
