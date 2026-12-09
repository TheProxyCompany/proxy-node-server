#![allow(unused_imports)]
use super::emit_rows_for_folder;
use crate::mesh_sync::host::MeshDbHost;
use crate::mesh_sync::party_files::*;
use crate::mesh_sync::{app_config_sql, emit, op};
use crate::sqlite::SqliteError;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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
