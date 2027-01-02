//! Target-side materialization, marker cache reconciliation, and withdrawal for mesh parties.

#![allow(unused_imports)]
pub mod tombstones;

#[allow(unused_imports)]
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use rusqlite::OptionalExtension;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::mesh_sync::app_config_sql;
use crate::mesh_sync::host::MeshDbHost;
use crate::mesh_sync::op;
use crate::mesh_sync::party_files::REGISTRY_MARKER;
use crate::mesh_sync::party_files::targeting::{
    device_spec_of, is_waterfall, stored_job_device_specs,
};
use crate::mesh_sync::party_files::{
    AuthorVerdict, PartyAuthorPolicy, RowAuthority, authority_of, claim_and_emit, folder_files,
    hash_of, local_device_hex, newest_row_op, party_ids_with_rows, resolve_device, safe_party_id,
    safe_relative_path, stored_files,
};
use crate::sqlite::SqliteError;

pub(crate) fn exceeds_file_limit(path: &Path) -> Result<bool, SqliteError> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.len() > super::PARTY_FILE_MAX_BYTES),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn materialized_file_mode(path: &str, content: &[u8], stored_mode: u32) -> u32 {
    if stored_mode == 0o644 && (path.ends_with(".sh") || content.starts_with(b"#!")) {
        0o755
    } else {
        stored_mode & 0o755
    }
}

/// Target-side materialization: write each replicated party's rows into
/// `parties/<id>/` under the [`MESH_MARKER`] and import the folder so the
/// definition is schedulable here. An existing folder whose rows were authored
/// here (or that no replicated rows claim) is the author's/user's and is never
/// touched -- the marker only breaks the tie when the rows carry no authorship
/// signal. Only the *resolved target* materializes, and only when every row's
/// authenticated op-log author passes `policy` -- any other device holds the
/// rows inert. The marker records the row-set hash of the last *successful*
/// import plus the manifest of files written, so a failed import is retried
/// on every pass instead of sticking silently, an unchanged party is not
/// re-imported, and the stale-file sweep only ever removes files a
/// materialize pass wrote. Owned folders whose rows stopped qualifying
/// (tombstoned away, retargeted, author no longer allowed) are withdrawn:
/// folder removed, imported definition deleted. Per-party failures are
/// reported without aborting the pass.
///
/// Trust boundary: everything written under the marker -- including `hooks:`
/// scripts, which [`proxy_party_engine::io::load_party_folder`] keeps for
/// `.mesh` folders and which later execute with the user's full privileges --
/// exists locally only as `party_files` rows admitted through the verified
/// mesh pull path ([`super::pull`]: per-op signature verification against the
/// trusted device registry). No unauthenticated route writes `party_files`,
/// and the author gate below additionally requires the newest authenticated
/// op-log author of *every* row to pass `policy` before anything touches
/// disk. A `.mesh` folder's hooks are therefore always the owner's own code,
/// signed by one of the owner's own trusted devices. Two hardenings limit the
/// blast radius if one of those devices is ever compromised: hooks execute
/// with a scrubbed environment ([`proxy_party_engine::hooks::HOOK_BASELINE_ENV`]
/// plus the session env, never this process's secrets), and materialized
/// modes are clamped to 0o755 below so nothing lands setuid or writable by
/// other local users.
/// Log-only wrapper over [`materialize_pass`] for callers that report lines without gating state.
pub fn materialize<D: MeshDbHost>(
    db: &D,
    data_root: &Path,
    policy: &PartyAuthorPolicy,
) -> Vec<String> {
    match materialize_pass(db, data_root, policy) {
        Ok((report, _failed)) => report,
        Err(error) => vec![format!("party files materialize failed: {error}")],
    }
}

pub fn try_materialize<D: MeshDbHost>(
    db: &D,
    data_root: &Path,
    policy: &PartyAuthorPolicy,
) -> Result<Vec<String>, SqliteError> {
    let (report, failed_parties) = materialize_pass(db, data_root, policy)?;
    if !failed_parties.is_empty() {
        return Err(SqliteError::Other(format!(
            "party materialization failed for: {}",
            failed_parties.join(", ")
        )));
    }
    Ok(report)
}

pub(crate) fn materialize_pass(
    db: &impl MeshDbHost,
    data_root: &Path,
    policy: &PartyAuthorPolicy,
) -> Result<(Vec<String>, Vec<String>), SqliteError> {
    let party_ids = party_ids_with_rows(db)?;
    let local = local_device_hex(db)?;
    let mut report = Vec::new();
    let mut failed_parties = Vec::new();
    let mut row_backed = BTreeSet::new();
    let mut definitions_changed = false;
    for party_id in party_ids {
        if !safe_party_id(&party_id) {
            report.push(format!("skipped party '{party_id}': unsafe id"));
            continue;
        }
        row_backed.insert(party_id.clone());
        let folder = data_root.join("parties").join(&party_id);
        let result = (|| -> Result<Option<String>, SqliteError> {
            if folder.join(REGISTRY_MARKER).is_file() {
                // Registry sync owns cdn folders; row authority never
                // overrides it.
                return Ok(None);
            }
            let rows = stored_files(db, &party_id)?;
            let owned = matches!(
                authority_of(db, &party_id, &rows)?,
                Some(RowAuthority::Remote)
            );
            if folder.exists() && !owned {
                // The author's own folder (its rows mirror this very disk
                // state), or a user folder with no replicated claim on the
                // id: never touch.
                return Ok(None);
            }
            let manifest = rows
                .get("party.yaml")
                .map(|(raw, _)| String::from_utf8_lossy(raw).into_owned());
            let _ = (
                &local,
                device_spec_of as fn(&str) -> Option<String>,
                is_waterfall as fn(&str) -> bool,
                resolve_device(db, "").ok(),
                stored_job_device_specs
                    as fn(&std::collections::BTreeMap<String, (Vec<u8>, u32)>) -> Vec<String>,
            );
            let targets_here = manifest.is_some();
            if !targets_here {
                if owned && folder.exists() {
                    withdraw(db, &folder, &party_id)?;
                    return Ok(Some(format!("withdrew mesh party '{party_id}'")));
                }
                return Ok(None);
            }
            let (reconciled, gate) = {
                let mesh = db.mesh_context();
                let _reconcile_guard = match mesh.as_ref() {
                    Some(mesh) => Some(
                        mesh.feed_reconcile_lock
                            .lock()
                            .map_err(|_| SqliteError::Busy("database is locked".into()))?,
                    ),
                    None => None,
                };
                let reconciled = mesh
                    .as_ref()
                    .is_none_or(|mesh| mesh.is_account_feed_reconciled());
                let gate = evaluate_party_rows(db, &party_id, &rows, policy)?;
                (reconciled, gate)
            };
            match gate {
                PartyRowGate::Allow => {}
                PartyRowGate::DenyPolicy => {
                    if owned && folder.exists() {
                        withdraw(db, &folder, &party_id)?;
                        return Ok(Some(format!("withdrew mesh party '{party_id}'")));
                    }
                    return Ok(None);
                }
                PartyRowGate::DenyUnvouched => {
                    if !reconciled {
                        return Ok(None);
                    }
                    if owned && folder.exists() {
                        withdraw(db, &folder, &party_id)?;
                        return Ok(Some(format!("withdrew mesh party '{party_id}'")));
                    }
                    return Ok(None);
                }
            }
            let state_key = format!("party_files.materialized.{party_id}");
            let failed_key = format!("party_files.failed.{party_id}");
            let withdrawn_key = format!("party_files.withdrawn.{party_id}");
            let tombstoned_ns_key = format!("party_files.tombstoned_ns.{party_id}");
            let tombstoned_dir_id_key = format!("party_files.tombstoned_dir_id.{party_id}");
            let previous_marker = db.get_app_config(&state_key).ok().flatten();
            let previously_owned: BTreeSet<&str> = previous_marker
                .as_deref()
                .map(|content| {
                    content
                        .lines()
                        .skip(1)
                        .filter(|line| !line.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let mut imported_marker = format!("mesh {}\n", hash_of(&rows));
            for path in rows.keys() {
                imported_marker.push_str(path);
                imported_marker.push('\n');
            }
            if folder.join("party.yaml").is_file()
                && (previous_marker.as_deref() == Some(imported_marker.as_str())
                    || db.get_app_config(&failed_key).ok().flatten().as_deref()
                        == Some(imported_marker.as_str()))
            {
                // The mode is not part of the marker's hash, so a mode-only
                // row change lands here: re-assert it without touching a
                // single byte of content.
                for (path, (content, mode)) in &rows {
                    if !safe_relative_path(path) {
                        continue;
                    }
                    let file = folder.join(path);
                    if exceeds_file_limit(&file)? {
                        continue;
                    }
                    let wanted = materialized_file_mode(path, content, *mode);
                    let current = fs::metadata(&file)
                        .map(|meta| meta.permissions().mode() & 0o7777)
                        .unwrap_or(wanted);
                    if current != wanted {
                        fs::set_permissions(&file, fs::Permissions::from_mode(wanted)).map_err(
                            |error| SqliteError::Other(format!("chmod {path}: {error}")),
                        )?;
                    }
                }
                return Ok(None);
            }
            for (path, (content, mode)) in &rows {
                if !safe_relative_path(path) {
                    tracing::warn!(party = %party_id, path, "party materialize: unsafe path skipped");
                    continue;
                }
                let file = folder.join(path);
                if exceeds_file_limit(&file)? {
                    continue;
                }
                if fs::read(&file).ok().as_ref() != Some(content) {
                    if let Some(parent) = file.parent() {
                        fs::create_dir_all(parent).map_err(|error| {
                            SqliteError::Other(format!("create {path}: {error}"))
                        })?;
                    }
                    fs::write(&file, content)
                        .map_err(|error| SqliteError::Other(format!("write {path}: {error}")))?;
                }
                // Re-asserted every pass, not only on content change, so a
                // mode-only edit (chmod +x on the author) converges. The path
                // is folder-relative and `safe_relative_path`-checked above:
                // a row's mode can only ever apply inside this party folder.
                // Clamped to 0o755: setuid/setgid/sticky and group/other
                // write never materialize, so a hook that was world-writable
                // on the author cannot land writable by other local users
                // here and be rewritten between materialization and firing.
                let wanted = materialized_file_mode(path, content, *mode);
                let current = fs::metadata(&file)
                    .map(|meta| meta.permissions().mode() & 0o7777)
                    .unwrap_or(0);
                if current != wanted {
                    fs::set_permissions(&file, fs::Permissions::from_mode(wanted))
                        .map_err(|error| SqliteError::Other(format!("chmod {path}: {error}")))?;
                }
            }
            // Sweep stale files: only a file a materialize pass wrote (the
            // marker's manifest) or a legacy schema name dies when no row
            // accounts for it. A file the user added by hand survives.
            for file in folder_files(&folder)? {
                if file.content.is_none() {
                    continue;
                }
                let on_disk = file.path;
                if rows.contains_key(&on_disk) {
                    continue;
                }
                if previously_owned.contains(on_disk.as_str()) {
                    fs::remove_file(folder.join(&on_disk)).map_err(|error| {
                        SqliteError::Other(format!("remove {on_disk}: {error}"))
                    })?;
                }
            }
            if let Err(error) = db.import_party_folder(&folder, true) {
                if party_manifest_tombstoned(db, &party_id).unwrap_or(false) {
                    let _ = withdraw(db, &folder, &party_id);
                    return Ok(Some(format!(
                        "withdrew deleted mesh party '{party_id}' after manifest tombstone"
                    )));
                }
                if matches!(error, SqliteError::InvalidArgument(_)) {
                    let _ = db.set_app_config(&failed_key, &imported_marker);
                }
                return Err(error);
            }
            crate::file_watch::record_party_folder_synced(&folder);
            if db.get_app_config(&failed_key).ok().flatten().is_some() {
                let _ = db.delete_app_config(&failed_key);
            }
            if db.get_app_config(&withdrawn_key).ok().flatten().is_some() {
                let _ = db.delete_app_config(&withdrawn_key);
            }
            if db
                .get_app_config(&tombstoned_ns_key)
                .ok()
                .flatten()
                .is_some()
            {
                let _ = db.delete_app_config(&tombstoned_ns_key);
            }
            if db
                .get_app_config(&tombstoned_dir_id_key)
                .ok()
                .flatten()
                .is_some()
            {
                let _ = db.delete_app_config(&tombstoned_dir_id_key);
            }
            let _ = db.set_app_config(&state_key, &imported_marker);
            Ok(Some(format!(
                "materialized mesh party '{party_id}' at '{}'",
                folder.display()
            )))
        })();
        match result {
            Ok(Some(line)) => {
                definitions_changed = true;
                report.push(line);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(party = %party_id, %error, "Failed to materialize mesh party");
                if !matches!(error, SqliteError::InvalidArgument(_)) {
                    failed_parties.push(party_id.clone());
                }
                report.push(format!(
                    "failed to materialize mesh party '{party_id}': {error}"
                ));
            }
        }
    }
    // A row-less mesh folder is ambiguous: file sync can arrive before the
    // replica has pulled any party_files rows. Withdraw only after this
    // replica has positively observed delete tombstones for the party.
    if let Ok(entries) = fs::read_dir(data_root.join("parties")) {
        for entry in entries.filter_map(Result::ok) {
            let folder = entry.path();
            let Some(party_id) = folder
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
            else {
                continue;
            };
            if row_backed.contains(&party_id)
                || folder.join(REGISTRY_MARKER).is_file()
                || !party_files_explicitly_tombstoned(db, &party_id).unwrap_or_else(|error| {
                    tracing::warn!(party = %party_id, %error, "Failed to inspect mesh party tombstones");
                    false
                })
            {
                continue;
            }
            match rowless_tombstoned_folder_verdict(db, &folder, &party_id) {
                Ok(TombstonedFolderVerdict::Withdraw) => match withdraw(db, &folder, &party_id) {
                    Ok(()) => {
                        definitions_changed = true;
                        report.push(format!("withdrew mesh party '{party_id}'"));
                    }
                    Err(error) => {
                        tracing::warn!(party = %party_id, %error, "Failed to withdraw mesh party");
                        failed_parties.push(party_id.clone());
                        report.push(format!(
                            "failed to withdraw mesh party '{party_id}': {error}"
                        ));
                    }
                },
                Ok(TombstonedFolderVerdict::Restore) if folder.join("party.yaml").is_file() => {
                    match claim_and_emit(db, data_root, &party_id) {
                        Ok(changed) if changed > 0 => {
                            if let Err(error) = db.import_party_folder(&folder, false) {
                                tracing::warn!(
                                    party = %party_id,
                                    %error,
                                    "Failed to import restored party folder"
                                );
                                failed_parties.push(party_id.clone());
                                report.push(format!(
                                    "failed to import restored party '{party_id}': {error}"
                                ));
                            } else {
                                definitions_changed = true;
                                report.push(format!("restored local party '{party_id}'"));
                            }
                        }
                        Ok(_) => {}
                        Err(error) => {
                            tracing::warn!(
                                party = %party_id,
                                %error,
                                "Failed to claim restored party folder"
                            );
                            failed_parties.push(party_id.clone());
                        }
                    }
                }
                Ok(TombstonedFolderVerdict::Restore | TombstonedFolderVerdict::Inert) => {}
                Err(error) => {
                    tracing::warn!(
                        party = %party_id,
                        %error,
                        "Failed to evaluate tombstoned party folder; deferring withdrawal"
                    );
                }
            }
        }
    }
    if definitions_changed {
        db.notify_party_definitions_changed();
    }
    Ok((report, failed_parties))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartyRowGate {
    Allow,
    DenyPolicy,
    DenyUnvouched,
}

pub(crate) fn evaluate_party_rows(
    db: &impl MeshDbHost,
    party_id: &str,
    rows: &std::collections::BTreeMap<String, (Vec<u8>, u32)>,
    policy: &PartyAuthorPolicy,
) -> Result<PartyRowGate, SqliteError> {
    if rows.is_empty() {
        return Ok(PartyRowGate::DenyPolicy);
    }
    let mut saw_unvouched = false;
    for path in rows.keys() {
        match newest_row_op(db, party_id, path)? {
            Some((author, _)) => match policy.evaluate(db, &author)? {
                AuthorVerdict::Allowed => {}
                AuthorVerdict::DeniedPolicy => return Ok(PartyRowGate::DenyPolicy),
                AuthorVerdict::DeniedUnvouched => saw_unvouched = true,
            },
            None => return Ok(PartyRowGate::DenyPolicy),
        }
    }
    if saw_unvouched {
        Ok(PartyRowGate::DenyUnvouched)
    } else {
        Ok(PartyRowGate::Allow)
    }
}

pub use tombstones::*;
