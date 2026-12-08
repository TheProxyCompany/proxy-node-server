//! Standing parties over the mesh: device-targeted or fleet-replicated.
//!
//! A `parties/<id>/` folder rides the existing row-oriented op-log as
//! `party_files` rows -- one `(party_id, path, content, mode)` row per file --
//! and peers materialize those rows back into real folders and import them,
//! exactly mirroring how registry cdn parties materialize from the sync
//! payload ([`crate::database::sync`]'s `sync_party_definitions`). A manifest
//! that declares `device: <label_or_id>` runs on that one mesh peer; a
//! manifest with no `device:` replicates to the whole fleet for visibility
//! and failover, but fires only on its author. Ownership derives from the
//! replicated rows themselves ([`row_authority`]): the newest authenticated
//! op behind each row names its author, and a folder whose rows were authored
//! elsewhere is a replica this module may overwrite. The [`MESH_MARKER`] file
//! is a cache of that fact -- consulted only when the rows carry no authorship
//! signal -- never the source of truth: PT1 lost its marker file and the
//! marker-derived answer flipped a replicated party to locally-authored, so
//! it refused materialization (a schedule disable never landed) and exported
//! a rival stale copy of the definition to the mesh.
//!
//! Direction of flow:
//!
//! - **Author side** ([`sweep_emit`]): scan marker-less folders, mirror their
//!   files into `party_files` rows, and emit covering ops in the same
//!   transaction (D3). Unchanged files mint nothing -- the emission gate
//!   compares against the newest logged image. A device-targeted folder
//!   always authors here; a device-less folder authors only where it was
//!   first claimed (no replicated rows yet, or locally-minted newest ops), so
//!   two marker-less copies of one id on different devices never fight over
//!   the rows. Deleting the folder tombstones the rows, withdrawing the party
//!   from the fleet; only the author may withdraw, proven by a surviving
//!   marker-less folder or by locally-minted newest ops in the log.
//! - **Target side** ([`materialize`]): group replicated `party_files` rows by
//!   party, write them into `parties/<id>/` under the marker, and run the
//!   standing import so the definition becomes schedulable locally. A
//!   device-targeted party materializes only on its *resolved target*; a
//!   device-less party materializes on every device except its author (whose
//!   marker-less folder is never touched). Either way every row's
//!   authenticated op-log author must pass this device's
//!   [`PartyAuthorPolicy`]. Rows that stop qualifying (tombstoned away,
//!   retargeted, author no longer allowed) withdraw the folder and its
//!   imported definition.
//! - **Scheduler seam** ([`should_fire_locally`]): the recurrence tick asks
//!   this one question per definition. A device-targeted definition fires
//!   only on its target; a device-less definition fires only on its author --
//!   a mesh-materialized replica (its folder carries the marker) never
//!   cron-fires, so a party replicated to N devices still runs exactly once.

#![allow(unused_imports)]
pub const REGISTRY_MARKER: &str = ".registry";
pub mod emit_sweep;

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::app_config_sql;
use super::host::MeshDbHost;
use super::op;
use crate::sqlite::SqliteError;

/// Marker file caching a party folder's mesh ownership, the sibling of the
/// registry sync's `.registry` marker: folders carrying it were written from
/// replicated `party_files` rows. It is a cache -- [`row_authority`] over the
/// rows is the truth, so a lost marker cannot flip a replica to
/// locally-authored, and [`reconcile_markers`] rewrites it at boot. Its first
/// line records the row-set hash of the last successful import; the remaining
/// lines are the manifest of files materialization wrote and may sweep.
pub mod materialize;
pub mod targeting;

pub use materialize::materialize;
pub use materialize::{
    clear_path_tombstone_in_txn, clear_tombstone_in_txn, local_unix_nanos,
    stamp_path_tombstone_in_txn, stamp_tombstone_if_empty_in_txn, stamp_tombstone_in_txn,
    try_materialize,
};
pub use targeting::{
    ALWAYS_ON, ConversationOwner, FireTarget, RunOwner, WATERFALL, always_on_falls_to_this_mac,
    conversation_owner, conversation_owner_from_metadata, conversation_run_owner,
    definition_device_spec, device_label, fire_target, fire_target_for_device, fired_by_hand,
    is_always_on, is_peer_linked, is_waterfall, local_device_hex, local_fire_skip_reason,
    party_owner, remote_owner_for_conversation, resolve_device, resolve_waterfall_device,
    run_owner_for_stamp, should_fire_locally,
};

use rusqlite::OptionalExtension;

/// Which mesh peers may author device-targeted parties that THIS device will
/// materialize, import, and schedule. Fleet replication alone must not plant
/// runnable definitions: the fire-now path verifies a signature per request,
/// so the planting path verifies the authenticated op-log author of the
/// replicated rows against this policy. Configured with
/// `PROXY_MESH_PARTY_AUTHORS`: unset defaults to
/// [`PartyAuthorPolicy::TrustedOwnerDevices`]; `none` refuses every author;
/// anything else is a comma-separated allowlist of device labels or device-id
/// hex -- the same specs manifest `device:` targeting accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartyAuthorPolicy {
    /// Devices the operator vouched for (local or `trusted = 1` rows) that are
    /// not agent-root identities. Gossiped keys are never trusted, so a device
    /// nobody approved can never author here; agent identities can replicate
    /// but not schedule work onto this machine.
    TrustedOwnerDevices,
    /// Only devices matching one of these specs (label or device-id hex),
    /// resolved against the same local-or-trusted rows as `device:` targeting.
    /// A narrowing selector, never a grant: a named device still has to clear
    /// [`Self::evaluate`], so naming an agent root here does not
    /// let it schedule.
    Allowlist(Vec<String>),
    /// No author is accepted; nothing materializes on this device.
    None,
}

impl PartyAuthorPolicy {
    pub fn from_env() -> Self {
        let Ok(raw) = std::env::var("PROXY_MESH_PARTY_AUTHORS") else {
            return Self::TrustedOwnerDevices;
        };
        let raw = raw.trim();
        if raw.is_empty() {
            Self::TrustedOwnerDevices
        } else if raw.eq_ignore_ascii_case("none") {
            Self::None
        } else {
            Self::Allowlist(
                raw.split(',')
                    .map(str::trim)
                    .filter(|spec| !spec.is_empty())
                    .map(str::to_string)
                    .collect(),
            )
        }
    }

    /// Whether `author` (device-id hex) may plant schedulable parties here.
    /// Shared with [`super::widget_files`], which applies the same policy to
    /// replicated widget folders, and with [`crate::pages::replicate`],
    /// which materializes page bundles only from authors it admits.
    ///
    /// A variant only *selects* which authors it is willing to consider; it
    /// never grants authority. Eligibility is one shared predicate every
    /// branch passes through, so a new variant cannot quietly skip a rule the
    /// others enforce -- which is exactly how the allowlist branch came to let
    /// an agent-root identity schedule work here.
    pub fn allows(&self, db: &impl MeshDbHost, author: &str) -> Result<bool, SqliteError> {
        Ok(self.evaluate(db, author)? == AuthorVerdict::Allowed)
    }

    pub(super) fn evaluate(
        &self,
        db: &impl MeshDbHost,
        author: &str,
    ) -> Result<AuthorVerdict, SqliteError> {
        if matches!(self, Self::None) || db.device_is_retired(author)? {
            return Ok(AuthorVerdict::DeniedPolicy);
        }
        if db.agent_id_for_device(author)?.is_some() {
            tracing::warn!(
                author = %author.chars().take(8).collect::<String>(),
                "author_ineligible: agent_identity"
            );
            return Ok(AuthorVerdict::DeniedPolicy);
        }
        let row: Option<(bool, bool)> = db
            .sqlite_conn()
            .query_row(
                "SELECT is_local != 0, trusted != 0
                 FROM devices WHERE device_id = ?1",
                rusqlite::params![author],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| SqliteError::Other(format!("author lookup: {error}")))?;
        let Some((is_local, trusted)) = row else {
            return Ok(AuthorVerdict::DeniedUnvouched);
        };
        let vouched = is_local || trusted;
        if !vouched {
            return Ok(AuthorVerdict::DeniedUnvouched);
        }
        match self {
            Self::None => Ok(AuthorVerdict::DeniedPolicy),
            Self::TrustedOwnerDevices => Ok(AuthorVerdict::Allowed),
            Self::Allowlist(specs) => {
                for spec in specs {
                    if resolve_device(db, spec)?.as_deref() == Some(author) {
                        return Ok(AuthorVerdict::Allowed);
                    }
                }
                Ok(AuthorVerdict::DeniedPolicy)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthorVerdict {
    Allowed,
    DeniedPolicy,
    DeniedUnvouched,
}

/// The newest logged op covering one `party_files` row, as
/// `(hlc, author_device_hex, op_id, origin)`. Authorship comes from the op-log
/// because ops are signed and verified on pull: who last wrote a row is a fact
/// every replica derives identically from authenticated state, never a
/// replicated claim a peer could forge.
pub(crate) type RowOpHeadMeta = (i64, String, Vec<u8>, i64);

pub(crate) fn newest_row_op_meta(
    db: &impl MeshDbHost,
    party_id: &str,
    path: &str,
) -> Result<Option<RowOpHeadMeta>, SqliteError> {
    let row_pk = op::row_pk_of(&[("party_id", party_id), ("path", path)]);
    let local = local_device_hex(db)?;
    let conn = db.sqlite_conn();
    let head = conn
        .query_row(
            "SELECT heads.hlc, heads.device_id, heads.op_id, history.origin
             FROM oplog_db.oplog_heads AS heads
             LEFT JOIN oplog_db.oplog AS history ON history.op_id = heads.op_id
             WHERE heads.store_id = ?1 AND heads.table_name = 'party_files'
               AND heads.row_pk = ?2",
            rusqlite::params![op::STORE_ID, row_pk],
            |row| {
                let hlc = row.get::<_, i64>(0)?;
                let author = hex::encode(row.get::<_, Vec<u8>>(1)?);
                let op_id = row.get::<_, Vec<u8>>(2)?;
                let origin = match row.get::<_, Option<i64>>(3)? {
                    Some(origin) => origin,
                    None if local.as_deref() == Some(author.as_str()) => op::ORIGIN_LOCAL,
                    None => op::ORIGIN_REMOTE,
                };
                Ok((hlc, author, op_id, origin))
            },
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("party_files head lookup: {error}")))?;
    if head.is_some() {
        return Ok(head);
    }

    // A head can be absent only while the bounded v83 backfill is still
    // covering legacy history. Preserve correctness during that window with
    // the old per-row seek; steady state never scans history here.
    conn.query_row(
        "SELECT hlc, device_id, op_id, origin FROM oplog_db.oplog INDEXED BY idx_oplog_lww
             WHERE store_id = ?1 AND table_name = 'party_files' AND row_pk = ?2 AND applied = 1
             ORDER BY hlc DESC, device_id DESC, op_id DESC
             LIMIT 1",
        rusqlite::params![op::STORE_ID, row_pk],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                hex::encode(row.get::<_, Vec<u8>>(1)?),
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    )
    .optional()
    .map_err(|error| SqliteError::Other(format!("party_files op lookup: {error}")))
}

pub(crate) fn newest_row_op(
    db: &impl MeshDbHost,
    party_id: &str,
    path: &str,
) -> Result<Option<(String, i64)>, SqliteError> {
    Ok(newest_row_op_meta(db, party_id, path)?.map(|(_, author, _, origin)| (author, origin)))
}

/// Who the replicated rows say authored a party, derived from the single
/// highest-HLC authenticated op across all `party_files` rows for `party_id`.
pub use crate::RowAuthority;

/// Row-derived authorship: the one question that decides whether a local
/// party folder is locally-authored or mesh-materialized. `None` when no rows
/// exist, or when rows predate op-logging (nobody else can author those):
/// the mesh knows nothing, and callers may fall back to the marker cache.
pub fn row_authority(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<Option<RowAuthority>, SqliteError> {
    authority_of(db, party_id, &stored_files(db, party_id)?)
}

pub(crate) fn stored_paths(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<Vec<String>, SqliteError> {
    let conn = db.sqlite_conn();
    let mut stmt = conn
        .prepare_cached("SELECT path FROM party_files WHERE party_id = ?1")
        .map_err(|error| SqliteError::Other(format!("party_files path query: {error}")))?;
    let rows = stmt
        .query_map(rusqlite::params![party_id], |row| row.get::<_, String>(0))
        .map_err(|error| SqliteError::Other(format!("party_files path query: {error}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| SqliteError::Other(format!("party_files path row: {error}")))
}

pub(crate) fn winning_row_op_author<'a>(
    db: &impl MeshDbHost,
    party_id: &str,
    paths: impl IntoIterator<Item = &'a str>,
) -> Result<Option<(String, i64)>, SqliteError> {
    let mut winner: Option<(i64, String, Vec<u8>, i64)> = None;
    for path in paths {
        let Some(candidate) = newest_row_op_meta(db, party_id, path)? else {
            continue;
        };
        let beats = match &winner {
            None => true,
            Some((w_hlc, w_author, w_op_id, _)) => {
                (candidate.0, &candidate.1, &candidate.2) > (*w_hlc, w_author, w_op_id)
            }
        };
        if beats {
            winner = Some(candidate);
        }
    }
    Ok(winner.map(|(_, author, _, origin)| (author, origin)))
}

pub(super) fn row_author_device_hex(db: &impl MeshDbHost, party_id: &str) -> Option<String> {
    let paths = stored_paths(db, party_id).ok()?;
    let (author, origin) =
        winning_row_op_author(db, party_id, paths.iter().map(String::as_str)).ok()??;
    let local = local_device_hex(db).ok().flatten();
    if origin == op::ORIGIN_LOCAL || local.as_deref() == Some(author.as_str()) {
        local.or(Some(author))
    } else if db.device_key_is_trusted(&author).unwrap_or(false) {
        Some(author)
    } else {
        None
    }
}

pub(crate) fn authority_of(
    db: &impl MeshDbHost,
    party_id: &str,
    stored: &BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<Option<RowAuthority>, SqliteError> {
    let local = local_device_hex(db)?;
    let Some((author, origin)) =
        winning_row_op_author(db, party_id, stored.keys().map(String::as_str))?
    else {
        return Ok(None);
    };
    if origin == op::ORIGIN_LOCAL || local.as_deref() == Some(author.as_str()) {
        Ok(Some(RowAuthority::Local))
    } else {
        Ok(Some(RowAuthority::Remote))
    }
}

/// Whether this party is a mesh replica on this device: rows are truth, the
/// `.mesh` marker only breaks the tie when the rows carry no authorship
/// signal. A missing marker therefore cannot flip a replicated party to
/// locally-authored.
pub fn replica_here(db: &impl MeshDbHost, _folder: &Path, party_id: &str) -> bool {
    let Some(author) = row_author_device_hex(db, party_id) else {
        return false;
    };
    !targeting::is_local_device_id(db, &author).unwrap_or(false)
}

/// Content fingerprint of a party's `party_files` rows: SHA-256 over the
/// sorted `(path, content)` set, or `None` when no rows exist. The author
/// sends it with a remote fire request and the target compares against its
/// own rows before dispatch, so a fire refuses loudly instead of silently
/// executing a definition that lags the author's latest edit.
pub fn rows_hash(db: &impl MeshDbHost, party_id: &str) -> Result<Option<String>, SqliteError> {
    let rows = stored_files(db, party_id)?;
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(hash_of(&rows)))
}

/// Content-only on purpose: `mode` stays out of the hash so it never desyncs a
/// fire request, and [`materialize`] re-asserts permissions on every pass, so a
/// mode-only change (chmod +x on the author) still converges on the target.
pub(crate) fn hash_of(rows: &BTreeMap<String, (Vec<u8>, u32)>) -> String {
    let mut hasher = Sha256::new();
    for (path, (content, _)) in rows {
        hasher.update((path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update((content.len() as u64).to_le_bytes());
        hasher.update(content);
    }
    hex::encode(hasher.finalize())
}

pub(crate) const PARTY_FILE_MAX_BYTES: u64 = 16 * 1024 * 1024;

// A party file at the cap, with its row columns, still fits one emitted op.
const _: () = assert!(PARTY_FILE_MAX_BYTES as usize + 64 * 1024 <= crate::MAX_OP_PAYLOAD_BYTES);

pub(super) struct FolderFile {
    path: String,
    content: Option<Vec<u8>>,
    mode: u32,
    latest_ns: Option<u128>,
}

/// Inventory non-hidden files, retaining oversized paths for deletion checks.
pub(super) fn folder_files(folder: &Path) -> Result<Vec<FolderFile>, SqliteError> {
    let mut files = Vec::new();
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|error| SqliteError::Other(format!("read {}: {error}", dir.display())))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| SqliteError::Other(format!("read dir entry: {error}")))?;
            let path = entry.path();
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let relative = path
                    .strip_prefix(folder)
                    .map_err(|_| SqliteError::Other("file escapes party folder".to_string()))?
                    .to_string_lossy()
                    .into_owned();
                let file = fs::File::open(&path)
                    .map_err(|error| SqliteError::Other(format!("open {relative}: {error}")))?;
                let metadata = file
                    .metadata()
                    .map_err(|error| SqliteError::Other(format!("stat {relative}: {error}")))?;
                let mut content = None;
                if metadata.len() <= PARTY_FILE_MAX_BYTES {
                    let mut bytes = Vec::new();
                    file.take(PARTY_FILE_MAX_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|error| SqliteError::Other(format!("read {relative}: {error}")))?;
                    if bytes.len() as u64 <= PARTY_FILE_MAX_BYTES {
                        content = Some(bytes);
                    }
                }
                if content.is_none() {
                    tracing::debug!(path = %path.display(), "party file exceeds 16 MiB; inventory only");
                }
                files.push(FolderFile {
                    path: relative,
                    content,
                    mode: metadata.permissions().mode() & 0o777,
                    // Uses max(mtime, ctime) so mv/cp -a/touch restores after a delete count as fresh local edits.
                    latest_ns: materialize::metadata_latest_unix_nanos(&metadata),
                });
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

pub(crate) fn stored_files(
    db: &impl MeshDbHost,
    party_id: &str,
) -> Result<BTreeMap<String, (Vec<u8>, u32)>, SqliteError> {
    let conn = db.sqlite_conn();
    let mut stmt = conn
        .prepare("SELECT path, CAST(content AS BLOB), mode FROM party_files WHERE party_id = ?1")
        .map_err(|error| SqliteError::Other(format!("party_files query: {error}")))?;
    let rows = stmt
        .query_map(rusqlite::params![party_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                (row.get::<_, Vec<u8>>(1)?, row.get::<_, i64>(2)? as u32),
            ))
        })
        .map_err(|error| SqliteError::Other(format!("party_files query: {error}")))?;
    rows.collect::<Result<BTreeMap<_, _>, _>>()
        .map_err(|error| SqliteError::Other(format!("party_files rows: {error}")))
}

pub(crate) fn party_ids_with_rows(db: &impl MeshDbHost) -> Result<Vec<String>, SqliteError> {
    let conn = db.sqlite_conn();
    let mut stmt = conn
        .prepare("SELECT DISTINCT party_id FROM party_files ORDER BY party_id")
        .map_err(|error| SqliteError::Other(format!("party_files scan: {error}")))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| SqliteError::Other(format!("party_files scan: {error}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| SqliteError::Other(format!("party_files scan: {error}")))
}

pub fn has_unmaterialized_party_files(db: &impl MeshDbHost) -> Result<bool, SqliteError> {
    for party_id in party_ids_with_rows(db)? {
        if !safe_party_id(&party_id) {
            continue;
        }
        if db
            .sqlite_conn()
            .query_row(
                "SELECT 1 FROM party_definitions WHERE id = ?1",
                rusqlite::params![&party_id],
                |_| Ok(()),
            )
            .optional()?
            .is_none()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn safe_party_id(id: &str) -> bool {
    !id.is_empty() && !id.contains('/') && id != "." && id != ".."
}

pub(super) fn safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.split('/').any(|part| part == ".." || part.is_empty())
        && !path.split('/').any(|part| part.starts_with('.'))
}

pub use emit_sweep::*;
