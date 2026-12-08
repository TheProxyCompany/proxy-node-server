//! Replica side of Proxy Pages over the mesh, the blocking half: decide
//! which `page_manifests` rows this Mac should hold bytes for ([`plan`]),
//! validate a manifest before a byte of it is fetched
//! ([`validate_manifest`]), assemble and verify a fetched bundle and swap it
//! in ([`commit_bundle`]), and finish observed tombstones
//! ([`finish_tombstones`]). The streaming fetcher is [`super::fetch`]; the
//! task that sequences all of this is [`super::replicator`].
//!
//! Contracts:
//!
//! - Rows are truth. A slug whose on-disk `page.json` bytes differ from the
//!   row's `page_json` is pending, whether the directory is stale, missing
//!   or hand-edited; the origin Mac is no exception.
//! - [`super::store::PAGES_STORE_LOCK`] is taken with
//!   [`super::store::store_guard`] inside blocking code only, never across
//!   an `.await`, and the helpers it protects (`rebuild_index`, `swap_in`,
//!   `mark_removed`, `clear_removed`) never take it themselves: the holder
//!   composes them. [`commit_bundle`] takes it; [`finish_tombstones`]
//!   expects its caller to.
//! - Withdraw only on a positively observed Delete head
//!   ([`super::manifest::explicitly_tombstoned`]); row absence alone never
//!   deletes. The removed marker is written for every observed Delete,
//!   directory or not, so the 404 says `removed` on a Mac that never landed
//!   the bundle too.
//! - [`commit_bundle`] re-reads the row inside its transaction, under the
//!   lock, and aborts when the version moved while fetching. A local
//!   publish records its row and swaps under the same lock in one
//!   transaction, so the two can only ever serialize, never interleave.

#[allow(unused_imports)]
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::manifest::{
    MAX_FILES, MAX_MANIFEST_BYTES, MAX_REPLICA_BUNDLE_BYTES, ManifestRow, TABLE,
    explicitly_tombstoned, live_rows, newest_head, read_row, rebuild_index, withdraw_bundle,
};
use super::publish::{PageRecord, PublishedFile, collect_files};
use super::store::{content_reference, pin_bundle_times, store_guard, version_of};
use super::{
    INDEX_FILE, MAX_FILE_BYTES, PAGE_ERROR_FILE, PAGE_MANIFEST_FILE, PagesStore,
    is_valid_path_component, is_valid_slug,
};
use crate::mesh_sync::host::MeshDbHost;
use crate::mesh_sync::op::{self, Mutation, ProxyDbOp, Scalar};
use crate::mesh_sync::party_files::{PartyAuthorPolicy, local_device_hex};
use crate::sqlite::SqliteError;

/// One bundle the planner wants on disk: its row, the parsed manifest, the
/// files not yet present (or size-mismatched) under `content/`, and the
/// device that authored the newest head, whose link is asked first.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub row: ManifestRow,
    pub record: PageRecord,
    pub files_missing: Vec<PublishedFile>,
    pub origin_device_hex: String,
}

impl Bundle {
    /// What the fetcher is asked for: only the files missing locally.
    pub fn fetch_plan(&self) -> FetchPlan {
        FetchPlan {
            slug: self.row.slug.clone(),
            version: self.row.version.clone(),
            files: self.files_missing.clone(),
        }
    }
}

/// What the fetcher is asked for: only the files missing locally.
#[derive(Debug, Clone)]
pub struct FetchPlan {
    pub slug: String,
    pub version: String,
    pub files: Vec<PublishedFile>,
}

/// What a fetch landed under `content/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchReport {
    /// `content/<sha>.<ext>` references written, sorted.
    pub fetched: Vec<String>,
    pub bytes: u64,
    /// The peer base URL that served the last file, for the landing log.
    pub peer: Option<String>,
}

/// Why a fetch gave up: at least one file failed on every peer. Files that
/// did land stay under `content/`, so the next attempt asks for less.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchError {
    pub slug: String,
    pub reason: String,
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.slug, self.reason)
    }
}

/// A row the planner will not materialize at this version: a manifest that
/// fails validation, or an author the policy refuses. Nothing is fetched;
/// the replicator logs it once per (slug, version, reason).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub slug: String,
    pub version: String,
    pub reason: String,
}

/// One pass's decisions.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Bundles to land, newest publish first.
    pub bundles: Vec<Bundle>,
    pub refused: Vec<Refusal>,
    /// Every live row for the local username, planned or not, so the
    /// replicator can forget state for slugs that are gone.
    pub known: Vec<String>,
}

/// Check a manifest row before any of its bytes are fetched: size, parse,
/// slug and username agreement (with the row and with this Mac), the
/// version being the sha256 of the bytes, a well-formed `published_at`, and
/// a file list this store can hold and serve. `Err` carries the reason the
/// replicator logs; the row is then left alone until its version changes.
pub fn validate_manifest(row: &ManifestRow, local_username: &str) -> Result<PageRecord, String> {
    if row.page_json.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest is {} bytes; the cap is {MAX_MANIFEST_BYTES}",
            row.page_json.len()
        ));
    }
    let record: PageRecord = serde_json::from_slice(&row.page_json)
        .map_err(|error| format!("manifest does not parse: {error}"))?;
    if record.slug != row.slug || !is_valid_slug(&record.slug) {
        return Err(format!("manifest names slug '{}'", record.slug));
    }
    if record.username != row.username {
        return Err(format!(
            "manifest username '{}' disagrees with the row's '{}'",
            record.username, row.username
        ));
    }
    if row.username != local_username {
        return Err(format!("manifest is for username '{}'", row.username));
    }
    if version_of(&row.page_json) != row.version {
        return Err("row version is not the sha256 of its page.json".to_string());
    }
    chrono::DateTime::parse_from_rfc3339(&record.published_at).map_err(|error| {
        format!(
            "published_at '{}' is not RFC 3339: {error}",
            record.published_at
        )
    })?;
    validate_files(&record.files, row.bundle_bytes)?;
    Ok(record)
}

fn validate_files(files: &[PublishedFile], bundle_bytes: u64) -> Result<(), String> {
    if files.is_empty() {
        return Err("manifest lists no files".to_string());
    }
    if files.len() > MAX_FILES {
        return Err(format!(
            "manifest lists {} files; the cap is {MAX_FILES}",
            files.len()
        ));
    }
    let mut seen = HashSet::new();
    let mut total: u64 = 0;
    for file in files {
        validate_path(&file.path)?;
        if !seen.insert(file.path.as_str()) {
            return Err(format!("manifest lists '{}' twice", file.path));
        }
        if file.bytes > MAX_FILE_BYTES {
            return Err(format!(
                "'{}' is {} bytes; the cap is {MAX_FILE_BYTES}",
                file.path, file.bytes
            ));
        }
        let hex_sha = file.sha256.len() == 64
            && file
                .sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !hex_sha {
            return Err(format!("'{}' has a malformed sha256", file.path));
        }
        total = total
            .checked_add(file.bytes)
            .ok_or_else(|| "bundle size overflows".to_string())?;
    }
    if !seen.contains(INDEX_FILE) {
        return Err(format!("manifest lists no {INDEX_FILE}"));
    }
    if total > MAX_REPLICA_BUNDLE_BYTES {
        return Err(format!(
            "bundle is {total} bytes; the cap is {MAX_REPLICA_BUNDLE_BYTES}"
        ));
    }
    if total != bundle_bytes {
        return Err(format!(
            "row says {bundle_bytes} bundle bytes; the manifest sums to {total}"
        ));
    }
    Ok(())
}

/// A bundle path the router can serve: slash-separated components from the
/// component alphabet, none dot-leading (the store's own entries are), and
/// never the manifest itself.
fn validate_path(path: &str) -> Result<(), String> {
    if path == PAGE_MANIFEST_FILE || path == PAGE_ERROR_FILE {
        return Err(format!("manifest lists {path} as a file"));
    }
    let servable = !path.is_empty()
        && path
            .split('/')
            .all(|component| is_valid_path_component(component) && !component.starts_with('.'));
    if !servable {
        return Err(format!("'{path}' is not a servable bundle path"));
    }
    Ok(())
}

static NO_USERNAME_WARNED: AtomicBool = AtomicBool::new(false);

/// Decide which rows to materialize. Rows for another username are
/// retained but never planned (nothing at all when `local_username` is
/// `None`, with one warning per process); a slug whose on-disk `page.json`
/// already equals the row's bytes is current and needs no further
/// decision; a row with no head is not materialized (the origin's sweep
/// gives it one); the newest head's author must pass `policy` unless it is
/// this Mac itself (its own publish is its own to rebuild, whatever the
/// policy says about peers); and the manifest must validate. Any
/// `content/` file whose size disagrees with the manifest is deleted and
/// planned as missing.
pub fn plan(
    db: &impl MeshDbHost,
    store: &PagesStore,
    local_username: Option<&str>,
    policy: &PartyAuthorPolicy,
) -> Result<Plan, SqliteError> {
    let Some(username) = local_username else {
        if !NO_USERNAME_WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                target: "pages",
                "mesh pages: no proxy.ing username configured; nothing materializes on this device"
            );
        }
        return Ok(Plan::default());
    };
    if !store.is_storage_available() {
        tracing::debug!(
            target: "pages",
            root = %store.root().display(),
            "mesh pages: storage target unavailable (external volume unmounted?); skipping pass"
        );
        return Ok(Plan::default());
    }
    let mut plan = Plan::default();
    let content_dir = store.content_dir();
    let local_hex = local_device_hex(db)?;
    for row in live_rows(db)? {
        if row.username != username {
            continue;
        }
        plan.known.push(row.slug.clone());
        match store.read_manifest_bytes(&row.slug) {
            Some(bytes) if bytes == row.page_json => continue,
            Some(_) => {}
            // A slug directory with no page.json is the author's: files
            // written into the folder that the folder sync has not
            // recorded yet. Landing the row over them would discard the
            // edit; the folder sync records it as the next version instead.
            None if store.slug_dir(&row.slug).is_dir() => continue,
            None => {}
        }
        let Some(head) = newest_head(db, &row.slug)? else {
            continue;
        };
        if head.is_delete() {
            continue;
        }
        let own = local_hex.as_deref() == Some(head.device_hex.as_str());
        if !own && !policy.allows(db, &head.device_hex)? {
            plan.refused.push(Refusal {
                slug: row.slug,
                version: row.version,
                reason: format!(
                    "author {} is not allowed by the mesh author policy",
                    head.device_hex
                ),
            });
            continue;
        }
        let record = match validate_manifest(&row, username) {
            Ok(record) => record,
            Err(reason) => {
                plan.refused.push(Refusal {
                    slug: row.slug,
                    version: row.version,
                    reason,
                });
                continue;
            }
        };
        let files_missing = missing_files(&content_dir, &record.files);
        plan.bundles.push(Bundle {
            row,
            record,
            files_missing,
            origin_device_hex: head.device_hex,
        });
    }
    Ok(plan)
}

/// The manifest files without a size-correct copy under `content_dir`,
/// one per content reference. A copy whose size disagrees (a truncated
/// crash write) is deleted first; a size-matching copy is trusted here and
/// re-verified by sha in [`commit_bundle`].
pub fn missing_files(content_dir: &Path, files: &[PublishedFile]) -> Vec<PublishedFile> {
    let mut missing = Vec::new();
    let mut seen = HashSet::new();
    for file in files {
        let reference = content_reference(file);
        if !seen.insert(reference.clone()) {
            continue;
        }
        let path = content_dir.join(&reference);
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() && metadata.len() == file.bytes => {}
            Ok(_) => {
                let _ = std::fs::remove_file(&path);
                missing.push(file.clone());
            }
            Err(_) => missing.push(file.clone()),
        }
    }
    missing
}

/// Assemble `<root>/.staging-<slug>-<uuid>` from `content/`, write
/// `page.json` verbatim from the row, require [`collect_files`] to equal
/// the manifest (deleting any content file whose sha disagrees), pin
/// mtimes, then under the store lock and inside one transaction re-read
/// the row, swap in, clear the markers and rebuild the index. Any error
/// removes the staging directory; nothing here ever runs Chrome or sips.
pub fn commit_bundle(
    db: &impl MeshDbHost,
    store: &PagesStore,
    bundle: &Bundle,
) -> Result<(), SqliteError> {
    let slug = bundle.row.slug.as_str();
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    store.ensure_root_dir()?;
    let staging = store
        .root()
        .join(format!(".staging-{slug}-{}", uuid::Uuid::new_v4()));
    let outcome = assemble(store, bundle, &staging).and_then(|()| {
        let _guard = store_guard();
        db.with_immediate_transaction("pages_materialize", || {
            let current = read_row(db, slug)?.map(|row| row.version);
            if current.as_deref() != Some(bundle.row.version.as_str()) {
                return Err(SqliteError::Other(format!(
                    "manifest for {slug} changed during the fetch (now {})",
                    current.as_deref().unwrap_or("gone")
                )));
            }
            store.swap_in(&staging, slug)
        })?;
        store.clear_removed(slug);
        store.clear_publish_intent(slug);
        rebuild_index(db, store)?;
        Ok(())
    });
    if outcome.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    outcome
}

/// Copy every manifest file from `content/` into `staging`, write the
/// manifest, verify the assembled bundle against it, pin mtimes.
fn assemble(store: &PagesStore, bundle: &Bundle, staging: &Path) -> Result<(), SqliteError> {
    let content_dir = store.content_dir();
    for file in &bundle.record.files {
        let source = content_dir.join(content_reference(file));
        let target = staging.join(&file.path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&source, &target)
            .map_err(|error| SqliteError::Other(format!("{}: {error}", file.path)))?;
    }
    std::fs::write(staging.join(PAGE_MANIFEST_FILE), &bundle.row.page_json)?;
    verify_assembled(&content_dir, staging, &bundle.record.files)?;
    pin_bundle_times(staging, &bundle.record.published_at)
}

/// The assembled bundle must be exactly the manifest's file set: same
/// paths, sizes and hashes. On a mismatch every content file whose bytes
/// disagree with its declared sha is deleted, so the next pass fetches it
/// again instead of trusting it.
fn verify_assembled(
    content_dir: &Path,
    staging: &Path,
    expected: &[PublishedFile],
) -> Result<(), SqliteError> {
    let mut actual = collect_files(staging)?;
    actual.sort_by(|a, b| a.path.cmp(&b.path));
    let mut wanted = expected.to_vec();
    wanted.sort_by(|a, b| a.path.cmp(&b.path));
    if actual == wanted {
        return Ok(());
    }
    let found: HashMap<&str, &PublishedFile> = actual
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let mut discarded = Vec::new();
    for file in expected {
        let matches = found
            .get(file.path.as_str())
            .is_some_and(|actual| actual.sha256 == file.sha256 && actual.bytes == file.bytes);
        if !matches {
            let _ = std::fs::remove_file(content_dir.join(content_reference(file)));
            discarded.push(file.path.clone());
        }
    }
    Err(SqliteError::Other(format!(
        "verification failed: {} of {} files disagree with the manifest ({})",
        discarded.len(),
        expected.len(),
        discarded.join(", ")
    )))
}

/// Withdraw every slug directory whose row is gone and whose newest head
/// is a Delete, write the removed marker for every observed Delete (with
/// or without a directory), and clear markers for slugs that have a live
/// row again. Returns the slugs withdrawn, with the index rebuilt when any
/// were. A filesystem problem with one slug is logged and that slug is
/// skipped this pass, so one stubborn directory never stalls the rest; a
/// database error is fatal. Caller holds the store lock.
pub fn finish_tombstones(
    db: &impl MeshDbHost,
    store: &PagesStore,
) -> Result<Vec<String>, SqliteError> {
    if !store.is_storage_available() {
        return Ok(Vec::new());
    }
    let mut withdrawn = Vec::new();
    for slug in store.slug_dirs() {
        if read_row(db, &slug)?.is_some() || !explicitly_tombstoned(db, &slug)? {
            continue;
        }
        if let Err(error) = withdraw_bundle(store, &slug) {
            tracing::warn!(target: "pages", %slug, %error, "mesh pages: withdraw skipped slug");
            continue;
        }
        tracing::info!(target: "pages", "mesh pages: withdrew {slug} (tombstone)");
        withdrawn.push(slug);
    }
    for slug in tombstoned_slugs(db)? {
        if store.is_removed(&slug) || read_row(db, &slug)?.is_some() {
            continue;
        }
        if let Err(error) = store.mark_removed(&slug) {
            tracing::warn!(
                target: "pages",
                %slug,
                %error,
                "mesh pages: removed marker not written; retried next pass"
            );
        }
    }
    for slug in store.removed_slugs() {
        if read_row(db, &slug)?.is_some() {
            store.clear_removed(&slug);
        }
    }
    if !withdrawn.is_empty() {
        rebuild_index(db, store)?;
    }
    Ok(withdrawn)
}

/// Every `page_manifests` head this device holds: `(row_pk, payload)`.
pub fn head_payloads(db: &impl MeshDbHost) -> Result<Vec<(String, Vec<u8>)>, SqliteError> {
    let conn = db.sqlite_conn();
    let mut stmt = conn
        .prepare(
            "SELECT row_pk, payload FROM oplog_db.oplog_heads
             WHERE store_id = ?1 AND table_name = ?2
             ORDER BY row_pk",
        )
        .map_err(|error| SqliteError::Other(format!("{TABLE} heads query: {error}")))?;
    let rows = stmt
        .query_map(rusqlite::params![op::STORE_ID, TABLE], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|error| SqliteError::Other(format!("{TABLE} heads query: {error}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| SqliteError::Other(format!("{TABLE} heads read: {error}")))
}

/// The slug a decoded head names: its single text key, else the raw
/// `row_pk` (which for one text key is the same string).
pub fn head_slug(row_pk: &str, op: &ProxyDbOp) -> String {
    match op.key.first().map(|field| &field.val) {
        Some(Scalar::Text(slug)) => slug.clone(),
        _ => row_pk.to_string(),
    }
}

/// Slugs whose materialized head is a Delete: the positive unpublish
/// evidence this device holds, whether or not it ever held the bundle. A
/// head that does not decode, or whose key is not a slug this store could
/// hold (remote ops validate column names, never key values), is skipped
/// with a warning, never fatal and never acted on.
pub fn tombstoned_slugs(db: &impl MeshDbHost) -> Result<Vec<String>, SqliteError> {
    let mut slugs = Vec::new();
    for (row_pk, payload) in head_payloads(db)? {
        match ProxyDbOp::decode(&payload) {
            Ok(op) if matches!(op.mutation, Mutation::Delete) => {
                let slug = head_slug(&row_pk, &op);
                if is_valid_slug(&slug) {
                    slugs.push(slug);
                } else {
                    warn_malformed_head_once(&row_pk);
                }
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(
                target: "pages",
                %row_pk,
                %error,
                "mesh pages: manifest head does not decode; skipped"
            ),
        }
    }
    Ok(slugs)
}

/// Delete heads already reported, by `row_pk`: a malformed key is logged
/// once per process, not once per pass.
static MALFORMED_HEADS_WARNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn warn_malformed_head_once(row_pk: &str) {
    let mut warned = MALFORMED_HEADS_WARNED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if warned.insert(row_pk.to_string()) {
        tracing::warn!(
            target: "pages",
            %row_pk,
            "mesh pages: Delete head names an invalid slug; ignored"
        );
    }
}
