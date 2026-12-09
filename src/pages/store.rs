//! Store-level mechanics shared by the origin publish path, `proxy page
//! remove` and the mesh replicator: the store lock, the atomic bundle swap,
//! the `.removed/` and `.publish-intent/` markers, mtime pinning, the
//! content-addressed copy of a bundle, and the username the index
//! derivation keys on.
//!
//! Locking contract: [`PAGES_STORE_LOCK`] guards every mutation of the store
//! root (a swap, a removal, a `pages.json` write). Callers take it with
//! [`store_guard`] inside a blocking context and never across an `.await`.
//! Nothing in this file or in [`super::manifest`] takes the lock itself:
//! `rebuild_index`, `swap_in`, `mark_removed` and friends all assume the
//! caller holds it, so a holder can compose them without re-entering a
//! non-reentrant `std::sync::Mutex`.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::publish::{PageRecord, PublishedFile};
use super::{PAGE_MANIFEST_FILE, PageIndexEntry, PagesStore, is_valid_slug};
use crate::mesh_sync::host::MeshDbHost;
use crate::sqlite::SqliteError;

/// The app's proxy.ing domain store, next to `proxy.db`.
pub const DOMAINS_FILE: &str = "proxy-ing-domains.json";
/// Store-root directory of removed-slug markers. Dot-prefixed, so no request
/// can reach it: slugs never start with `.`.
const REMOVED_DIR: &str = ".removed";
/// Store-root directory of publish-intent markers: `<slug>` holds the
/// version a local publish is about to swap in. Its presence after a crash
/// is what lets the sweep tell "my own publish that never got recorded"
/// from "disk drifted away from the row", so only the former is re-recorded.
const INTENT_DIR: &str = ".publish-intent";
/// Staging and trash directories older than this are crash leftovers.
pub(crate) const STALE_DIR_AGE: Duration = Duration::from_secs(60 * 60);

/// Serializes every mutation of the store root. See the module docs for the
/// contract; take it through [`store_guard`].
pub(crate) static PAGES_STORE_LOCK: Mutex<()> = Mutex::new(());

/// Acquire [`PAGES_STORE_LOCK`], recovering from poisoning: the guard
/// protects filesystem ordering, not in-memory invariants, so a panic under
/// it leaves nothing to repair.
pub fn store_guard() -> MutexGuard<'static, ()> {
    PAGES_STORE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl PagesStore {
    /// Tag every page response with `x-proxy-pages-device: <tag>` (the first
    /// 16 hex of the mesh device id) so the edge can tell which Mac
    /// answered. Only meaningful when the server is started with the real
    /// mesh identity; a standalone server's throwaway id is still a valid,
    /// if meaningless, tag.
    pub fn with_device_tag(mut self, tag: String) -> Self {
        self.device_tag = Some(tag);
        self
    }

    /// The instance data root the store hangs off (`<data_dir>/pages`).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// `<data_dir>/content`: the content-addressed copies of every bundle
    /// file, the layout [`crate::content_store::storage::store_bytes`] writes and
    /// `GET /v1/content/{reference}` serves.
    pub fn content_dir(&self) -> PathBuf {
        self.data_dir.join("content")
    }

    pub fn device_tag(&self) -> Option<&str> {
        self.device_tag.as_deref()
    }

    /// Ensure `<data_dir>/pages` exists as a real directory, unlinking any
    /// broken symlink left behind by an unmounted external volume so
    /// `create_dir_all` never fails with `EEXIST (os error 17)`.
    pub(crate) fn ensure_root_dir(&self) -> Result<(), SqliteError> {
        if std::fs::symlink_metadata(&self.root).is_ok_and(|meta| meta.file_type().is_symlink())
            && !self.root.exists()
        {
            let _ = std::fs::remove_file(&self.root);
        }
        std::fs::create_dir_all(&self.root)?;
        Ok(())
    }

    /// Returns `false` when `<data_dir>/pages` is a dangling symlink (e.g. an
    /// unmounted external drive), so replication skips quietly instead of
    /// failing every minute with `EEXIST` (`os error 17`).
    pub fn is_storage_available(&self) -> bool {
        match std::fs::symlink_metadata(&self.root) {
            Ok(meta) if meta.file_type().is_symlink() => self.root.is_dir(),
            Ok(meta) => meta.is_dir(),
            Err(_) => true,
        }
    }

    /// Write `pages.json` atomically: a request never observes a
    /// half-written listing, and a crash leaves either the old file or the
    /// new one. Caller holds [`PAGES_STORE_LOCK`].
    pub fn write_index(&self, entries: &[PageIndexEntry]) -> Result<(), SqliteError> {
        self.ensure_root_dir()?;
        let bytes = serde_json::to_vec_pretty(entries)?;
        let temp = self
            .root
            .join(format!(".pages.json.tmp-{}", uuid::Uuid::new_v4()));
        std::fs::write(&temp, bytes)?;
        if let Err(error) = std::fs::rename(&temp, self.index_path()) {
            let _ = std::fs::remove_file(&temp);
            return Err(error.into());
        }
        Ok(())
    }

    /// Replace `<root>/<slug>` with `staging` in two renames: the live
    /// directory moves to `.trash-<slug>-<uuid>` and staging moves into its
    /// place, so a request sees the old bundle or the new one, never a
    /// missing or half-copied one. A failed second rename puts the old
    /// bundle back. Caller holds [`PAGES_STORE_LOCK`].
    pub fn swap_in(&self, staging: &Path, slug: &str) -> Result<(), SqliteError> {
        if !is_valid_slug(slug) {
            return Err(SqliteError::InvalidArgument(format!(
                "invalid slug '{slug}'"
            )));
        }
        self.ensure_root_dir()?;
        let final_dir = self.slug_dir(slug);
        let trash = self
            .root
            .join(format!(".trash-{slug}-{}", uuid::Uuid::new_v4()));
        let had_live = final_dir.exists();
        if had_live {
            std::fs::rename(&final_dir, &trash)?;
        }
        if let Err(error) = std::fs::rename(staging, &final_dir) {
            if had_live {
                let _ = std::fs::rename(&trash, &final_dir);
            }
            return Err(error.into());
        }
        if had_live {
            let _ = std::fs::remove_dir_all(&trash);
        }
        Ok(())
    }

    fn removed_dir(&self) -> PathBuf {
        self.root.join(REMOVED_DIR)
    }

    fn removed_marker(&self, slug: &str) -> PathBuf {
        self.removed_dir().join(slug)
    }

    /// Record that `slug` was removed on purpose (locally or by an observed
    /// mesh tombstone), so its 404 can say so. Caller holds the lock.
    pub fn mark_removed(&self, slug: &str) -> Result<(), SqliteError> {
        if !is_valid_slug(slug) {
            return Err(SqliteError::InvalidArgument(format!(
                "invalid slug '{slug}'"
            )));
        }
        self.ensure_root_dir()?;
        std::fs::create_dir_all(self.removed_dir())?;
        std::fs::write(self.removed_marker(slug), b"")?;
        Ok(())
    }

    /// Drop the removed marker (a publish or a landed replica resurrects the
    /// slug). Best effort; a missing marker is the common case.
    pub fn clear_removed(&self, slug: &str) {
        if is_valid_slug(slug) {
            let _ = std::fs::remove_file(self.removed_marker(slug));
        }
    }

    /// Whether `slug` carries a removed marker. One `stat`.
    pub fn is_removed(&self, slug: &str) -> bool {
        is_valid_slug(slug) && self.removed_marker(slug).is_file()
    }

    /// Slugs with a removed marker, for the tombstone sweep.
    pub(crate) fn removed_slugs(&self) -> Vec<String> {
        child_names(&self.removed_dir(), |entry| entry.is_file())
    }

    fn intent_marker(&self, slug: &str) -> PathBuf {
        self.root.join(INTENT_DIR).join(slug)
    }

    /// Note that a local publish of `version` is about to be swapped in.
    /// Cleared once the row and op are durably recorded.
    pub(crate) fn mark_publish_intent(&self, slug: &str, version: &str) -> Result<(), SqliteError> {
        if !is_valid_slug(slug) {
            return Err(SqliteError::InvalidArgument(format!(
                "invalid slug '{slug}'"
            )));
        }
        self.ensure_root_dir()?;
        std::fs::create_dir_all(self.root.join(INTENT_DIR))?;
        std::fs::write(self.intent_marker(slug), version.as_bytes())?;
        Ok(())
    }

    /// The version a crashed local publish meant to record, if any.
    pub(crate) fn publish_intent(&self, slug: &str) -> Option<String> {
        if !is_valid_slug(slug) {
            return None;
        }
        std::fs::read_to_string(self.intent_marker(slug))
            .ok()
            .map(|version| version.trim().to_string())
            .filter(|version| !version.is_empty())
    }

    pub(crate) fn clear_publish_intent(&self, slug: &str) {
        if is_valid_slug(slug) {
            let _ = std::fs::remove_file(self.intent_marker(slug));
        }
    }

    /// Every store-root child directory named like a slug that holds a
    /// `page.json`, sorted. A missing root reads as empty.
    pub fn slug_dirs(&self) -> Vec<String> {
        child_names(&self.root, |entry| {
            entry.is_dir() && entry.join(PAGE_MANIFEST_FILE).is_file()
        })
        .into_iter()
        .filter(|name| is_valid_slug(name))
        .collect()
    }

    /// The exact bytes of `<slug>/page.json`, when the bundle is on disk.
    pub fn read_manifest_bytes(&self, slug: &str) -> Option<Vec<u8>> {
        if !is_valid_slug(slug) {
            return None;
        }
        std::fs::read(self.slug_dir(slug).join(PAGE_MANIFEST_FILE)).ok()
    }

    /// Remove `.staging-*` and `.trash-*` leftovers older than `max_age`
    /// (a crashed publish or replica commit). Returns how many went.
    pub(crate) fn reap_stale_dirs(&self, max_age: Duration) -> usize {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return 0;
        };
        let now = SystemTime::now();
        let mut reaped = 0;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !(name.starts_with(".staging-") || name.starts_with(".trash-")) {
                continue;
            }
            let stale = entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age >= max_age);
            if stale && std::fs::remove_dir_all(entry.path()).is_ok() {
                reaped += 1;
            }
        }
        reaped
    }
}

/// Sorted UTF-8 child names of `dir` whose path passes `keep`. A missing or
/// unreadable directory reads as empty.
fn child_names(dir: &Path, keep: impl Fn(&Path) -> bool) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|entry| keep(&entry.path()))
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();
    names
}

/// A page's version: lowercase hex sha256 of its exact `page.json` bytes.
/// The same bytes on every Mac, so the same version everywhere.
pub fn version_of(page_json: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(page_json))
}

/// The content-store extension for a bundle path: the lowercase extension
/// when it is `^[a-z0-9]{1,16}$`, else `bin`.
pub fn content_ext(path: &str) -> String {
    let extension = Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let simple = !extension.is_empty()
        && extension.len() <= 16
        && extension
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    if simple { extension } else { "bin".to_string() }
}

/// `<sha256>.<ext>`: the file's name under `<data_dir>/content/` and the
/// `reference` a peer fetches it by at `GET /v1/content/{reference}`.
pub fn content_reference(file: &PublishedFile) -> String {
    format!("{}.{}", file.sha256, content_ext(&file.path))
}

/// The second `published_at` (RFC 3339) falls in, as a `SystemTime`: the
/// mtime every file of the bundle is pinned to.
pub(crate) fn published_at_floor(published_at: &str) -> Result<SystemTime, SqliteError> {
    let parsed = chrono::DateTime::parse_from_rfc3339(published_at).map_err(|error| {
        SqliteError::InvalidArgument(format!(
            "published_at '{published_at}' is not RFC 3339: {error}"
        ))
    })?;
    let seconds = u64::try_from(parsed.timestamp()).map_err(|_| {
        SqliteError::InvalidArgument(format!("published_at '{published_at}' precedes the epoch"))
    })?;
    Ok(UNIX_EPOCH + Duration::from_secs(seconds))
}

/// Pin the mtime of every regular file under `dir` (`page.json` included)
/// to `floor(published_at)` with zero nanoseconds, so the stat-derived ETag
/// `"{len:x}-{secs:x}00000000"` is identical on every Mac that holds the
/// same bytes. Files are opened read-only: `futimens` needs ownership, not
/// write access, so a read-only asset in the bundle is fine.
pub(crate) fn pin_bundle_times(dir: &Path, published_at: &str) -> Result<(), SqliteError> {
    let modified = published_at_floor(published_at)?;
    fn walk(dir: &Path, modified: SystemTime) -> Result<(), SqliteError> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                walk(&path, modified)?;
            } else if file_type.is_file() {
                std::fs::File::open(&path)?
                    .set_times(std::fs::FileTimes::new().set_modified(modified))?;
            }
        }
        Ok(())
    }
    walk(dir, modified)
}

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Copy every non-empty file of a bundle into `<data_dir>/content/<sha>.<ext>`
/// (the content-addressed store peers fetch from). Empty bundle assets are
/// verified against `EMPTY_SHA256` without creating a zero-byte attachment blob.
/// Idempotent: an existing, size-correct copy is left alone. Files are read one
/// at a time, so the peak is one bundle file, never the bundle.
pub(crate) fn store_bundle_content(
    data_dir: &Path,
    dir: &Path,
    files: &[PublishedFile],
) -> Result<(), SqliteError> {
    for file in files {
        let bytes = std::fs::read(dir.join(&file.path))?;
        if file.bytes == 0 || bytes.is_empty() {
            if !bytes.is_empty() || file.bytes != 0 || file.sha256 != EMPTY_SHA256 {
                return Err(SqliteError::Other(format!(
                    "{}: empty bundle asset does not match declared 0-byte sha256 ({})",
                    file.path, file.sha256
                )));
            }
            continue;
        }
        let stored =
            crate::content_store::storage::store_bytes(data_dir, &bytes, &content_ext(&file.path))
                .map_err(|error| {
                    SqliteError::Other(format!("content store for {}: {error}", file.path))
                })?;
        if stored.hash != file.sha256 {
            return Err(SqliteError::Other(format!(
                "{}: on-disk sha256 {} does not match the manifest's {}",
                file.path, stored.hash, file.sha256
            )));
        }
    }
    Ok(())
}

/// The `username` of the first `isEnabled` entry in the app's domain store.
pub fn enabled_domain_username(path: &Path) -> Option<String> {
    let entries: Vec<Value> = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    entries
        .iter()
        .filter(|entry| entry.get("isEnabled").and_then(Value::as_bool) == Some(true))
        .find_map(|entry| entry.get("username").and_then(Value::as_str))
        .map(|username| username.trim().to_ascii_lowercase())
        .filter(|username| !username.is_empty())
}

/// The proxy.ing username this Mac serves pages for: the enabled entry in
/// `<data_dir>/proxy-ing-domains.json`, else the tunnel config in proxy.db.
/// `None` when neither names one; the index is then left alone.
pub fn local_username(store: &PagesStore, db: &impl MeshDbHost) -> Option<String> {
    if let Some(username) = enabled_domain_username(&store.data_dir().join(DOMAINS_FILE)) {
        return Some(username);
    }
    db.tunnel_username()
        .map(|u| u.trim().to_ascii_lowercase())
        .filter(|username| !username.is_empty())
}

impl From<&PageRecord> for PageIndexEntry {
    fn from(record: &PageRecord) -> Self {
        PageIndexEntry {
            slug: record.slug.clone(),
            title: record.title.clone(),
            description: record.description.clone(),
            published_at: record.published_at.clone(),
            username: record.username.clone(),
            url: record.url.clone(),
            og_image: record.og_image,
            og_image_url: record.og_image_url.clone(),
            icon_url: record.icon_url.clone(),
            visibility: record.visibility,
        }
    }
}

impl crate::Store for PagesStore {
    type Op = crate::ProxyDbOp;
    type Error = SqliteError;

    fn store_id(&self) -> crate::StoreId {
        crate::StoreId::new("pages").expect("pages is a valid store id")
    }

    fn encode(&self, op: &Self::Op) -> Result<Vec<u8>, Self::Error> {
        op.encode_bytes()
            .map_err(|e| SqliteError::Other(format!("encode PagesStore op: {e}")))
    }

    fn decode(&self, payload: &[u8]) -> Result<Self::Op, Self::Error> {
        crate::ProxyDbOp::decode_bytes(payload)
            .map_err(|e| SqliteError::Other(format!("decode PagesStore op: {e}")))
    }

    fn apply(&mut self, _ctx: crate::OpContext<'_>, op: Self::Op) -> Result<(), Self::Error> {
        let slug = op.row_pk();
        if !is_valid_slug(&slug) {
            return Ok(());
        }
        let _guard = store_guard();
        match op.mutation {
            crate::Mutation::Upsert { .. } => {
                self.clear_removed(&slug);
            }
            crate::Mutation::Delete => {
                let _ = self.mark_removed(&slug);
            }
        }
        Ok(())
    }
}
