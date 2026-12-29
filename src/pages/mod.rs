//! Proxy Pages: static HTML bundles a user publishes to their own proxy.ing
//! address, `https://<username>.proxy.ing/p/<slug>/`.
//!
//! The bundle lives on disk at `<data_dir>/pages/<slug>/` and is served by
//! this process. The wildcard router at the edge rewrites `/p/<slug>/<rest>`
//! to `/client/p/<slug>/<rest>` before dispatching down the device tunnel, so
//! [`public_router`] is mounted at both `/client/p` (what tunnels deliver
//! today) and `/p` (direct ingress once tunnels carry that rule). Serving is
//! GET/HEAD only and unauthenticated: the tunnel bearer gate exempts exactly
//! these two prefixes. Every page response carries the same `sandbox` CSP the
//! router stamps at the edge, so published HTML runs in an opaque origin
//! whichever side answers.
//!
//! Publishing (bundle copy, head-tag injection, preview image) lives in
//! [`publish`], the preview image pipeline (PNG/JPEG parsing, the transcode
//! to the served `og.jpg`, the bundle icon) in [`image`]; the `/cli/pages/*`
//! routes in `crate::cli::pages` drive it.
//!
//! Over the mesh a page is one replicated `page_manifests` row (the exact
//! `page.json` bytes) plus content-addressed bundle files: [`manifest`]
//! records, removes and sweeps rows and derives `pages.json` from them,
//! [`store`] holds the store lock, the atomic swap and the on-disk markers,
//! [`replicate`] plans, verifies and lands bundles on a replica, [`fetch`]
//! streams the bytes from peers, [`replicator`] is the task that runs the
//! passes, and [`repair`] projects rows a pre-table build skipped.

#![allow(unused_imports)]
pub mod router;

pub mod fetch;
pub mod folder;
mod head;
pub mod image;
pub mod manifest;
pub mod opsec;
pub mod publish;
pub mod replicate;
pub mod replicator;
pub mod store;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::sqlite::SqliteError;

pub use store::{content_ext, content_reference, local_username, version_of};

/// Name of the per-slug bundle directory's entry file.
pub const INDEX_FILE: &str = "index.html";
/// Name of the served preview image inside a bundle. Always a JPEG under
/// [`image::OG_IMAGE_MAX_BYTES`], whatever the publisher supplied: see
/// [`image`] for why.
pub const OG_IMAGE_FILE: &str = "og.jpg";
/// Per-page manifest written next to the bundle. Proxy's; never edited.
pub const PAGE_MANIFEST_FILE: &str = "page.json";
/// The author's settings next to the bundle: visibility, title,
/// description. Optional; see [`folder`].
pub const PAGE_CONFIG_FILE: &str = "page.yaml";
/// Why a folder is not published, written by [`folder`] and removed on the
/// next successful sync. Neither served nor replicated.
pub const PAGE_ERROR_FILE: &str = "page.error.txt";
/// Store-wide index of published pages, newest first.
pub const PAGES_INDEX_FILE: &str = "pages.json";
/// Public profile metadata endpoint served under `/v1/public-profile`, `/p/profile`, and `/p/_profile.json`.
pub const PUBLIC_PROFILE_FILE: &str = "_profile.json";
pub const PUBLIC_PROFILE_ROUTE: &str = "profile";

/// Largest file a bundle may contain, and the largest file this router will
/// serve: anything bigger on disk reads as absent rather than being loaded
/// into memory for an anonymous request.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Which Mac answered: the first 16 hex of its mesh device id, on every
/// page response when the store carries a tag. Forwarded by the edge.
pub const PAGES_DEVICE_HEADER: &str = "x-proxy-pages-device";
/// `removed` on the 404 of a slug this Mac positively knows was unpublished
/// (a local `proxy page remove` or an observed mesh tombstone), so the edge
/// can evict its durable copy even while other Macs are cold. Absent on a
/// plain "not on this device" 404, which the edge walks past.
pub const PAGES_STATE_HEADER: &str = "x-proxy-pages-state";
/// The served bundle's version (sha256 of its `page.json`) on every 200 and
/// 304, so the edge can tell a Mac still serving the previous publish from
/// one that has landed the newest.
pub const PAGES_VERSION_HEADER: &str = "x-proxy-pages-version";
/// `noindex` on every response of a `link` page: reachable by anyone with
/// the URL, never something a search engine should list.
pub(crate) const ROBOTS_HEADER: &str = "x-robots-tag";

pub(crate) const MAX_SLUG_LEN: usize = 64;
/// Shared caches (the edge) hold a page for at most five minutes so an
/// unpublish or a republish lands everywhere within that window. Surviving
/// the laptop being asleep is the edge's durable copy's job, not a long
/// `s-maxage`; `stale-if-error` only covers origin 5xx, never a 404 from an
/// unpublish.
pub(crate) const CACHE_CONTROL: &str =
    "public, max-age=300, s-maxage=300, stale-while-revalidate=300, stale-if-error=604800";
/// Cache policy for errors, drafts, and owner-local previews so private bytes
/// never enter a shared cache.
pub(crate) const PRIVATE_NO_STORE: &str = "private, no-store";

/// Bundle-root control files that must never be served as page assets.
pub(crate) fn is_internal_page_file(name: &str) -> bool {
    name.eq_ignore_ascii_case(PAGE_ERROR_FILE)
        || name.eq_ignore_ascii_case(PAGE_CONFIG_FILE)
        || name.eq_ignore_ascii_case(PAGE_MANIFEST_FILE)
}
/// `Content-Security-Policy` on every page response. `sandbox` without
/// `allow-same-origin` gives the document an opaque origin: no storage, no
/// cookies, and no credentialed same-origin fetch against the proxy.ing
/// origin that also hosts `/v1`, `/mcp`, `/client` and `/inference`. Its own
/// assets stay reachable because the edge answers every `/p` response with
/// `Access-Control-Allow-Origin: *`. Byte-identical to the router worker's
/// `PAGES_CONTENT_SECURITY_POLICY` so edge and origin agree.
pub(crate) const CONTENT_SECURITY_POLICY: &str =
    "sandbox allow-scripts allow-forms allow-popups allow-modals allow-pointer-lock";

/// One row of `pages.json`: enough to list and link a page without opening
/// its bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PageIndexEntry {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub published_at: String,
    pub username: String,
    pub url: String,
    #[serde(default)]
    pub og_image: bool,
    /// Absolute `https` URL of `og.jpg`, `?v=<version>` included.
    #[serde(default)]
    pub og_image_url: Option<String>,
    /// Absolute `https` URL of the bundle's `icon.png` when it qualifies.
    #[serde(default)]
    pub icon_url: Option<String>,
    #[serde(default)]
    pub visibility: publish::Visibility,
}

pub type PagesProfileHandler =
    Arc<dyn Fn(bool, &Method, &HeaderMap) -> axum::response::Response + Send + Sync>;

/// The on-disk pages store, `<data_dir>/pages`.
#[derive(Clone)]
pub struct PagesStore {
    root: PathBuf,
    /// The instance data root: `content/` (the content-addressed bundle
    /// copies) and `proxy-ing-domains.json` live beside `pages/`.
    data_dir: PathBuf,
    /// Stamped as [`PAGES_DEVICE_HEADER`] on every response when set.
    device_tag: Option<String>,
    /// Optional database pool for reading public agents, parties, and the
    /// owner's display name for `_profile.json`.
    profile_handler: Option<PagesProfileHandler>,
}

impl std::fmt::Debug for PagesStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PagesStore")
            .field("root", &self.root)
            .field("data_dir", &self.data_dir)
            .field("device_tag", &self.device_tag)
            .field("has_profile_handler", &self.profile_handler.is_some())
            .finish()
    }
}

impl PagesStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("pages"),
            data_dir: data_dir.to_path_buf(),
            device_tag: None,
            profile_handler: None,
        }
    }

    pub fn with_profile_handler(mut self, handler: PagesProfileHandler) -> Self {
        self.profile_handler = Some(handler);
        self
    }

    pub fn profile_handler(&self) -> Option<&PagesProfileHandler> {
        self.profile_handler.as_ref()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Bundle directory for a slug. Callers validate the slug first; this is
    /// a plain join.
    pub fn slug_dir(&self, slug: &str) -> PathBuf {
        self.root.join(slug)
    }

    pub fn index_path(&self) -> PathBuf {
        self.root.join(PAGES_INDEX_FILE)
    }

    /// The published-pages index, newest first. A missing or unreadable index
    /// reads as empty.
    pub fn read_index(&self) -> Vec<PageIndexEntry> {
        std::fs::read(self.index_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Insert `entry` at the front of the index, dropping any earlier entry
    /// with the same slug. The no-database fallback; with proxy.db in hand
    /// the index is derived from `page_manifests` rows instead
    /// ([`manifest::rebuild_index`]).
    pub fn upsert_index(&self, entry: PageIndexEntry) -> Result<(), SqliteError> {
        let mut entries = self.read_index();
        entries.retain(|existing| existing.slug != entry.slug);
        entries.insert(0, entry);
        self.write_index(&entries)
    }

    /// Drop `slug` from the index. Returns whether an entry was removed.
    pub fn remove_index(&self, slug: &str) -> Result<bool, SqliteError> {
        let mut entries = self.read_index();
        let before = entries.len();
        entries.retain(|existing| existing.slug != slug);
        if entries.len() == before {
            return Ok(false);
        }
        self.write_index(&entries)?;
        Ok(true)
    }

    /// Remove a page's bundle and index entry. Returns whether anything
    /// existed to remove.
    pub fn remove_page(&self, slug: &str) -> Result<bool, SqliteError> {
        if !is_valid_slug(slug) {
            return Err(SqliteError::InvalidArgument(format!(
                "invalid slug '{slug}'"
            )));
        }
        let dir = self.slug_dir(slug);
        let had_dir = dir.is_dir();
        if had_dir {
            std::fs::remove_dir_all(&dir)?;
        }
        let had_entry = self.remove_index(slug)?;
        Ok(had_dir || had_entry)
    }
}

/// `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`: one to 64 lowercase
/// alphanumerics or hyphens, never starting or ending with a hyphen.
pub fn is_valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SLUG_LEN {
        return false;
    }
    let inner_ok = bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
    inner_ok && bytes[0] != b'-' && bytes[bytes.len() - 1] != b'-'
}

/// A single path component inside a bundle: `^[A-Za-z0-9._-]+$`, and never
/// `.` or `..`.
pub fn is_valid_path_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Split a request's rest path into validated components. Empty means "the
/// bundle root". Rejects absolute paths, backslashes, empty segments, `.`,
/// `..`, and any character outside the component alphabet. A trailing slash
/// is allowed (it names a directory) and simply dropped.
pub fn split_rest_path(rest: &str) -> Option<Vec<&str>> {
    if rest.is_empty() {
        return Some(Vec::new());
    }
    if rest.starts_with('/') || rest.contains('\\') {
        return None;
    }
    let trimmed = rest.strip_suffix('/').unwrap_or(rest);
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let components: Vec<&str> = trimmed.split('/').collect();
    components
        .iter()
        .all(|component| is_valid_path_component(component))
        .then_some(components)
}

/// Content type by file extension. The table covers what a page bundle
/// carries; anything else is served as an opaque download.
pub fn mime_for_path(path: &str) -> &'static str {
    let extension = Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match extension.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Quoted strong ETag over generated bytes (the listing page). Bundle files
/// use [`etag_for_metadata`] so a request never hashes a file.
pub fn etag_for(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(sha2::Sha256::digest(bytes)))
}

/// Quoted ETag from a file's size and modification time. A publish always
/// writes fresh files into a fresh directory, so both change with the
/// content; computing it costs one `stat`, whatever the file's size.
pub fn etag_for_metadata(metadata: &std::fs::Metadata) -> String {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .unwrap_or_default();
    format!(
        "\"{:x}-{:x}{:08x}\"",
        metadata.len(),
        modified.as_secs(),
        modified.subsec_nanos()
    )
}

/// A bundle file resolved on disk: where it is, how big, and its ETag. The
/// bytes are read separately, and only when a response needs them.
#[derive(Debug)]
pub struct ResolvedFile {
    /// Path relative to the slug directory, forward slashes.
    pub relative_path: String,
    /// Canonical on-disk path, proven to sit inside the slug directory.
    pub path: PathBuf,
    pub len: u64,
    pub etag: String,
}

/// What a request path names inside a bundle.
#[derive(Debug)]
pub enum PageTarget {
    /// A file to serve; the bundle root and a directory named with its
    /// trailing slash resolve to their `index.html`.
    File(ResolvedFile),
    /// A directory named without its trailing slash. The caller redirects to
    /// the `/`-terminated shape rather than serving the index from here, so
    /// relative links inside it resolve against the directory, not its
    /// parent.
    Directory,
    /// The slug directory itself does not exist. `removed` is whether this
    /// Mac holds a removed marker for the slug, which turns the 404 into a
    /// positive "unpublished" answer for the edge.
    Missing { removed: bool },
}

/// Canonicalize `path` and require the result to be `path` byte for byte.
/// `path` hangs off an already-canonical root with no symlink on the way, so
/// the two differ only when the filesystem matched the request loosely: APFS
/// and NTFS are case-insensitive and would otherwise serve `og.jpg` for
/// `OG.JPG` under a second URL, edge cache key and ETag. One spelling per
/// file.
pub(crate) fn spelled_exactly_on_disk(path: &Path) -> bool {
    std::fs::canonicalize(path).is_ok_and(|canonical| canonical == path)
}

/// Resolve `rest` under the slug's bundle directory. Anything that escapes
/// the slug directory after canonicalization (symlinks, traversal) reads as
/// absent, as does a path spelled differently from the file on disk and a
/// file over [`MAX_FILE_BYTES`]. A slug directory that does not exist at
/// all is [`PageTarget::Missing`], carrying whether a removed marker names
/// it; a missing store root counts as no slug directory either.
pub fn resolve_page_path(store: &PagesStore, slug: &str, rest: &str) -> Option<PageTarget> {
    if !is_valid_slug(slug) {
        return None;
    }
    let mut relative = split_rest_path(rest)?;
    if relative.first().copied().is_some_and(is_internal_page_file) {
        return None;
    }
    // The slug dir must be the store root's own child of exactly that name;
    // a symlinked slug directory pointing elsewhere is not a page.
    let slug_dir = store.slug_dir(slug);
    if std::fs::symlink_metadata(&slug_dir).is_err() {
        return Some(PageTarget::Missing {
            removed: store.is_removed(slug),
        });
    }
    let store_root = std::fs::canonicalize(store.root()).ok()?;
    let slug_root = std::fs::canonicalize(&slug_dir).ok()?;
    if slug_root != store_root.join(slug) {
        return None;
    }
    // Walk symlink-free: refuse if any component on the way is a symlink.
    let mut path = slug_root;
    for component in &relative {
        path.push(component);
        if std::fs::symlink_metadata(&path)
            .ok()?
            .file_type()
            .is_symlink()
        {
            return None;
        }
    }
    if !spelled_exactly_on_disk(&path) {
        return None;
    }
    let mut metadata = std::fs::metadata(&path).ok()?;
    if metadata.is_dir() {
        if !relative.is_empty() && !rest.ends_with('/') {
            return Some(PageTarget::Directory);
        }
        path.push(INDEX_FILE);
        relative.push(INDEX_FILE);
        if std::fs::symlink_metadata(&path)
            .ok()?
            .file_type()
            .is_symlink()
            || !spelled_exactly_on_disk(&path)
        {
            return None;
        }
        metadata = std::fs::metadata(&path).ok()?;
    }
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return None;
    }
    Some(PageTarget::File(ResolvedFile {
        relative_path: relative.join("/"),
        etag: etag_for_metadata(&metadata),
        len: metadata.len(),
        path,
    }))
}

pub use router::*;
