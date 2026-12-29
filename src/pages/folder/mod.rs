//! The folder is the interface. `<data_dir>/pages/<slug>/` is where a page
//! is written -- by a person in Finder, by an agent with plain file writes,
//! or by `proxy page publish` -- and this module turns what is in that
//! folder into the served, replicated page. No command is required: the
//! data-root watcher ([`crate::file_watch`]) calls [`sync_slug`] a moment
//! after the folder goes quiet, and the boot pass ([`sync_all`]) catches
//! folders written while Proxy was not running.
//!
//! What a folder holds:
//!
//! - `index.html` and its assets: the author's, never rewritten. The
//!   link-preview head tags are injected as `index.html` is served
//!   (`index_prepared: false` in the manifest), so the bytes on disk stay
//!   the author's own and an edit is just an edit.
//! - `page.yaml` (optional, the author's): `visibility`, and a `title` /
//!   `description` that override what `index.html` says. Without it a new
//!   folder is a `draft`; a folder that already has a recorded page keeps
//!   the visibility it had.
//! - `og.png` / `og.jpg` (optional, the author's): the preview image.
//!   Without one, a card is rendered from the title into `og.jpg`, and
//!   re-rendered when the title changes.
//! - `page.json` (Proxy's, never edit): the manifest, which is also the
//!   status file: the URL, version, visibility and warnings.
//! - `page.error.txt` (Proxy's): why the folder could not be published.
//!   Removed on the next successful sync. Never replicated or served.
//!
//! Ownership rule: a slug directory without `page.json` is the author's
//! until this module records it; the replicator leaves such a directory
//! alone (`replicate::plan`). A directory whose `page.json` differs from
//! the row is the replicator's (a landing in progress) and this module
//! leaves *it* alone. Rows stay truth; this module is the one place that
//! turns a folder into a row.

#![allow(unused_imports)]
pub mod sync;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

mod preview;

use super::head::{document_description, document_title};
use super::image::bundle_icon;
use super::manifest::{ManifestRow, commit_publish, read_row};
use super::publish::{
    MAX_BUNDLE_BYTES, MAX_DESCRIPTION_CHARS, MAX_TITLE_CHARS, PageRecord, PublishOutcome,
    PublishedFile, Visibility, collect_files, is_valid_username,
};
use super::store::{
    local_username, pin_bundle_times, store_bundle_content, store_guard, version_of,
};
use super::{
    INDEX_FILE, MAX_FILE_BYTES, OG_IMAGE_FILE, PAGE_CONFIG_FILE, PAGE_ERROR_FILE,
    PAGE_MANIFEST_FILE, PageIndexEntry, PagesStore, is_valid_path_component, is_valid_slug,
};
use crate::mesh_sync::context::PagesKick;
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::sqlite::SqliteError;

/// Default home page slug seeded into `<data_dir>/pages/home/` when absent.
pub const HOME_SLUG: &str = "home";
pub(crate) const DEFAULT_HOME_INDEX_HTML: &str = include_str!("seeds/home/index.html");
pub(crate) const DEFAULT_HOME_PAGE_YAML: &str = include_str!("seeds/home/page.yaml");
/// Transient files this module writes into the folder while it works. All
/// dotfiles: never served, never listed, never replicated.
pub(crate) const MANIFEST_SCRATCH: &str = ".page.json.tmp";
pub(crate) const CONFIG_SCRATCH: &str = ".page.yaml.tmp";

/// `page.yaml`: the author's settings for a page.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PageConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl PageConfig {
    /// Read `<dir>/page.yaml`. A missing file is the default config; a file
    /// that does not parse, or names an unknown visibility, is the
    /// author's to fix and comes back as the message for `page.error.txt`.
    pub fn read(dir: &Path) -> Result<Self, String> {
        let path = dir.join(PAGE_CONFIG_FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(format!("{PAGE_CONFIG_FILE}: {error}")),
        };
        if text.trim().is_empty() {
            return Ok(Self::default());
        }
        let raw: serde_yaml::Value = serde_yaml::from_str(&text)
            .map_err(|error| format!("{PAGE_CONFIG_FILE} does not parse: {error}"))?;
        let Some(mapping) = raw.as_mapping() else {
            if raw.is_null() {
                return Ok(Self::default());
            }
            return Err(format!("{PAGE_CONFIG_FILE} must be a YAML mapping"));
        };
        let mut config = Self::default();
        for (key, value) in mapping {
            let Some(key) = key.as_str() else { continue };
            match key {
                "visibility" => {
                    let value = value.as_str().unwrap_or_default();
                    config.visibility = Some(Visibility::parse(value).ok_or_else(|| {
                        format!(
                            "{PAGE_CONFIG_FILE}: visibility '{value}' is not one of draft, link, public"
                        )
                    })?);
                }
                "title" => config.title = scalar_string(value),
                "description" => config.description = scalar_string(value),
                _ => {}
            }
        }
        Ok(config)
    }

    /// Write `<dir>/page.yaml` with a one-line explanation of the choices.
    pub fn write(&self, dir: &Path) -> Result<(), SqliteError> {
        let body = serde_yaml::to_string(self)
            .map_err(|error| SqliteError::Other(format!("{PAGE_CONFIG_FILE}: {error}")))?;
        write_config_atomic(dir, &body)
    }

    /// Update only `visibility` in `<dir>/page.yaml`, preserving author keys via atomic rename.
    pub fn set_visibility_preserving(
        dir: &Path,
        visibility: Visibility,
    ) -> Result<(), SqliteError> {
        let mut map = std::fs::read_to_string(dir.join(PAGE_CONFIG_FILE))
            .ok()
            .and_then(|raw| serde_yaml::from_str::<serde_yaml::Value>(&raw).ok())
            .and_then(|val| val.as_mapping().cloned())
            .unwrap_or_default();
        map.insert("visibility".into(), visibility.as_str().into());
        let body = serde_yaml::to_string(&serde_yaml::Value::Mapping(map))
            .map_err(|e| SqliteError::Other(format!("{PAGE_CONFIG_FILE}: {e}")))?;
        write_config_atomic(dir, &body)
    }
}

pub(crate) fn write_config_atomic(dir: &Path, body: &str) -> Result<(), SqliteError> {
    let text = format!(
        "# Proxy page settings. visibility: draft (only you) | link (anyone with the link) | public (listed on your /p/ index)\n{body}"
    );
    let scratch = dir.join(CONFIG_SCRATCH);
    std::fs::write(&scratch, text)?;
    std::fs::rename(&scratch, dir.join(PAGE_CONFIG_FILE)).inspect_err(|_| {
        let _ = std::fs::remove_file(&scratch);
    })?;
    Ok(())
}

pub(crate) fn scalar_string(value: &serde_yaml::Value) -> Option<String> {
    let text = match value {
        serde_yaml::Value::String(text) => text.clone(),
        serde_yaml::Value::Number(number) => number.to_string(),
        serde_yaml::Value::Bool(flag) => flag.to_string(),
        _ => return None,
    };
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// How [`sync_slug`] is called.
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    /// The proxy.ing username to publish under; `None` reads the Mac's own.
    pub username: Option<String>,
    /// Record a new version even when the folder equals the served page
    /// (what an explicit `proxy page publish` does).
    pub force: bool,
}

/// What one sync of one folder did.
#[derive(Debug)]
pub enum SyncOutcome {
    /// No such directory.
    Missing,
    /// The directory exists but has no `index.html` yet (mid-write).
    Incomplete,
    /// The folder already is the served page.
    Unchanged { version: Option<String> },
    /// The folder's `page.json` disagrees with the row: a landing in
    /// progress, the replicator's to finish.
    Pending { row_version: String },
    /// The folder cannot be published as it is; the message is also in
    /// `page.error.txt`.
    Invalid(String),
    /// A new version was recorded.
    Published(Box<PublishOutcome>),
}

/// What the watcher hashes to decide whether a folder changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fingerprint {
    /// No such directory.
    Missing,
    /// A directory without `index.html`: not a page yet.
    Incomplete,
    /// Names and bytes of every file the sync would look at.
    Ready(u64),
}

/// Hash of the folder as the sync sees it: every regular, non-dot file
/// that is not Proxy's own, names and bytes. `page.yaml` counts (a
/// visibility change is a change); `page.json` and `page.error.txt` do
/// not (Proxy writes them, and they must not make the folder look edited).
pub fn fingerprint(dir: &Path) -> Fingerprint {
    use std::hash::{Hash, Hasher};
    if !dir.is_dir() {
        return Fingerprint::Missing;
    }
    if !dir.join(INDEX_FILE).is_file() {
        return Fingerprint::Incomplete;
    }
    let mut files = Vec::new();
    author_files(dir, dir, &mut files);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for path in files {
        path.strip_prefix(dir).unwrap_or(&path).hash(&mut hasher);
        std::fs::read(&path).unwrap_or_default().hash(&mut hasher);
    }
    Fingerprint::Ready(hasher.finish())
}

/// Every regular file under `dir` the author owns, sorted: dot-prefixed
/// names and Proxy's own files skipped.
pub(crate) fn author_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| !name.starts_with('.') && !is_proxy_owned(root, path, name))
        })
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            author_files(root, &path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

pub(crate) fn is_proxy_owned(root: &Path, path: &Path, name: &str) -> bool {
    path.parent() == Some(root) && (name == PAGE_MANIFEST_FILE || name == PAGE_ERROR_FILE)
}

/// Every store-root child directory named like a slug, with or without a
/// `page.json`: what the boot pass syncs.
pub fn candidate_slugs(store: &PagesStore) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(store.root()) else {
        return Vec::new();
    };
    let mut slugs: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .filter(|name| is_valid_slug(name))
        .collect();
    slugs.sort();
    slugs
}

/// Check that the folder can be published as it stands: an `index.html`
/// at the root, only servable file names, no symlinks, and the per-file
/// and bundle size caps. The message is what `page.error.txt` says.
pub fn validate_folder(dir: &Path) -> Result<(), String> {
    if !dir.join(INDEX_FILE).is_file() {
        return Err(format!("no {INDEX_FILE} at the top of the folder"));
    }
    let mut total: u64 = 0;
    fn walk(root: &Path, dir: &Path, relative: &str, total: &mut u64) -> Result<(), String> {
        let entries = std::fs::read_dir(dir).map_err(|error| format!("{relative}: {error}"))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("{relative}: {error}"))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(format!(
                    "{}: file name is not valid UTF-8",
                    entry.path().display()
                ));
            };
            if name.starts_with('.') || is_proxy_owned(root, &entry.path(), name) {
                continue;
            }
            let relative_path = if relative.is_empty() {
                name.to_string()
            } else {
                format!("{relative}/{name}")
            };
            if !is_valid_path_component(name) {
                return Err(format!(
                    "'{relative_path}': file names may only use letters, digits, '.', '_' and '-' (no spaces)"
                ));
            }
            let file_type = entry
                .file_type()
                .map_err(|error| format!("{relative_path}: {error}"))?;
            if file_type.is_symlink() {
                return Err(format!(
                    "'{relative_path}': symlinks are not allowed in a page"
                ));
            }
            if file_type.is_dir() {
                walk(root, &entry.path(), &relative_path, total)?;
            } else if file_type.is_file() {
                let size = entry
                    .metadata()
                    .map_err(|error| format!("{relative_path}: {error}"))?
                    .len();
                if size > MAX_FILE_BYTES {
                    return Err(format!(
                        "'{relative_path}': {size} bytes exceeds the {MAX_FILE_BYTES} byte per-file limit"
                    ));
                }
                *total += size;
                if *total > MAX_BUNDLE_BYTES {
                    return Err(format!(
                        "the folder exceeds the {MAX_BUNDLE_BYTES} byte total limit"
                    ));
                }
            }
        }
        Ok(())
    }
    walk(dir, dir, "", &mut total)
}

/// One lock per slug, so the watcher, the boot pass and a CLI publish
/// never sync the same folder at once.
pub(crate) fn slug_lock(slug: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(
        locks
            .entry(slug.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

/// What the blocking inspection of a folder found.
pub(crate) struct Inspection {
    pub(crate) row: Option<ManifestRow>,
    pub(crate) previous: Option<PageRecord>,
    pub(crate) config: PageConfig,
    pub(crate) files: Vec<PublishedFile>,
    pub(crate) username: Option<String>,
}

pub(crate) enum Inspected {
    Pending { row_version: String },
    Invalid(String),
    Ready(Box<Inspection>),
}

pub(crate) fn inspect<P: MeshPoolHost>(
    store: &PagesStore,
    pool: Option<&P>,
    slug: &str,
    options: &SyncOptions,
) -> Result<Inspected, SqliteError> {
    let dir = store.slug_dir(slug);
    if let Err(message) = validate_folder(&dir) {
        return Ok(Inspected::Invalid(message));
    }
    let db = pool.map(MeshPoolHost::get).transpose()?;
    let row = match &db {
        Some(db) => read_row(db, slug)?,
        None => None,
    };
    let disk_manifest = store.read_manifest_bytes(slug);
    if let (Some(row), Some(disk)) = (&row, &disk_manifest)
        && disk != &row.page_json
    {
        return Ok(Inspected::Pending {
            row_version: row.version.clone(),
        });
    }
    let previous = match (&row, &disk_manifest) {
        (Some(row), _) => row.record().ok(),
        (None, Some(disk)) => serde_json::from_slice::<PageRecord>(disk).ok(),
        (None, None) => None,
    };
    let config = match PageConfig::read(&dir) {
        Ok(config) => config,
        Err(message) => return Ok(Inspected::Invalid(message)),
    };
    let files = collect_files(&dir)?;
    let username = options.username.clone().or_else(|| {
        db.as_ref()
            .and_then(|db| local_username(store, db))
            .or_else(|| previous.as_ref().map(|record| record.username.clone()))
    });
    Ok(Inspected::Ready(Box::new(Inspection {
        row,
        previous,
        config,
        files,
        username,
    })))
}

pub use sync::*;
