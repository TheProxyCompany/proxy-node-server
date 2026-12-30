//! Live FSEvents sync over `$PROXY_DATA_ROOT/{parties,agents,widgets,pages}`.
//! Debounced ~200ms per target (capped at 2s) and content-hashed via [`DirectImport`]
//! so identical bytes skip DB writes and failed imports retry with backoff after boot.

#![allow(unused_imports)]
pub mod sink_core;
pub mod watcher;
pub use sink_core::*;

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use notify::event::ModifyKind;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::Notify;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityDocumentKind {
    Constitution,
    Soul,
    Principles,
    Memory,
    User,
}

impl IdentityDocumentKind {
    pub fn from_watched_filename(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "constitution.md" => Some(Self::Constitution),
            "soul.md" => Some(Self::Soul),
            "principles.md" => Some(Self::Principles),
            "memory.md" => Some(Self::Memory),
            "user.md" => Some(Self::User),
            _ => None,
        }
    }

    pub fn filename(self) -> &'static str {
        match self {
            Self::Constitution => "constitution.md",
            Self::Soul => "soul.md",
            Self::Principles => "principles.md",
            Self::Memory => "memory.md",
            Self::User => "user.md",
        }
    }
}

pub fn valid_agent_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn resolve_identity_document_path(
    folder: &Path,
    kind: IdentityDocumentKind,
) -> Option<PathBuf> {
    let exact = folder.join(kind.filename());
    if exact.exists() {
        return Some(exact);
    }
    let upper = folder.join(kind.filename().to_ascii_uppercase());
    if upper.exists() {
        return Some(upper);
    }
    None
}

pub fn read_agent_manifest_id(folder: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(folder.join("agent.toml")).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    val.get("id")
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.get("agent")
                .and_then(|a| a.get("id"))
                .and_then(|v| v.as_str())
        })
        .map(str::to_string)
}

/// Quiet period after the last event on a target before it reimports.
pub(crate) const DEBOUNCE: Duration = Duration::from_millis(200);

/// A storm that never goes quiet still imports at this cadence.
pub(crate) const STORM_CAP: Duration = Duration::from_secs(2);

/// Backoff schedule for a target whose import failed outright (no proxy.db
/// connection, transient SQLITE_BUSY). After the schedule is exhausted the
/// target waits for the next filesystem event -- its cached hash never
/// advanced, so even identical bytes retry then.
pub(crate) const RETRY_BACKOFF: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(25),
];

/// How long [`DataRootWatcher::stop`] waits for an in-flight import to
/// finish before detaching the task.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(5);

/// What a filesystem event resolves to: the unit of targeted reimport.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SyncTarget {
    /// One `parties/<id>/` folder.
    Party(String),
    /// The `agents/<id>/agent.yaml` manifests and `agents/<id>/jobs/*.json`.
    Agents,
    /// One root-level identity or memory document (`agents/<id>/*.md`).
    AgentIdentity {
        agent_id: String,
        kind: IdentityDocumentKind,
    },
    Loadout(PathBuf),
    /// Local `skillsets/<slug>.yaml` bundles.
    Skillsets,
    /// One `widgets/<id>/` folder. No DB import -- the dispatch just fires
    /// `WidgetsChanged` so the UI refreshes the list and the rendered page.
    Widget(String),
    /// One `pages/<slug>/` folder: a Proxy Page written in place. The
    /// dispatch is [`crate::pages::folder::sync_slug`]; a folder that stays
    /// gone is unpublished ([`crate::pages::folder::withdraw_missing`]).
    Page(String),
}

pub(crate) fn relative_avatar(folder: &Path) -> Option<PathBuf> {
    let raw = std::fs::read_to_string(folder.join("agent.toml")).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    let avatar = val.get("avatar").and_then(|v| v.as_str()).or_else(|| {
        val.get("agent")
            .and_then(|a| a.get("avatar"))
            .and_then(|v| v.as_str())
    })?;
    let relative = PathBuf::from(avatar);
    if relative
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let path = folder.join(relative);
    path.canonicalize()
        .ok()?
        .starts_with(folder.canonicalize().ok()?)
        .then_some(path)
}

/// FSEvents reports the physical tree, including when its logical name is
/// a symlink. Restore the logical prefix before classifying. Do not resolve
/// the event itself: removed paths no longer exist.
fn logical_event(trees: &[(PathBuf, PathBuf)], path: &Path) -> Option<PathBuf> {
    trees
        .iter()
        .filter_map(|(physical, logical)| {
            let rest = path.strip_prefix(physical).ok()?;
            Some((physical.components().count(), logical, rest))
        })
        .max_by_key(|(depth, _, _)| *depth)
        .map(|(_, logical, rest)| logical.join(rest))
}

/// Map an event path to its reimport target. Paths outside the synced
/// trees -- and paths inside an agent root other than its `agent.yaml` and
/// `jobs/`, which are runtime state (`graph/`, nested `proxy.db`), not
/// definition -- are None.
pub(crate) fn classify(data_root: &Path, path: &Path) -> Option<SyncTarget> {
    let rel = path.strip_prefix(data_root).ok()?;
    let mut parts = rel.components().filter_map(|part| match part {
        Component::Normal(name) => name.to_str(),
        _ => None,
    });
    match parts.next()? {
        "parties" => {
            let folder = parts.next()?;
            (!folder.starts_with('.')).then(|| SyncTarget::Party(folder.to_string()))
        }
        "widgets" => {
            let folder = parts.next()?;
            (!folder.starts_with('.')).then(|| SyncTarget::Widget(folder.to_string()))
        }
        "skillsets" => {
            let file = parts.next()?;
            (parts.next().is_none()
                && !file.starts_with('.')
                && (file.ends_with(".yaml") || file.ends_with(".yml")))
            .then_some(SyncTarget::Skillsets)
        }
        "pages" => {
            let folder = parts.next()?;
            if !crate::pages::is_valid_slug(folder) {
                return None;
            }
            // Proxy's own transient files inside a page folder (the
            // preview render, the manifest scratch) are dot-prefixed and
            // never make the folder look edited.
            if parts.any(|component| component.starts_with('.')) {
                return None;
            }
            Some(SyncTarget::Page(folder.to_string()))
        }
        "agents" => {
            let id = parts.next()?;
            let folder = data_root.join("agents").join(id);
            if let Some(("loadouts", file)) = parts.clone().next().zip(parts.clone().nth(1))
                && parts.clone().count() == 2
                && !file.starts_with('.')
                && file.ends_with(".md")
            {
                return Some(SyncTarget::Loadout(rel.to_path_buf()));
            }
            match parts.next() {
                None | Some("agent.yaml" | "agent.yml" | "jobs" | "habits" | "loadouts") => {
                    Some(SyncTarget::Agents)
                }
                Some(file) => {
                    if parts.next().is_none()
                        && valid_agent_id(id)
                        && let Some(kind) = IdentityDocumentKind::from_watched_filename(file)
                    {
                        return Some(SyncTarget::AgentIdentity {
                            agent_id: id.to_string(),
                            kind,
                        });
                    }
                    (relative_avatar(&folder).as_deref() == Some(path))
                        .then_some(SyncTarget::Agents)
                }
            }
        }
        _ => None,
    }
}

/// Events that can never change a content hash: reads, and metadata-only
/// modifications (chmod/chown). Mesh materialization re-asserts file modes on
/// every 60s discovery tick; without this filter each tick would force a full
/// content re-read of every materialized party folder.
pub(crate) fn ignorable(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Access(_) | EventKind::Modify(ModifyKind::Metadata(_))
    )
}

/// Content hash of a target's definition files, or NotReady when a party
/// folder has no usable `party.yaml` yet (mid-write, or deleted).
pub(crate) enum TargetHash {
    Ready(u64),
    NotReady,
    /// The target's folder does not exist at all. Only page targets report
    /// this: for them a folder that stays gone means "unpublish".
    Missing,
}

/// Content hash of one party folder: file names plus bytes of every file.
pub(crate) fn party_hash(folder: &Path) -> TargetHash {
    let manifest_path = folder.join("party.yaml");
    let Ok(manifest) = fs::read(&manifest_path) else {
        return TargetHash::Missing;
    };
    if manifest.iter().all(u8::is_ascii_whitespace) {
        return TargetHash::NotReady;
    }
    let mut files = Vec::new();
    collect_files(folder, &mut files);
    TargetHash::Ready(hash_files(folder, &files))
}

/// Content hash of one widget folder. Widgets have no `party.yaml` -- any
/// file (typically `data.json`) makes the folder ready; an empty or missing
/// folder (mid-write, or deleted) is not.
pub(crate) fn agent_identity_hash(folder: &Path, kind: IdentityDocumentKind) -> TargetHash {
    match Ok::<Option<PathBuf>, std::io::Error>(resolve_identity_document_path(folder, kind)) {
        Ok(Some(resolved)) => match fs::read(&resolved) {
            Ok(bytes) => {
                let mut hash = DefaultHasher::new();
                true.hash(&mut hash);
                resolved.file_name().hash(&mut hash);
                bytes.hash(&mut hash);
                TargetHash::Ready(hash.finish())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut hash = DefaultHasher::new();
                false.hash(&mut hash);
                TargetHash::Ready(hash.finish())
            }
            Err(_) => TargetHash::NotReady,
        },
        Ok(None) => {
            let mut hash = DefaultHasher::new();
            false.hash(&mut hash);
            TargetHash::Ready(hash.finish())
        }
        Err(_) => TargetHash::NotReady,
    }
}

pub(crate) fn widget_hash(folder: &Path) -> TargetHash {
    let mut files = Vec::new();
    collect_files(folder, &mut files);
    if files.is_empty() {
        return TargetHash::NotReady;
    }
    TargetHash::Ready(hash_files(folder, &files))
}

pub(crate) fn target_hash(data_root: &Path, target: &SyncTarget) -> TargetHash {
    match target {
        SyncTarget::Party(id) => party_hash(&data_root.join("parties").join(id)),
        SyncTarget::Loadout(relative) => {
            let path = data_root.join(relative);
            match fs::read(&path) {
                Ok(bytes) => {
                    let mut hash = DefaultHasher::new();
                    bytes.hash(&mut hash);
                    TargetHash::Ready(hash.finish())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => TargetHash::Missing,
                Err(_) => TargetHash::NotReady,
            }
        }
        SyncTarget::AgentIdentity { agent_id, kind } => {
            agent_identity_hash(&data_root.join("agents").join(agent_id), *kind)
        }
        SyncTarget::Agents => {
            let dir = data_root.join("agents");
            let mut files = Vec::new();
            if let Ok(entries) = fs::read_dir(&dir) {
                for folder in entries.filter_map(|entry| entry.ok().map(|entry| entry.path())) {
                    files.extend(relative_avatar(&folder));
                    for name in ["agent.yaml", "agent.yml"] {
                        files.push(folder.join(name));
                    }
                    for (subdir, extension) in
                        [("habits", "json"), ("jobs", "json"), ("loadouts", "md")]
                    {
                        if let Ok(entries) = fs::read_dir(folder.join(subdir)) {
                            files.extend(
                                entries
                                    .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                                    .filter(|path| {
                                        path.extension().is_some_and(|ext| ext == extension)
                                    }),
                            );
                        }
                    }
                }
                files.retain(|path| path.is_file());
                files.sort();
            }
            TargetHash::Ready(hash_files(&dir, &files))
        }
        SyncTarget::Widget(id) => widget_hash(&data_root.join("widgets").join(id)),
        SyncTarget::Skillsets => {
            let dir = data_root.join("skillsets");
            let mut files = Vec::new();
            if let Ok(entries) = fs::read_dir(&dir) {
                files.extend(
                    entries
                        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                        .filter(|path| {
                            path.is_file()
                                && !path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(|n| n.starts_with('.'))
                                && path
                                    .extension()
                                    .and_then(|ext| ext.to_str())
                                    .is_some_and(|ext| matches!(ext, "yaml" | "yml"))
                        }),
                );
                files.sort();
            }
            TargetHash::Ready(hash_files(&dir, &files))
        }
        SyncTarget::Page(slug) => {
            match crate::pages::folder::fingerprint(&data_root.join("pages").join(slug)) {
                crate::pages::folder::Fingerprint::Ready(hash) => TargetHash::Ready(hash),
                crate::pages::folder::Fingerprint::Incomplete => TargetHash::NotReady,
                crate::pages::folder::Fingerprint::Missing => TargetHash::Missing,
            }
        }
    }
}

pub(crate) fn hash_files(base: &Path, files: &[PathBuf]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for path in files {
        path.strip_prefix(base).unwrap_or(path).hash(&mut hasher);
        fs::read(path).unwrap_or_default().hash(&mut hasher);
    }
    hasher.finish()
}

/// Every file under `dir`, recursively, in stable sorted order.
pub(crate) fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

// MARK: synced-hash registry

/// Process-wide map of target folder -> content hash at the moment it was
/// last imported, written by the watcher loop and by [`DirectImport`]. Keyed
/// by canonicalized path so watcher events (FSEvents reports symlink-resolved
/// paths) and direct import call sites agree on the key.
pub(crate) fn synced_hashes() -> &'static Mutex<HashMap<PathBuf, u64>> {
    static SYNCED: OnceLock<Mutex<HashMap<PathBuf, u64>>> = OnceLock::new();
    SYNCED.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn target_key(data_root: &Path, target: &SyncTarget) -> PathBuf {
    let path = match target {
        SyncTarget::Party(id) => data_root.join("parties").join(id),
        SyncTarget::Agents => data_root.join("agents"),
        SyncTarget::AgentIdentity { agent_id, kind } => data_root
            .join("agents")
            .join(agent_id)
            .join(kind.filename()),
        SyncTarget::Loadout(path) => data_root.join(path),
        SyncTarget::Skillsets => data_root.join("skillsets"),
        SyncTarget::Widget(id) => data_root.join("widgets").join(id),
        SyncTarget::Page(slug) => data_root.join("pages").join(slug),
    };
    // Resolve only the tree, so a deleted target retains its pre-delete key.
    let Ok(relative) = path.strip_prefix(data_root) else {
        return path;
    };
    let mut parts = relative.components();
    let Some(tree) = parts.next() else {
        return path;
    };
    data_root
        .join(tree)
        .canonicalize()
        .map(|base| base.join(parts.as_path()))
        .unwrap_or(path)
}

pub(crate) fn recorded_hash(key: &Path) -> Option<u64> {
    synced_hashes().lock().ok()?.get(key).copied()
}

pub(crate) fn record_hash(key: PathBuf, hash: u64) {
    if let Ok(mut map) = synced_hashes().lock() {
        map.insert(key, hash);
    }
}

pub(crate) fn forget_hash(key: &Path) {
    if let Ok(mut map) = synced_hashes().lock() {
        map.remove(key);
    }
}

pub use watcher::*;
