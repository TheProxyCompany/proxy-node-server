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
    Persona,
    Moves,
    Principles,
    Memory,
    User,
}

impl IdentityDocumentKind {
    pub fn from_watched_filename(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "constitution.md" => Some(Self::Constitution),
            "persona.md" => Some(Self::Persona),
            "moves.md" => Some(Self::Moves),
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
            Self::Persona => "persona.md",
            Self::Moves => "moves.md",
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

/// Recheck cadence for targets deferred while a mesh catch-up drain owns the
/// writer. Deferred targets merge with new filesystem events until it ends.
pub(crate) const CATCHUP_DEFER_INTERVAL: Duration = Duration::from_millis(500);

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
    let avatar = if let Some(manifest) = ["agent.yaml", "agent.yml"]
        .iter()
        .map(|name| folder.join(name))
        .find(|path| path.is_file())
    {
        let manifest: serde_yaml::Value =
            serde_yaml::from_slice(&read_agent_file(&manifest).ok()?).ok()?;
        manifest.get("avatar")?.as_str()?.to_owned()
    } else {
        toml_avatar(folder)?
    };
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

fn toml_avatar(folder: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(folder.join("agent.toml")).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    val.get("avatar")
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.get("agent")
                .and_then(|a| a.get("avatar"))
                .and_then(|v| v.as_str())
        })
        .map(str::to_owned)
}

/// Map an event path to its reimport target. Paths outside the three synced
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
                Some("habits") => match parts.next() {
                    Some("habit-status.json") => None,
                    Some(name) if name.starts_with('.') => None,
                    _ => Some(SyncTarget::Agents),
                },
                None | Some("agent.yaml" | "agent.yml" | "jobs" | "loadouts") => {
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

mod fingerprint;
use fingerprint::*;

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
    match target {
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
    }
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

/// Record `folder` as already imported at its current bytes. Replicated party
/// materialization writes files straight from rows that are already in the
/// database, so marking the folder here keeps the watcher from reimporting
/// the same content and dirtying pages during a catch-up drain.
pub fn record_party_folder_synced(folder: &Path) {
    let key = folder
        .canonicalize()
        .unwrap_or_else(|_| folder.to_path_buf());
    if let TargetHash::Ready(hash) = party_hash(folder) {
        record_hash(key, hash);
    }
}

pub use watcher::*;
