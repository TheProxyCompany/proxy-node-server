//! The draft: what one seat proposes for a place on disk.
//!
//! `draft/` is the seat's canvas (empty at provision), `.base/` holds the
//! captured original on copy-up, `.replaced/` holds displaced originals on
//! apply, and `deleted.list` records proposed relative deletions.

mod apply;

pub use apply::{ApplyOutcome, apply};

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

pub const DRAFT_DIR: &str = "draft";
pub const BASE_DIR: &str = ".base";
pub const REPLACED_DIR: &str = ".replaced";
pub const DELETED_LIST: &str = "deleted.list";
pub const DRAFT_BASE_REF: &str = "draft";

const ENGINE_FILES: &[&str] = &[".proxy-worksite.json", ".worktree-env"];

pub(super) const CREATED: &str = "created";
pub(super) const CHANGED: &str = "changed";
pub(super) const REMOVED: &str = "removed";

pub(super) const DRIFT: &str = "changed_since_draft";
pub(super) const OUTSIDE: &str = "outside_the_folder";
pub(super) const UNREADABLE: &str = "unreadable";
pub(super) const UNVERIFIED: &str = "unverified";

#[derive(Debug, Clone)]
pub struct Conflict {
    pub path: String,
    pub reason: String,
}

impl Conflict {
    pub(super) fn new(path: &str, reason: &str) -> Self {
        Conflict {
            path: path.to_string(),
            reason: reason.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DraftChange {
    pub path: String,
    pub kind: &'static str,
    pub additions: i64,
    pub deletions: i64,
}

pub struct DraftView {
    pub changes: Vec<DraftChange>,
    pub conflicts: Vec<Conflict>,
}

impl DraftView {
    pub fn to_json(&self) -> Value {
        json!({
            "changes": self
                .changes
                .iter()
                .map(|change| {
                    json!({
                        "path": change.path,
                        "kind": change.kind,
                        "additions": change.additions,
                        "deletions": change.deletions,
                    })
                })
                .collect::<Vec<_>>(),
            "summary": summary(self.changes.len()),
            "conflicts": conflicts_json(&self.conflicts),
        })
    }
}

pub fn summary(count: usize) -> String {
    match count {
        0 => "no changes".to_string(),
        1 => "1 change".to_string(),
        n => format!("{n} changes"),
    }
}

pub(super) fn conflicts_json(conflicts: &[Conflict]) -> Vec<Value> {
    conflicts
        .iter()
        .map(|conflict| json!({ "path": conflict.path, "reason": conflict.reason }))
        .collect()
}

pub fn draft_dir(site: &Path) -> PathBuf {
    site.join(DRAFT_DIR)
}

pub fn base_dir(site: &Path) -> PathBuf {
    site.join(BASE_DIR)
}

pub fn replaced_dir(site: &Path) -> PathBuf {
    site.join(REPLACED_DIR)
}

pub fn deleted_list(site: &Path) -> PathBuf {
    site.join(DELETED_LIST)
}

pub fn draft_view(site: &Path, source: Option<&Path>) -> Result<DraftView, String> {
    let changes = collect_changes(site, source, Walk::Review)?;
    let conflicts = source
        .map(|root| {
            changes
                .iter()
                .filter_map(|change| {
                    apply::blocker(site, root, change)
                        .map(|reason| Conflict::new(&change.path, reason))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(DraftView { changes, conflicts })
}

pub fn change_count(site: &Path, source: Option<&Path>) -> Option<i64> {
    collect_changes(site, source, Walk::Inspect)
        .ok()
        .map(|changes| changes.len() as i64)
}

pub fn capture_base(site: &Path, source: &Path, rel: &str) {
    if super::access::check_root(source, "folder").is_err() {
        return;
    }
    let Ok(slot) = descend(&base_dir(site), rel) else {
        return;
    };
    if std::fs::symlink_metadata(&slot).is_ok() {
        return;
    }
    let Ok(original) = descend(source, rel) else {
        return;
    };
    match std::fs::symlink_metadata(&original) {
        Err(_) => {}
        Ok(meta) if meta.file_type().is_symlink() || meta.is_file() => {
            if let Err(error) = clone_file(&original, &slot) {
                tracing::debug!(rel, %error, "draft base capture failed");
            }
        }
        Ok(_) => {}
    }
}

pub fn capture_deletions(site: &Path, source: &Path) {
    let Ok(paths) = deleted_paths(site) else {
        return;
    };
    for path in paths {
        capture_base(site, source, &path);
    }
}

pub(super) fn clone_file(from: &Path, to: &Path) -> Result<(), String> {
    let parent = to.parent().ok_or("no parent directory")?;
    std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let temp = temp_beside(to);
    let _ = std::fs::remove_file(&temp);
    let meta = std::fs::symlink_metadata(from).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(from).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(target, &temp).map_err(|e| e.to_string())?;
    } else {
        clone_or_copy(from, &temp)?;
    }
    std::fs::rename(&temp, to).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        e.to_string()
    })
}

fn temp_beside(target: &Path) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "entry".to_string());
    let parent = target.parent().unwrap_or(Path::new("."));
    parent.join(format!(".{name}.{}.{serial}.proxy-tmp", std::process::id()))
}

#[cfg(target_os = "macos")]
fn clone_or_copy(from: &Path, to: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let (Ok(source), Ok(target)) = (
        CString::new(from.as_os_str().as_bytes()),
        CString::new(to.as_os_str().as_bytes()),
    ) else {
        return Err("path holds an interior NUL".to_string());
    };
    if unsafe { libc::clonefile(source.as_ptr(), target.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    std::fs::copy(from, to)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(not(target_os = "macos"))]
fn clone_or_copy(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::copy(from, to)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn walk(draft: &Path) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    let mut queue = vec![PathBuf::new()];
    while let Some(relative) = queue.pop() {
        for entry in std::fs::read_dir(draft.join(&relative))? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = entry.file_name();
            if name == ".git" {
                continue;
            }
            let path = relative.join(&name).to_string_lossy().to_string();
            if ENGINE_FILES.contains(&path.as_str()) {
                continue;
            }
            if kind.is_dir() {
                queue.push(PathBuf::from(path));
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

pub(super) fn is_normal_relative_path(path: &str) -> bool {
    let relative = Path::new(path);
    !relative.as_os_str().is_empty()
        && relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

pub(super) fn deleted_paths(site: &Path) -> Result<Vec<String>, String> {
    let raw = match std::fs::read_to_string(deleted_list(site)) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut paths = Vec::new();
    for line in raw.lines() {
        let path = line.trim();
        if path.is_empty() || paths.iter().any(|seen| seen == path) {
            continue;
        }
        if is_normal_relative_path(path) {
            paths.push(path.to_string());
        }
    }
    Ok(paths)
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Walk {
    Review,
    Inspect,
}

pub(super) fn collect_changes(
    site: &Path,
    source: Option<&Path>,
    walk_for: Walk,
) -> Result<Vec<DraftChange>, String> {
    if let Some(root) = source {
        super::access::check_root(root, "folder")?;
    }
    let draft = draft_dir(site);
    if !draft.is_dir() {
        return Err(format!(
            "this workspace has no draft to read at {}",
            draft.display()
        ));
    }
    let base = base_dir(site);
    let mut changes = Vec::new();
    for path in walk(&draft).map_err(|e| format!("read {}: {e}", draft.display()))? {
        if let (Walk::Review, Some(source)) = (walk_for, source) {
            capture_base(site, source, &path);
        }
        let captured = base.join(&path);
        let proposed = draft.join(&path);
        let kind = if try_present(&captured)? {
            match compare(&captured, &proposed) {
                Same::Yes => continue,
                Same::Unknown if walk_for == Walk::Inspect => {
                    return Err(format!("cannot compare {path}"));
                }
                _ => CHANGED,
            }
        } else if let Some(root) = source {
            match descend(root, &path) {
                Ok(at) if try_present(&at)? => CHANGED,
                _ => CREATED,
            }
        } else {
            CREATED
        };
        let (additions, deletions) = match (walk_for, kind) {
            (Walk::Inspect, _) => {
                inspect_file(&proposed)?;
                inspect_file(&captured)?;
                (0, 0)
            }
            (_, CREATED) => (line_count(&proposed), 0),
            _ => match (read_lines(&captured), read_lines(&proposed)) {
                (Some(before), Some(after)) => counts(&before, &after),
                _ => (0, 0),
            },
        };
        changes.push(DraftChange {
            path,
            kind,
            additions,
            deletions,
        });
    }
    let Some(source) = source else {
        return Ok(changes);
    };
    for path in deleted_paths(site)? {
        if try_present(&draft.join(&path))? {
            continue;
        }
        let Ok(original) = descend(source, &path) else {
            continue;
        };
        if !try_present(&original)? {
            continue;
        }
        let deletions = match walk_for {
            Walk::Review => {
                capture_base(site, source, &path);
                line_count(&original)
            }
            Walk::Inspect => {
                inspect_file(&original)?;
                0
            }
        };
        changes.push(DraftChange {
            path,
            kind: REMOVED,
            additions: 0,
            deletions,
        });
    }
    Ok(changes)
}

mod compare;
use self::compare::*;
