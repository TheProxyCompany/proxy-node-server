//! Three-way safety checks and delivery for applying a draft onto its source folder.

use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use super::{
    CREATED, Conflict, DRIFT, DraftChange, Entry, OUTSIDE, REMOVED, Same, UNREADABLE, UNVERIFIED,
    Walk, base_dir, clone_file, collect_changes, compare, conflicts_json, deleted_list,
    deleted_paths, descend, draft_dir, entry, replaced_dir,
};

fn destination(root: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    let path = descend(root, rel)?;
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(OUTSIDE),
        _ => Ok(path),
    }
}

fn link_escapes(rel: &str, target: &Path) -> bool {
    if target.is_absolute() {
        return true;
    }
    let mut depth = Path::new(rel).components().count() as i64 - 1;
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

pub(super) fn blocker(site: &Path, root: &Path, change: &DraftChange) -> Option<&'static str> {
    let dest = match destination(root, &change.path) {
        Ok(dest) => dest,
        Err(reason) => return Some(reason),
    };
    let proposed = draft_dir(site).join(&change.path);
    if change.kind != REMOVED {
        if compare(&dest, &proposed) == Same::Yes {
            return None;
        }
        match entry(&proposed) {
            Entry::Opaque | Entry::Absent => return Some(UNREADABLE),
            Entry::Link(target) if link_escapes(&change.path, &target) => return Some(OUTSIDE),
            _ => {}
        }
    }
    let captured = base_dir(site).join(&change.path);
    match change.kind {
        CREATED => (!matches!(entry(&dest), Entry::Absent)).then_some(DRIFT),
        _ => match (entry(&captured), entry(&dest)) {
            (Entry::Absent, _) => Some(UNVERIFIED),
            (Entry::Opaque, _) => Some(UNREADABLE),
            (_, Entry::Absent) => (change.kind != REMOVED).then_some(DRIFT),
            _ => (compare(&captured, &dest) != Same::Yes).then_some(DRIFT),
        },
    }
}

#[derive(Debug)]
pub struct ApplyOutcome {
    pub applied: i64,
    pub conflicts: Vec<Conflict>,
    pub overwritten: Vec<String>,
    pub failures: Vec<Conflict>,
}

impl ApplyOutcome {
    pub fn to_json(&self) -> Value {
        let mut payload = json!({
            "applied": self.applied,
            "conflicts": conflicts_json(&self.conflicts),
        });
        if !self.overwritten.is_empty() {
            payload["overwritten"] = json!(self.overwritten);
        }
        if !self.failures.is_empty() {
            payload["failed"] = Value::Array(conflicts_json(&self.failures));
        }
        payload
    }
}

pub fn apply(
    site: &Path,
    root: &Path,
    paths: Option<&[String]>,
    force: bool,
) -> Result<ApplyOutcome, String> {
    super::super::access::check_root(root, "folder")?;
    if !root.is_dir() {
        return Err(format!(
            "the place this draft started from is no longer there: {}",
            root.display()
        ));
    }
    let changes = collect_changes(site, Some(root), Walk::Inspect)?;
    let mut applied = 0i64;
    let mut conflicts = Vec::new();
    let mut overwritten = Vec::new();
    let mut failures = Vec::new();
    let mut settled_deletions = Vec::new();
    for change in &changes {
        if let Some(filter) = paths
            && !filter.iter().any(|path| path == &change.path)
        {
            continue;
        }
        if let Some(reason) = blocker(site, root, change) {
            if force && change.kind != REMOVED && (reason == DRIFT || reason == UNVERIFIED) {
                overwritten.push(change.path.clone());
            } else {
                conflicts.push(Conflict::new(&change.path, reason));
                continue;
            }
        }
        let dest = match destination(root, &change.path) {
            Ok(dest) => dest,
            Err(reason) => {
                conflicts.push(Conflict::new(&change.path, reason));
                continue;
            }
        };
        match deliver(site, change, &dest, root) {
            Ok(landed) => {
                applied += i64::from(landed);
                if change.kind == REMOVED {
                    settled_deletions.push(change.path.clone());
                }
                settle_base(site, change);
            }
            Err(reason) => failures.push(Conflict::new(&change.path, &reason)),
        }
    }
    if !settled_deletions.is_empty() {
        drop_deletions(site, &settled_deletions);
    }
    Ok(ApplyOutcome {
        applied,
        conflicts,
        overwritten,
        failures,
    })
}

fn deliver(site: &Path, change: &DraftChange, dest: &Path, root: &Path) -> Result<bool, String> {
    if change.kind == REMOVED {
        let Ok(meta) = std::fs::symlink_metadata(dest) else {
            return Ok(false);
        };
        if meta.is_dir() {
            return Err("a directory stands where this file was".to_string());
        }
        keep_replaced(site, &change.path, dest)?;
        std::fs::remove_file(dest).map_err(|e| e.to_string())?;
        prune_empty_parents(root, dest);
        return Ok(true);
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_dir() => {
            return Err("a directory stands where this file goes".to_string());
        }
        Ok(_) => {
            keep_replaced(site, &change.path, dest)?;
            std::fs::remove_file(dest).map_err(|e| e.to_string())?;
        }
        Err(_) => {}
    }
    let proposed = draft_dir(site).join(&change.path);
    match std::fs::symlink_metadata(&proposed) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = std::fs::read_link(&proposed).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(target, dest).map_err(|e| e.to_string())?;
        }
        Ok(_) => {
            std::fs::copy(&proposed, dest).map_err(|e| e.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(true)
}

fn keep_replaced(site: &Path, rel: &str, dest: &Path) -> Result<(), String> {
    let slot = descend(&replaced_dir(site), rel).map_err(|reason| reason.to_string())?;
    clone_file(dest, &slot).map_err(|error| format!("could not keep the replaced file: {error}"))
}

fn settle_base(site: &Path, change: &DraftChange) {
    let Ok(slot) = descend(&base_dir(site), &change.path) else {
        return;
    };
    let _ = std::fs::remove_file(&slot);
    if change.kind == REMOVED {
        return;
    }
    if let Err(error) = clone_file(&draft_dir(site).join(&change.path), &slot) {
        tracing::debug!(path = %change.path, %error, "draft base refresh failed");
    }
}

fn drop_deletions(site: &Path, delivered: &[String]) {
    let Ok(paths) = deleted_paths(site) else {
        return;
    };
    let remaining: Vec<String> = paths
        .into_iter()
        .filter(|path| !delivered.contains(path))
        .collect();
    let list = deleted_list(site);
    let written = if remaining.is_empty() {
        std::fs::remove_file(&list)
    } else {
        std::fs::write(&list, format!("{}\n", remaining.join("\n")))
    };
    if let Err(error) = written
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::debug!(%error, "could not update the draft's deleted list");
    }
}

fn prune_empty_parents(root: &Path, removed: &Path) {
    let mut current = removed.parent().map(Path::to_path_buf);
    while let Some(dir) = current {
        if dir == root || !dir.starts_with(root) {
            return;
        }
        let empty = std::fs::read_dir(&dir)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
        if !empty {
            return;
        }
        if std::fs::remove_dir(&dir).is_err() {
            return;
        }
        current = dir.parent().map(Path::to_path_buf);
    }
}
