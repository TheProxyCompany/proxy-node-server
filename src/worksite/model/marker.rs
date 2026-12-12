use super::*;
use serde_json::{Value, json};

/// One submodule's work waiting on [`work_branch`] at its origin, and the
/// commit the park pushed there. The commit is the whole point: a merge only
/// takes a branch down once it can see that work somewhere else, and a site
/// rolled back since it parked no longer carries what it pushed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ParkedBranch {
    pub submodule: String,
    #[serde(default)]
    pub head: String,
}

/// `.proxy-worksite.json` marker: ids and paths only, never file contents.
/// `root_kind` defaults to `git` so wave-1 markers adopt unchanged.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WorksiteMarker {
    pub id: String,
    pub project_root: String,
    pub instance_data_root: String,
    pub created_at: String,
    #[serde(default = "default_marker_root_kind")]
    pub root_kind: String,
    /// Where a branch delivery left work. The merge that finally lands
    /// it and the discard that demolishes it both read this to take the
    /// branches back down. Absent in markers written before parking existed.
    ///
    /// This file sits inside the worksite, where the seat works: what it names
    /// is a claim, never an address. Read it through
    /// [`super::lifecycle::parked_branches`], which keeps only submodules the
    /// tree actually has.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parked: Vec<ParkedBranch>,
}

fn default_marker_root_kind() -> String {
    "git".to_string()
}

/// The one branch a parked worksite's work waits on. One worksite, one name -
/// so a branch nobody closed can always be traced back to the site that left
/// it, and deleting it needs no bookkeeping beyond the id.
pub fn work_branch(worksite_id: &str) -> String {
    format!("work/{worksite_id}")
}

/// The worksite id a `work/<id>` branch belongs to.
pub fn work_branch_worksite(branch: &str) -> Option<&str> {
    branch.strip_prefix("work/").filter(|id| !id.is_empty())
}

/// Strip optional `worksite:` or `worksite:parked:` prefixes from a worksite id.
pub fn normalize_worksite_id(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("worksite:parked:")
        .or_else(|| trimmed.strip_prefix("worksite:"))
        .unwrap_or(trimmed)
}

/// The site directory - `<worksite_root>/<ws_id>`, one level above the tree a
/// seat works in (the git worktree, or the draft's canvas and base store).
/// The marker belongs to the site, not to what the site holds: inside a git
/// checkout git counts it untracked, and a worksite born dirty can never be
/// merged or recycled.
pub fn site_dir(tree: &std::path::Path) -> &std::path::Path {
    tree.parent().unwrap_or(tree)
}

pub fn marker_path(tree: &std::path::Path) -> std::path::PathBuf {
    site_dir(tree).join(WORKSITE_MARKER_FILE)
}

/// Where markers were written before the relocation: inside the tree. Read
/// only, so sites made by an older build still adopt; [`migrate_marker`] lifts
/// them out.
fn legacy_marker_path(tree: &std::path::Path) -> std::path::PathBuf {
    tree.join(WORKSITE_MARKER_FILE)
}

/// Whether a tree belongs to an engine worksite, at either marker location.
pub fn has_marker(tree: &std::path::Path) -> bool {
    marker_path(tree).exists() || legacy_marker_path(tree).exists()
}

pub fn read_marker(tree: &std::path::Path) -> Option<WorksiteMarker> {
    let raw = std::fs::read_to_string(marker_path(tree))
        .or_else(|_| std::fs::read_to_string(legacy_marker_path(tree)))
        .ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn write_marker(tree: &std::path::Path, marker: &WorksiteMarker) -> Result<(), String> {
    let body = serde_json::to_string_pretty(marker).map_err(|e| e.to_string())?;
    std::fs::write(marker_path(tree), body).map_err(|e| format!("write worksite marker: {e}"))
}

/// Lift a pre-relocation marker out of the tree so the site can probe clean
/// again. A marker already at the site dir wins; the copy left inside the tree
/// is then only the untracked file that made the site dirty.
pub fn migrate_marker(tree: &std::path::Path) {
    let legacy = legacy_marker_path(tree);
    let target = marker_path(tree);
    if legacy == target || !legacy.exists() {
        return;
    }
    let healed = if target.exists() {
        std::fs::remove_file(&legacy)
    } else {
        std::fs::rename(&legacy, &target)
    };
    if let Err(error) = healed {
        tracing::warn!(
            tree = %tree.display(),
            %error,
            "could not move the worksite marker out of the tree"
        );
    }
}

/// A `work/<ws_id>` branch at some submodule's origin with no living worksite
/// behind it: the worksite was demolished and its branch outlived it. Held in
/// memory by the manager between sweeps - nothing about it belongs in the DB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchLeak {
    pub worksite_id: String,
    pub project_root: String,
    /// Repo-relative submodule path carrying the branch.
    pub submodule: String,
    pub branch: String,
    /// The commit the branch points at, as its origin reported it.
    pub head: String,
    /// True only when that commit was seen inside this submodule's main. False
    /// is also what an unreadable answer gets: a branch is never called
    /// finished on a guess, because the guidance for a finished one is delete.
    pub landed: bool,
}

/// One `startable_roots` row: a named place a workspace can start from.
/// `path` is empty for `blank` roots.
#[derive(Debug, Clone)]
pub struct StartableRoot {
    pub id: String,
    pub label: String,
    pub path: String,
    pub root_kind: String,
    pub enabled: bool,
    pub created_at: String,
}

impl StartableRoot {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "label": self.label,
            "path": self.path,
            "root_kind": self.root_kind,
            "enabled": self.enabled,
            "created_at": self.created_at,
        })
    }
}

pub fn new_root_id() -> String {
    let uuid = uuid::Uuid::new_v4().simple().to_string();
    format!("root_{}", &uuid[..8])
}

pub fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn new_worksite_id() -> String {
    let uuid = uuid::Uuid::new_v4().simple().to_string();
    format!("ws_{}", &uuid[..8])
}
