//! Cold worksite creation. Git roots use a detached worktree, submodule
//! alternates, and a timed recursive submodule update with one resumed retry.
//! `folder` and
//! `blank` roots are the same thing and cost nothing: an empty canvas and an
//! empty base store, with or without a source folder behind them. The source
//! is never enumerated and never copied - what a draft costs tracks what the
//! seat touches.

use std::path::Path;
use std::time::{Duration, Instant};

use super::draft;
use super::git::{self, TimedGitOutcome};

pub struct ProvisionTimings {
    pub provision_ms: i64,
    pub submodule_init_ms: i64,
}

const WORKTREE_ADD_TIMEOUT: Duration = Duration::from_secs(120);
const SUBMODULE_INIT_FLOOR: Duration = Duration::from_secs(600);

pub fn submodule_init_timeout(ewma_ms: Option<i64>) -> Duration {
    let from_ewma = ewma_ms
        .map(|ms| Duration::from_millis((ms as u64).saturating_mul(6)))
        .unwrap_or(Duration::ZERO);
    from_ewma.max(SUBMODULE_INIT_FLOOR)
}

/// Create the worktree at `path` and initialize it. The caller has already
/// inserted the `warming` row (row-first crash safety) and holds the warm
/// permit. On failure the tree is left for the caller to demolish; every
/// failure is terminal (the one internal retry has been spent), and ENOSPC
/// aborts without even that retry.
pub fn provision(
    project_root: &Path,
    path: &Path,
    base_ref: &str,
    submodule_timeout: Duration,
    lower_priority: bool,
) -> Result<ProvisionTimings, String> {
    let started = Instant::now();

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    super::recycle::prune_invalid_worktree_refs(project_root);
    let _ = git::fetch_base_ref(project_root, base_ref);
    // Resume-aware: a reconcile-healed provision re-enters with the worktree
    // already registered; `worktree add` would refuse, and submodule init is
    // idempotent from wherever the last run died.
    if !path.join(".git").exists() {
        match git::git_timed(
            project_root,
            &[
                "worktree",
                "add",
                "--detach",
                &path.to_string_lossy(),
                base_ref,
            ],
            WORKTREE_ADD_TIMEOUT,
            lower_priority,
        ) {
            TimedGitOutcome::Success => {}
            TimedGitOutcome::Failed(error) => return Err(error),
            TimedGitOutcome::TimedOut => return Err("git worktree add timed out".to_string()),
        }
    }

    // Borrow objects from the main checkout's submodule stores; a broken
    // alternate falls back to a full clone (info, not error) - the pool's
    // per-phase timing is what catches that silent degradation.
    git::git(
        path,
        &["config", "submodule.alternateLocation", "superproject"],
    )?;
    git::git(
        path,
        &["config", "submodule.alternateErrorStrategy", "info"],
    )?;

    let hooks_dir = project_root.join(".githooks");
    if hooks_dir.is_dir() {
        git::git(
            path,
            &["config", "core.hooksPath", &hooks_dir.to_string_lossy()],
        )?;
    }

    let init_started = Instant::now();
    // `--force` is what makes the retry a real resume. A killed init (the
    // timeout SIGKILLs the process group) can die between the submodule
    // clone - which already sets HEAD to the recorded pointer - and the
    // checkout that writes the files. A plain `submodule update` then
    // compares HEAD to the gitlink, calls the submodule up to date and exits
    // 0 without restoring a single file: the provision "succeeds" and the
    // site goes ready as a husk whose whole tree porcelains as deleted.
    // `--force` always runs the checkout, so a resumed init repopulates the
    // tree instead of blessing the wreck. No seat has ever held a warming
    // tree, so there is no local work here for `--force` to discard.
    super::recycle::prune_invalid_worktree_refs(path);
    git::update_submodules(path, submodule_timeout, lower_priority, true, None)?;
    let submodule_init_ms = init_started.elapsed().as_millis() as i64;

    Ok(ProvisionTimings {
        provision_ms: started.elapsed().as_millis() as i64,
        submodule_init_ms,
    })
}

/// Provision a `folder` or `blank` site: the seat's empty canvas and the
/// empty store its captured originals will land in. Instant whatever the
/// source holds - a terabyte of Documents provisions as fast as an empty
/// folder - and re-entrant, so a resumed provision keeps whatever draft work
/// the interrupted one already had.
pub fn provision_draft(path: &Path) -> Result<ProvisionTimings, String> {
    let started = Instant::now();
    for dir in [draft::draft_dir(path), draft::base_dir(path)] {
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    Ok(ProvisionTimings {
        provision_ms: started.elapsed().as_millis() as i64,
        submodule_init_ms: 0,
    })
}

/// Tear a failed or retired site off disk. `git` sites need worktree
/// deregistration; draft sites are plain directories - never open the SOURCE
/// folder as a repository.
pub fn demolish_kind(root_kind: &str, project_root: &Path, path: &Path) {
    if let Some(work) = unsaved_work(root_kind, path) {
        // Recycling has refused this since it was written -- "clean sites
        // only ... refuses rather than stash" -- and the demolition path
        // never learned it. A provision that fails after a seat has started
        // working, or a retire that races one, deleted the only copy.
        // A leaked directory costs disk; this costs the work itself.
        tracing::debug!(
            path = %path.display(),
            work = %work,
            "refusing to demolish a workspace holding unsaved work"
        );
        return;
    }
    if root_kind == "git" {
        demolish(project_root, path);
    } else if let Some(parent) = path.parent()
        && parent != project_root
    {
        let _ = std::fs::remove_dir_all(parent);
    }
}

/// What the tree holds that exists nowhere else, if anything. A tree that
/// cannot be read as a repository at all has nothing recorded to lose -- a
/// half-provisioned site is exactly that, and must still be cleaned up --
/// but one that reads and is dirty is somebody's only copy.
fn unsaved_work(root_kind: &str, path: &Path) -> Option<String> {
    // Nothing on disk is nothing to lose. Demolition still runs, because the
    // site directory above the tree is what a half-finished provision leaves.
    if !path.exists() {
        return None;
    }
    if root_kind == "git" {
        let health = git::probe(path);
        // A tree that will not answer has not said it is empty. The first cut
        // of this guard deleted on an unreadable probe, which is the same
        // destructive default in a smaller window: a transient git failure,
        // an interrupted checkout, a busy index - none of them are evidence
        // that the tree is clean.
        if !health.probe_ok {
            if has_dangling_gitdir_pointer(path) {
                return None;
            }
            // An empty directory needs no probe to prove it holds nothing,
            // and that is what an abandoned partial provision leaves. A tree
            // with files in it that will not answer is the other case: a
            // transient git failure, an interrupted checkout, a busy index.
            // None of those are evidence that the tree is clean.
            return holds_files(path).then(|| "tree could not be read".to_string());
        }
        return (!health.is_clean()).then(|| health.summary());
    }
    // A draft site keeps its proposals in its own canvas, so the source is
    // not needed to know whether anything is in there.
    let draft_dir = draft::draft_dir(path);
    if !draft_dir.exists() {
        return None;
    }
    match std::fs::read_dir(&draft_dir) {
        Ok(entries) => {
            let count = entries.count();
            (count > 0).then(|| format!("{count} drafted"))
        }
        Err(error) => Some(format!("canvas could not be read: {error}")),
    }
}

/// Whether anything at all sits in the tree. An unreadable directory counts
/// as holding something: the question is what may be lost, so no answer is
/// the same as a bad answer.
fn holds_files(path: &Path) -> bool {
    std::fs::read_dir(path).map_or(true, |mut entries| entries.next().is_some())
}

fn has_dangling_gitdir_pointer(path: &Path) -> bool {
    let dot_git = path.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(&dot_git) else {
        return false;
    };
    let Some(target) = raw.lines().next().and_then(|l| l.strip_prefix("gitdir:")) else {
        return false;
    };
    let target_path = Path::new(target.trim());
    let resolved = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        path.join(target_path)
    };
    !resolved.exists()
}

/// Tear a failed or retired git site off disk: worktree removal plus the
/// parent `<root>/<ws_id>/` directory. Safe on partial trees.
pub fn demolish(project_root: &Path, path: &Path) {
    if let Err(error) = git::remove_worktree(project_root, path) {
        tracing::warn!(path = %path.display(), %error, "worktree removal failed; deleting path directly");
        if let Some(parent) = path.parent()
            && parent != project_root
        {
            let _ = std::fs::remove_dir_all(parent);
        }
        // The registration may linger; `git worktree add` on a future site
        // uses a fresh path, and reconcile retries removal once.
    }
}
