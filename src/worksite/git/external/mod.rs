//! External worktree synchronization and safe deletion via Worktrunk.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::probe::{probe, submodule_branch, submodule_paths};
use super::{TimedGitOutcome, git_quiet, git_timed, safe_relative_file, update_submodules};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorktreeLifecycleErrorKind {
    Conflict,
    Unavailable,
}

#[derive(Debug)]
pub struct WorktreeLifecycleError {
    pub kind: WorktreeLifecycleErrorKind,
    pub message: String,
}

impl WorktreeLifecycleError {
    fn conflict(message: impl Into<String>) -> Self {
        Self {
            kind: WorktreeLifecycleErrorKind::Conflict,
            message: message.into(),
        }
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: WorktreeLifecycleErrorKind::Unavailable,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for WorktreeLifecycleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for WorktreeLifecycleError {}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct WorktreeSyncOutcome {
    pub updated_repositories: usize,
    pub preserved_files: usize,
}

impl WorktreeSyncOutcome {
    pub fn details(&self) -> String {
        match (self.updated_repositories, self.preserved_files) {
            (0, 0) => "Already current.".to_string(),
            (updated, 0) => format!("Updated {updated} repositories."),
            (updated, preserved) => format!(
                "Updated {updated} repositories and preserved {preserved} retired local files."
            ),
        }
    }
}

const EXTERNAL_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const EXTERNAL_SUBMODULE_TIMEOUT: Duration = Duration::from_secs(600);
static EXTERNAL_LIFECYCLE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn open_registered_worktree(
    path: &Path,
) -> Result<worktrunk::git::Repository, WorktreeLifecycleError> {
    let repo = worktrunk::git::Repository::at(path).map_err(|error| {
        WorktreeLifecycleError::unavailable(format!(
            "Could not open the worktree repository: {error}"
        ))
    })?;
    let registered = repo.worktree_at_path(path).map_err(|error| {
        WorktreeLifecycleError::unavailable(format!(
            "Could not read the worktree registry: {error}"
        ))
    })?;
    if registered.is_none() {
        return Err(WorktreeLifecycleError::conflict(
            "Git no longer recognizes this folder as a worktree.",
        ));
    }
    Ok(repo)
}

pub fn registered_worktree(path: &Path) -> Result<bool, String> {
    let repo = worktrunk::git::Repository::at(path)
        .map_err(|error| format!("open repository {}: {error}", path.display()))?;
    repo.worktree_at_path(path)
        .map(|worktree| worktree.is_some())
        .map_err(|error| format!("read worktree registry: {error}"))
}

fn run_wt_raw(
    repo: &worktrunk::git::Repository,
    path: &Path,
    args: &[&str],
) -> Result<String, WorktreeLifecycleError> {
    repo.worktree_at(path).run_command(args).map_err(|error| {
        WorktreeLifecycleError::unavailable(format!(
            "Git {} failed in {}: {error}",
            args.join(" "),
            path.display()
        ))
    })
}

fn run_wt(
    repo: &worktrunk::git::Repository,
    path: &Path,
    args: &[&str],
) -> Result<String, WorktreeLifecycleError> {
    run_wt_raw(repo, path, args).map(|output| output.trim().to_string())
}

fn run_wt_ok(
    repo: &worktrunk::git::Repository,
    path: &Path,
    args: &[&str],
) -> Result<bool, WorktreeLifecycleError> {
    repo.worktree_at(path)
        .run_command_output(args)
        .map(|output| output.status.success())
        .map_err(|error| {
            WorktreeLifecycleError::unavailable(format!(
                "Git {} could not run in {}: {error}",
                args.join(" "),
                path.display()
            ))
        })
}

fn lifecycle_fetch(path: &Path, branch: &str) -> Result<(), WorktreeLifecycleError> {
    match git_timed(
        path,
        &[
            "-c",
            "submodule.recurse=false",
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "origin",
            branch,
        ],
        EXTERNAL_FETCH_TIMEOUT,
        false,
    ) {
        TimedGitOutcome::Success => Ok(()),
        TimedGitOutcome::Failed(error) => Err(WorktreeLifecycleError::unavailable(error)),
        TimedGitOutcome::TimedOut => Err(WorktreeLifecycleError::unavailable(format!(
            "Fetching origin/{branch} timed out for {}.",
            path.display()
        ))),
    }
}

fn ensure_no_operation(
    repo: &worktrunk::git::Repository,
    path: &Path,
    label: &str,
) -> Result<(), WorktreeLifecycleError> {
    let operation = repo
        .worktree_at(path)
        .operation_in_progress()
        .map_err(|error| {
            WorktreeLifecycleError::unavailable(format!(
                "Could not inspect {label} for an unfinished Git operation: {error}"
            ))
        })?;
    if let Some(operation) = operation {
        let name: &'static str = operation.into();
        return Err(WorktreeLifecycleError::conflict(format!(
            "{label} has an unfinished {name} operation."
        )));
    }
    Ok(())
}

fn revision_count(
    repo: &worktrunk::git::Repository,
    path: &Path,
    range: &str,
) -> Result<i64, WorktreeLifecycleError> {
    run_wt(repo, path, &["rev-list", "--count", range])?
        .parse()
        .map_err(|error| {
            WorktreeLifecycleError::unavailable(format!(
                "Could not read revision count for {range}: {error}"
            ))
        })
}

fn nul_paths(output: &str) -> Vec<String> {
    output
        .split_terminator('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_string)
        .collect()
}

fn root_change_paths(
    repo: &worktrunk::git::Repository,
    path: &Path,
) -> Result<Vec<String>, WorktreeLifecycleError> {
    let status = run_wt_raw(
        repo,
        path,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=all",
        ],
    )?;
    let mut records = status.split_terminator('\0');
    let mut paths = Vec::new();
    while let Some(record) = records.next() {
        let bytes = record.as_bytes();
        if bytes.len() < 4 || bytes[2] != b' ' {
            continue;
        }
        paths.push(record[3..].to_string());
        if (matches!(bytes[0], b'R' | b'C') || matches!(bytes[1], b'R' | b'C'))
            && let Some(source) = records.next().filter(|source| !source.is_empty())
        {
            paths.push(source.to_string());
        }
    }
    paths.retain(|path| path != ".worktree-env");
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn stash_sha(
    repo: &worktrunk::git::Repository,
    path: &Path,
) -> Result<Option<String>, WorktreeLifecycleError> {
    let output = repo
        .worktree_at(path)
        .run_command_output(&["rev-parse", "-q", "--verify", "refs/stash"])
        .map_err(|error| {
            WorktreeLifecycleError::unavailable(format!(
                "Could not inspect the root stash: {error}"
            ))
        })?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|sha| !sha.is_empty()))
}

fn stash_root_changes(
    repo: &worktrunk::git::Repository,
    path: &Path,
    paths: &[String],
) -> Result<Option<String>, WorktreeLifecycleError> {
    if paths.is_empty() {
        return Ok(None);
    }
    let before = stash_sha(repo, path)?;
    let mut owned = vec![
        "stash".to_string(),
        "push".to_string(),
        "-u".to_string(),
        "-m".to_string(),
        "Proxy Work sync".to_string(),
        "--".to_string(),
    ];
    owned.extend(paths.iter().cloned());
    let args = owned.iter().map(String::as_str).collect::<Vec<_>>();
    run_wt(repo, path, &args)?;
    let after = stash_sha(repo, path)?;
    if after.is_none() || after == before {
        return Err(WorktreeLifecycleError::conflict(
            "The root has local files that could not be protected for sync.",
        ));
    }
    Ok(after)
}

fn restore_root_stash(
    repo: &worktrunk::git::Repository,
    path: &Path,
    stash: &str,
) -> Result<(), WorktreeLifecycleError> {
    if !run_wt_ok(repo, path, &["stash", "apply", "--index", stash])? {
        return Err(WorktreeLifecycleError::conflict(format!(
            "The root updated, but its local files need manual conflict resolution. They remain protected in stash {stash}."
        )));
    }
    if stash_sha(repo, path)?.as_deref() == Some(stash) {
        run_wt(repo, path, &["stash", "drop", "stash@{0}"])?;
    }
    Ok(())
}

fn align_external_root(
    repo: &worktrunk::git::Repository,
    path: &Path,
) -> Result<bool, WorktreeLifecycleError> {
    ensure_no_operation(repo, path, "The worktree root")?;
    let remote = run_wt(repo, path, &["rev-parse", "origin/main^{commit}"])?;
    let current = run_wt(repo, path, &["rev-parse", "HEAD"])?;
    let ahead = revision_count(repo, path, "origin/main..HEAD")?;
    if ahead > 0 {
        return Err(WorktreeLifecycleError::conflict(format!(
            "The worktree root has {ahead} commit(s) that are not on origin/main."
        )));
    }

    let changed = root_change_paths(repo, path)?;
    let stash = stash_root_changes(repo, path, &changed)?;
    let checkout = run_wt(
        repo,
        path,
        &[
            "-c",
            "submodule.recurse=false",
            "checkout",
            "--no-recurse-submodules",
            "--detach",
            "origin/main",
        ],
    );
    if let Err(error) = checkout {
        if let Some(stash) = stash.as_deref() {
            restore_root_stash(repo, path, stash)?;
        }
        return Err(error);
    }
    if let Some(stash) = stash.as_deref() {
        restore_root_stash(repo, path, stash)?;
    }
    Ok(current != remote)
}

mod external_sync;
pub use self::external_sync::{delete_external_worktree, sync_external_worktree};
