//! Git access for the worksite engine. This module (and its submodules) is the
//! only place that names `worktrunk::`.

mod external;
mod locks;
mod probe;
mod submodule_pool;
mod submodules;

pub use external::{
    WorktreeLifecycleError, WorktreeLifecycleErrorKind, WorktreeSyncOutcome,
    delete_external_worktree, registered_worktree, sync_external_worktree,
};
pub use locks::{WarmLocks, WarmPermit};
pub use probe::{
    SiteHealth, branch, head_sha, head_subject, probe, probe_kind, refresh_upstreams,
    submodule_branch, submodule_paths,
};

mod runner;
pub use runner::with_deadline;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

pub const REMOTE_TIMEOUT: Duration = Duration::from_secs(20);
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(600);
const SUBMODULE_UPDATE_JOBS: &str = "8";

pub(crate) fn safe_relative_file(path: &str) -> bool {
    let path = Path::new(path);
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

fn git_subcommand<'a>(args: &'a [&str]) -> Option<&'a str> {
    let mut index = 0;
    while let Some(&arg) = args.get(index) {
        if matches!(
            arg,
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
        ) {
            index += 2;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        return Some(arg);
    }
    None
}

pub(crate) fn git_output(cwd: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    let timeout = match git_subcommand(args) {
        Some("fetch" | "clone" | "submodule" | "push") => Duration::from_secs(180),
        Some("status" | "rev-parse" | "config" | "symbolic-ref" | "rev-list" | "for-each-ref") => {
            Duration::from_secs(15)
        }
        _ => Duration::from_secs(60),
    };
    runner::run(cwd, args, timeout, false).map_err(|e| format!("git {}: {e}", args.join(" ")))
}

pub fn git(cwd: &Path, args: &[&str]) -> Result<String, String> {
    checked_output(args, git_output(cwd, args)?)
}

/// Missing is distinct from an unreadable ref or a ref pointing at a missing object.
/// `name` is HEAD or a fully qualified ref.
pub fn verify_ref(cwd: &Path, name: &str) -> Result<bool, String> {
    let revision = format!("{name}^{{commit}}");
    let args = ["rev-parse", "--verify", &revision];
    let output = git_output(cwd, &args)?;
    if output.status.success() {
        return Ok(true);
    }
    let missing = if name == "HEAD" {
        git(cwd, &["symbolic-ref", "HEAD"])?
    } else {
        name.to_owned()
    };
    // Git 2.46+ returns 2 for an absent ref; older Git fails closed.
    if output.status.code() == Some(128)
        && git_output(cwd, &["show-ref", "--exists", &missing])?
            .status
            .code()
            == Some(2)
    {
        return Ok(false);
    }
    checked_output(&args, output).map(|_| true)
}

fn checked_output(args: &[&str], output: Output) -> Result<String, String> {
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub fn git_quiet(cwd: &Path, args: &[&str]) {
    let _ = git(cwd, args);
}

/// Prune invalid whitespace refs and reflogs in both Git stores before fetching.
pub fn fetch_base_ref(cwd: &Path, base_ref: &str) -> bool {
    let trimmed = base_ref.trim();
    if trimmed == "origin/" {
        return false;
    }
    super::recycle::prune_invalid_worktree_refs(cwd);
    let main = git(
        cwd,
        &[
            "fetch",
            "origin",
            "+refs/heads/main:refs/remotes/origin/main",
        ],
    )
    .is_ok();
    let resolves = || {
        git(
            cwd,
            &["rev-parse", "--verify", &format!("{trimmed}^{{commit}}")],
        )
        .is_ok()
    };
    let refspec = match trimmed {
        "" | "origin/main" => return main,
        "main" | "HEAD" => return main && resolves(),
        name if name.starts_with("origin/") => {
            format!("+refs/heads/{}:refs/remotes/{name}", &name[7..])
        }
        name if name.starts_with("refs/pull/") || name.starts_with("refs/tags/") => {
            format!("+{name}:{name}")
        }
        _ if resolves() => return true,
        name => name.to_owned(),
    };
    git(cwd, &["fetch", "--no-tags", "origin", &refspec]).is_ok() && resolves()
}

pub enum TimedGitOutcome {
    Success,
    Failed(String),
    TimedOut,
}

pub fn git_timed(
    cwd: &Path,
    args: &[&str],
    timeout: Duration,
    lower_priority: bool,
) -> TimedGitOutcome {
    match runner::run(cwd, args, timeout, lower_priority) {
        Ok(output) if output.status.success() => TimedGitOutcome::Success,
        Ok(output) => TimedGitOutcome::Failed(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
                .trim()
                .chars()
                .take(500)
                .collect::<String>()
        )),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            clear_stale_index_locks(cwd, timeout);
            TimedGitOutcome::TimedOut
        }
        Err(error) => TimedGitOutcome::Failed(format!("git {}: {error}", args.join(" "))),
    }
}

pub fn git_bounded(cwd: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
    let output = runner::run(cwd, args, timeout, false)
        .map_err(|e| format!("git {}: {e}", args.join(" ")))?;
    checked_output(args, output)
}

pub fn repair_unborn_submodules(repo: &Path) -> Result<usize, String> {
    let modules_file = repo.join(".gitmodules");
    if !modules_file.is_file() {
        return Ok(0);
    }

    let configured = git(
        repo,
        &[
            "config",
            "--file",
            ".gitmodules",
            "--get-regexp",
            r"^submodule\..*\.path$",
        ],
    )?;
    let mut repaired = 0;

    for line in configured.lines() {
        let Some((_, configured_path)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let trimmed = configured_path.trim();
        if !safe_relative_file(trimmed) {
            return Err(format!(
                "unsafe submodule path '{}' in {}",
                trimmed,
                modules_file.display()
            ));
        }
        let relative = PathBuf::from(trimmed);
        let submodule = repo.join(&relative);
        if !submodule.join(".git").exists() {
            continue;
        }
        if verify_ref(&submodule, "HEAD")? {
            repaired += repair_unborn_submodules(&submodule)?;
            continue;
        }

        if !git(
            &submodule,
            &[
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--ignored",
            ],
        )?
        .is_empty()
        {
            return Err(format!("unborn submodule {trimmed} holds local work"));
        }
        // Restore the index's gitlink in place. An unborn HEAD does not imply
        // the module store is disposable: other branches and reflogs can hold work.
        let commit = git(repo, &["rev-parse", "--verify", &format!(":{trimmed}")])?;
        if !git_output(
            &submodule,
            &["cat-file", "-e", &format!("{commit}^{{commit}}")],
        )?
        .status
        .success()
        {
            git(&submodule, &["fetch", "--no-tags", "origin", &commit])?;
        }
        git(
            &submodule,
            &["checkout", "--detach", "--no-overwrite-ignore", &commit],
        )?;
        repaired += 1;
    }

    Ok(repaired)
}

pub fn update_submodules(
    repo: &Path,
    timeout: Duration,
    lower_priority: bool,
    force: bool,
    path: Option<&str>,
) -> Result<(), String> {
    match submodules::try_seed_worktree_submodules(repo, timeout, force, path) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(error) => {
            tracing::debug!(path = %repo.display(), %error, "local worktree submodule seed fell back to git submodule update");
        }
    }
    let mut args = vec![
        "-c",
        "submodule.recurse=false",
        "submodule",
        "update",
        "--init",
        "--recursive",
        "--jobs",
        SUBMODULE_UPDATE_JOBS,
    ];
    if force {
        args.push("--force");
    }
    if let Some(path) = path {
        args.extend(["--", path]);
    }

    for attempt in 1..=2 {
        match git_timed(repo, &args, timeout, lower_priority) {
            TimedGitOutcome::Success => return Ok(()),
            TimedGitOutcome::Failed(error) if error.contains("No space left on device") => {
                return Err(error);
            }
            TimedGitOutcome::Failed(error) if attempt == 1 => {
                tracing::warn!(path = %repo.display(), %error, "submodule update failed; retrying once");
            }
            TimedGitOutcome::TimedOut if attempt == 1 => {
                clear_stale_index_locks(repo, timeout);
                tracing::warn!(path = %repo.display(), "submodule update timed out; retrying once");
            }
            TimedGitOutcome::Failed(error) => return Err(error),
            TimedGitOutcome::TimedOut => {
                return Err(format!(
                    "submodule update timed out twice ({}s each)",
                    timeout.as_secs()
                ));
            }
        }

        let repaired = repair_unborn_submodules(repo)?;
        if repaired > 0 {
            tracing::info!(path = %repo.display(), repaired, "repaired incomplete submodule repositories");
        }
    }

    unreachable!("the bounded retry loop always returns")
}

pub fn remote_work_branches(dir: &Path) -> Option<Vec<(String, String)>> {
    let listing = git_bounded(
        dir,
        &["ls-remote", "--heads", "origin", "work/*"],
        REMOTE_TIMEOUT,
    )
    .ok()?;
    Some(
        listing
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .filter_map(|(sha, reference)| {
                let branch = reference.trim().strip_prefix("refs/heads/")?;
                Some((branch.to_string(), sha.trim().to_string()))
            })
            .collect(),
    )
}

pub fn contains_commit(dir: &Path, reference: &str, sha: &str) -> Option<bool> {
    if sha.is_empty() {
        return None;
    }
    let output = git_output(dir, &["merge-base", "--is-ancestor", sha, reference]).ok()?;
    match output.status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

pub fn landed_work_branches(
    dir: &Path,
    branches: &[(String, String)],
) -> std::collections::HashSet<String> {
    if branches.is_empty() {
        return std::collections::HashSet::new();
    }
    let mut args = vec!["fetch", "--no-tags", "origin"];
    args.extend(branches.iter().map(|(branch, _)| branch.as_str()));
    let _ = git_bounded(dir, &args, REMOTE_TIMEOUT);
    let landed = branches
        .iter()
        .filter(|(_, tip)| contains_commit(dir, "origin/main", tip) == Some(true))
        .map(|(branch, _)| branch.clone())
        .collect();
    for (branch, _) in branches {
        git_quiet(
            dir,
            &["update-ref", "-d", &format!("refs/remotes/origin/{branch}")],
        );
    }
    landed
}

pub fn push_work_branch(dir: &Path, branch: &str) -> Result<(), String> {
    git_bounded(
        dir,
        &["push", "origin", &format!("HEAD:refs/heads/{branch}")],
        PUSH_TIMEOUT,
    )
    .map(|_| ())
}

pub fn delete_work_branch(dir: &Path, branch: &str) -> Result<(), String> {
    git_quiet(dir, &["branch", "-D", branch]);
    match git_bounded(dir, &["push", "origin", "--delete", branch], REMOTE_TIMEOUT) {
        Ok(_) => Ok(()),
        Err(error) if error.contains("remote ref does not exist") => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn clear_stale_index_locks(path: &Path, min_age: Duration) {
    let mut roots = vec![path.to_path_buf()];
    if let Ok(git_dir) = git(path, &["rev-parse", "--absolute-git-dir"]) {
        roots.push(PathBuf::from(git_dir));
    }
    let minutes = min_age.as_secs().div_ceil(60).max(1).to_string();
    for root in roots {
        let mut find = Command::new("find");
        find.arg(&root).args([
            "-name",
            "index.lock",
            "-type",
            "f",
            "-mmin",
            &format!("+{minutes}"),
            "-delete",
        ]);
        let _ = runner::capture(find, Duration::from_secs(15));
    }
}

mod worktrees;
pub use self::worktrees::{WorktreeEntry, free_disk_gb, list_worktrees, remove_worktree};
