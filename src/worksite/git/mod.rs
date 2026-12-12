//! Git access for the worksite engine. This module (and its submodules) is the
//! only place that names `worktrunk::`.

mod external;
mod locks;
mod probe;

pub use external::{
    WorktreeLifecycleError, WorktreeLifecycleErrorKind, WorktreeSyncOutcome,
    delete_external_worktree, registered_worktree, sync_external_worktree,
};
pub use locks::{WarmLocks, WarmPermit};
pub use probe::{
    SiteHealth, branch, head_sha, head_subject, probe, probe_kind, refresh_upstreams,
    submodule_branch, submodule_paths,
};

use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

pub(crate) fn git_output(cwd: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("git {}: {e}", args.join(" ")))
}

pub fn git(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let output = git_output(cwd, args)?;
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

pub fn fetch_base_ref(cwd: &Path, base_ref: &str) {
    git_quiet(cwd, &["fetch", "origin", "main"]);
    let trimmed = base_ref.trim();
    if trimmed.is_empty() || trimmed == "origin/main" || trimmed == "main" || trimmed == "HEAD" {
        return;
    }
    if let Some(branch) = trimmed.strip_prefix("origin/") {
        if !branch.is_empty() {
            git_quiet(
                cwd,
                &[
                    "fetch",
                    "--no-tags",
                    "origin",
                    &format!("+refs/heads/{branch}:refs/remotes/origin/{branch}"),
                ],
            );
        }
        return;
    }
    if trimmed.starts_with("refs/pull/") || trimmed.starts_with("refs/tags/") {
        git_quiet(
            cwd,
            &[
                "fetch",
                "--no-tags",
                "origin",
                &format!("+{trimmed}:{trimmed}"),
            ],
        );
        return;
    }
    if git(
        cwd,
        &["rev-parse", "--verify", &format!("{trimmed}^{{commit}}")],
    )
    .is_err()
    {
        git_quiet(cwd, &["fetch", "--no-tags", "origin", trimmed]);
    }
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
    let mut command = if lower_priority && Path::new("/usr/sbin/taskpolicy").exists() {
        let mut command = Command::new("/usr/sbin/taskpolicy");
        command.arg("-b").arg("git");
        command
    } else {
        Command::new("git")
    };
    command
        .arg("-C")
        .arg(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return TimedGitOutcome::Failed(format!("spawn git {}: {e}", args.join(" "))),
    };
    let stderr = drain(child.stderr.take());
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return TimedGitOutcome::Success,
            Ok(Some(_)) => {
                let err_text = stderr.join().unwrap_or_default();
                return TimedGitOutcome::Failed(format!(
                    "git {} failed: {}",
                    args.join(" "),
                    err_text.trim().chars().take(500).collect::<String>()
                ));
            }
            Ok(None) => {
                if started.elapsed() > timeout {
                    kill_process_group(child.id());
                    let _ = child.wait();
                    clear_stale_index_locks(cwd, timeout);
                    return TimedGitOutcome::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => return TimedGitOutcome::Failed(format!("wait git {}: {e}", args.join(" "))),
        }
    }
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    })
}

pub(crate) fn git_bounded(cwd: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn git {}: {e}", args.join(" ")))?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("git {} timed out", args.join(" ")));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("wait git {}: {e}", args.join(" "))),
        }
    };
    let captured = |handle: std::thread::JoinHandle<String>| handle.join().unwrap_or_default();
    if status.success() {
        return Ok(captured(stdout).trim().to_string());
    }
    Err(format!(
        "git {} failed: {}",
        args.join(" "),
        captured(stderr)
            .trim()
            .chars()
            .take(500)
            .collect::<String>()
    ))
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
        if git(&submodule, &["rev-parse", "--verify", "HEAD"]).is_ok() {
            repaired += repair_unborn_submodules(&submodule)?;
            continue;
        }

        let repo_git_dir = PathBuf::from(git(repo, &["rev-parse", "--absolute-git-dir"])?);
        let module_git_dir = repo_git_dir.join("modules").join(&relative);
        git_quiet(repo, &["submodule", "deinit", "--force", "--", trimmed]);
        remove_path(&submodule)?;
        remove_path(&module_git_dir)?;
        repaired += 1;
    }

    Ok(repaired)
}

fn remove_path(path: &Path) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("inspect {}: {error}", path.display())),
    };
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        std::fs::remove_dir_all(path).map_err(|error| format!("remove {}: {error}", path.display()))
    } else {
        std::fs::remove_file(path).map_err(|error| format!("remove {}: {error}", path.display()))
    }
}

pub fn update_submodules(
    repo: &Path,
    timeout: Duration,
    lower_priority: bool,
    force: bool,
    path: Option<&str>,
) -> Result<(), String> {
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

        match repair_unborn_submodules(repo) {
            Ok(repaired) if repaired > 0 => {
                tracing::info!(path = %repo.display(), repaired, "repaired incomplete submodule repositories");
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(path = %repo.display(), %error, "incomplete submodule repair failed");
            }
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

fn kill_process_group(pid: u32) {
    let _ = Command::new("kill")
        .args(["-KILL", &format!("-{pid}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn clear_stale_index_locks(path: &Path, min_age: Duration) {
    let mut roots = vec![path.to_path_buf()];
    if let Ok(git_dir) = git(path, &["rev-parse", "--absolute-git-dir"]) {
        roots.push(PathBuf::from(git_dir));
    }
    let minutes = min_age.as_secs().div_ceil(60).max(1).to_string();
    for root in roots {
        let _ = Command::new("find")
            .arg(&root)
            .args([
                "-name",
                "index.lock",
                "-type",
                "f",
                "-mmin",
                &format!("+{minutes}"),
                "-delete",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

mod worktrees;
pub use self::worktrees::{WorktreeEntry, free_disk_gb, list_worktrees, remove_worktree};
