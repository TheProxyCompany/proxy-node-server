//! Check directory reads in a child: macOS can suspend opendir for consent.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use super::git;

#[derive(Default)]
struct Probe {
    cached: Option<(Instant, Result<(), Failure>)>,
    failures: u32,
}

#[derive(Clone)]
pub enum Failure {
    Missing(String),
    Blocked(String),
}

type Roots = HashMap<(PathBuf, bool), Arc<Mutex<Probe>>>;
static ROOTS: LazyLock<Mutex<Roots>> = LazyLock::new(Default::default);

pub fn check_root(root: &Path, kind: &str) -> Result<(), String> {
    inspect(root, kind).map_err(|error| match error {
        Failure::Missing(reason) | Failure::Blocked(reason) => reason,
    })
}

/// True only when the parent itself owns Git worktrees.
pub fn inspect_existing_root(root: &Path, kind: &str) -> Result<bool, Failure> {
    if kind != "git" {
        return inspect(root, kind).map(|()| false);
    }
    // A registered checkout can live under a plain project directory.
    inspect(root, "folder")?;
    let has_entry = |name: &str| match root.join(name).symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Failure::Blocked(format!(
            "Cannot inspect {}: {error}",
            root.display()
        ))),
    };
    // Bare repositories keep the Git store directly at the root.
    if has_entry(".git")? || (has_entry("HEAD")? && has_entry("objects")? && has_entry("refs")?) {
        inspect(root, "git")?;
        return Ok(true);
    }
    Ok(false)
}

pub fn inspect(root: &Path, kind: &str) -> Result<(), Failure> {
    if kind == "blank" {
        return Ok(());
    }
    if root.as_os_str().is_empty() {
        return Err(Failure::Blocked("Missing workspace root".to_string()));
    }
    let repository = kind == "git";
    let mut roots = ROOTS.lock().unwrap_or_else(|e| e.into_inner());
    if roots.len() >= 512 {
        roots.retain(|_, state| {
            Arc::strong_count(state) > 1
                || state.try_lock().is_ok_and(|probe| {
                    probe
                        .cached
                        .as_ref()
                        .is_some_and(|(until, _)| *until > Instant::now())
                })
        });
    }
    let state = roots
        .entry((root.to_owned(), repository))
        .or_default()
        .clone();
    drop(roots);
    // Serialize only probes for this root, never hold the registry across I/O.
    const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
    let budget_error = || {
        Failure::Blocked(format!(
            "Cannot inspect {}: time budget exhausted",
            root.display()
        ))
    };
    let end = Instant::now() + PROBE_TIMEOUT;
    let mut state = if git::deadline(end) < end {
        state.try_lock().map_err(|_| budget_error())?
    } else {
        state.lock().unwrap_or_else(|e| e.into_inner())
    };
    if let Some((until, result)) = &state.cached
        && Instant::now() < *until
    {
        return result.clone();
    }
    let deadline = Instant::now() + PROBE_TIMEOUT;
    if git::deadline(deadline) < deadline {
        return Err(budget_error());
    }
    let result = probe(root, repository, deadline);
    let seconds = if result.is_ok() {
        state.failures = 0;
        30
    } else {
        let delay = (60 << state.failures).min(300);
        state.failures = (state.failures + 1).min(3);
        delay
    };
    state.cached = Some((
        Instant::now() + Duration::from_secs(seconds),
        result.clone(),
    ));
    result
}

fn probe(root: &Path, repository: bool, deadline: Instant) -> Result<(), Failure> {
    // A linked worktree has a gitfile, not a directory. Resolve its stores in
    // the same bounded child, before opening either store in this process.
    let mut command = Command::new("/bin/sh");
    command.env("LC_ALL", "C").args(["-ec", r#"
        readable() { /usr/bin/find "$1/" -mindepth 1 -maxdepth 1 -quit; }
        case "$1" in /*) ;; *) set -- "./$1" "$2" ;; esac
        if ! reason=$(readable "$1" 2>&1); then
            printf '%s\n' "$reason" >&2
            case "$reason" in *": No such file or directory") exit 44 ;; *) exit 1 ;; esac
        fi
        if [ "$2" = git ]; then
            target=$(cd -- "$1" && pwd -P)
            parent=$(dirname -- "$target")
            store() { GIT_CEILING_DIRECTORIES="$parent" git -c core.fsmonitor=false -C "$target" rev-parse --path-format=absolute "$@"; }
            local_dir=$(store --absolute-git-dir)
            common=$(store --git-common-dir)
            readable "$common"
            readable "$local_dir"
            objects=$(store --git-path objects)
            readable "$objects"
        fi
    "#, "worksite"]).arg(root).arg(if repository { "git" } else { "folder" });
    let detail = match git::capture_until(&mut command, deadline) {
        Ok(out) if out.status.success() => return Ok(()),
        Ok(out) if out.status.code() == Some(44) => {
            return Err(Failure::Missing(format!(
                "Cannot read {}: No such file or directory",
                root.display()
            )));
        }
        Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
        Err(error) => error.to_string(),
    };
    let reason = format!("Cannot read {}: {detail}", root.display());
    if cfg!(target_os = "macos") && !detail.contains("No such file or directory") {
        return Err(Failure::Blocked(format!(
            "{reason}. Check Proxy.app in System Settings > Privacy & Security > Files & Folders > Documents or Full Disk Access. Answer any pending prompt. Proxy retries automatically."
        )));
    }
    Err(Failure::Blocked(reason))
}
