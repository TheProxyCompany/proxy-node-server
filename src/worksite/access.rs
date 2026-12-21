//! Check directory reads in a child: macOS can suspend opendir for consent.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use super::git;

#[derive(Default)]
struct Probe {
    cached: Option<(Instant, Result<(), String>)>,
    failures: u32,
}

type Roots = HashMap<(PathBuf, bool), Arc<Mutex<Probe>>>;
static ROOTS: LazyLock<Mutex<Roots>> = LazyLock::new(Default::default);

pub fn check_root(root: &Path, kind: &str) -> Result<(), String> {
    if kind == "blank" {
        return Ok(());
    }
    if root.as_os_str().is_empty() {
        return Err("Missing workspace root".to_string());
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
    let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((until, result)) = &state.cached
        && Instant::now() < *until
    {
        return result.clone();
    }
    const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
    let deadline = Instant::now() + PROBE_TIMEOUT;
    if git::deadline(deadline) < deadline {
        return Err(format!(
            "Cannot inspect {}: time budget exhausted",
            root.display()
        ));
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

fn probe(root: &Path, repository: bool, deadline: Instant) -> Result<(), String> {
    // A linked worktree has a gitfile, not a directory. Resolve its stores in
    // the same bounded child, before opening either store in this process.
    let mut command = Command::new("/bin/sh");
    command.env("LC_ALL", "C").args(["-ec", r#"
        readable() { /usr/bin/find "$1/" -mindepth 1 -maxdepth 1 -quit; }
        case "$1" in /*) ;; *) set -- "./$1" "$2" ;; esac
        readable "$1"
        if [ "$2" = git ]; then
            if [ -f "$1/.git" ]; then
                store() { git -c core.fsmonitor=false -C "$1" rev-parse --path-format=absolute "$2"; }
                local_dir=$(store "$1" --absolute-git-dir)
                common=$(store "$1" --git-common-dir)
                readable "$common"
                readable "$local_dir"
            else
                readable "$1/.git"
            fi
        fi
    "#, "worksite"]).arg(root).arg(if repository { "git" } else { "folder" });
    let detail = match git::capture_until(&mut command, deadline) {
        Ok(out) if out.status.success() => return Ok(()),
        Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
        Err(error) => error.to_string(),
    };
    let reason = format!("Cannot read {}: {detail}", root.display());
    if cfg!(target_os = "macos") && !detail.contains("No such file or directory") {
        return Err(format!(
            "{reason}. Check Proxy.app in System Settings > Privacy & Security > Files & Folders > Documents or Full Disk Access. Answer any pending prompt. Proxy retries automatically."
        ));
    }
    Err(reason)
}
