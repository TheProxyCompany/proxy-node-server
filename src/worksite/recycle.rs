//! Recycle a clean drained site back to `ready` - the same routine serves
//! post-release recycling and the freshness refresh of a stale ready site.
//! Clean worktree refresh: fetch, re-detach the root to the base ref, init
//! submodules the new base added (leading `-` in `submodule status`), then
//! reconcile submodule checkouts to the recorded pointers. Clean sites only -
//! the caller verifies; this re-verifies and refuses rather than stash.

use std::fs;
use std::path::Path;
use std::time::Instant;

use super::git;

#[derive(Debug)]
pub struct RecycleOutcome {
    pub head_sha: Option<String>,
    pub recycle_ms: i64,
}

/// Cloud sync can duplicate a loose ref as `main 2`, breaking the next fetch.
pub fn prune_invalid_worktree_refs(path: &Path) {
    if super::access::check_root(path, "git").is_err() {
        return;
    }
    let Ok(output) = git::git_output(
        path,
        &[
            "rev-parse",
            "--absolute-git-dir",
            "--path-format=absolute",
            "--git-common-dir",
        ],
    ) else {
        return;
    };
    let Ok(paths) = std::str::from_utf8(&output.stdout) else {
        return;
    };
    let mut lines = paths.lines();
    let (Some(local), Some(common), None) = (lines.next(), lines.next(), lines.next()) else {
        return;
    };
    if !output.status.success() {
        return;
    }
    if [common, local]
        .iter()
        .any(|dir| super::access::check_root(Path::new(dir), "folder").is_err())
    {
        return;
    }
    let mut pruned = prune_invalid_refs_in_git_dir(Path::new(local));
    if common != local {
        pruned += prune_invalid_refs_in_git_dir(Path::new(common));
    }
    if pruned > 0 {
        tracing::warn!(path = %path.display(), pruned, "pruned invalid whitespace refs and reflogs");
    }
}

fn directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn prune_invalid_refs_in_git_dir(git_dir: &Path) -> usize {
    if !directory(git_dir) {
        return 0;
    }
    let mut removed = prune_whitespace_files_under(&git_dir.join("refs"));
    let logs = git_dir.join("logs");
    if directory(&logs) {
        removed += prune_whitespace_files_under(&logs.join("refs"));
    }
    removed + prune_invalid_refs_in_modules(&git_dir.join("modules"))
}

fn prune_invalid_refs_in_modules(dir: &Path) -> usize {
    if !directory(dir) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let child = entry.path();
        if fs::symlink_metadata(child.join("HEAD")).is_ok_and(|meta| meta.is_file())
            || directory(&child.join("refs"))
        {
            removed += prune_invalid_refs_in_git_dir(&child);
        } else {
            removed += prune_invalid_refs_in_modules(&child);
        }
    }
    removed
}

fn prune_whitespace_files_under(dir: &Path) -> usize {
    prune_whitespace_under(dir, false)
}

fn prune_whitespace_under(dir: &Path, ancestor_has_whitespace: bool) -> usize {
    if !directory(dir) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let entry_path = entry.path();
        let has_whitespace = ancestor_has_whitespace
            || entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .any(u8::is_ascii_whitespace);
        if ft.is_dir() {
            removed += prune_whitespace_under(&entry_path, has_whitespace);
            if has_whitespace {
                let _ = fs::remove_dir(&entry_path);
            }
        } else if ft.is_file() && has_whitespace && fs::remove_file(&entry_path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[derive(PartialEq)]
pub enum BaseSource {
    Remote,
    Local,
}

pub fn recycle(path: &Path, base_ref: &str, source: BaseSource) -> Result<RecycleOutcome, String> {
    let base_ref = base_ref.trim();
    let started = Instant::now();
    let health = git::probe(path);
    if !health.probe_ok {
        return Err("health probe failed; refusing to recycle an indeterminate tree".to_string());
    }
    if !health.is_clean() {
        return Err(format!(
            "refusing to recycle a tree with local work: {}",
            health.summary()
        ));
    }

    match source {
        BaseSource::Remote => {
            let _ = git::fetch_base_ref(path, base_ref);
        }
        BaseSource::Local => prune_invalid_worktree_refs(path),
    }
    git::git(path, &["checkout", "--detach", base_ref])?;

    // Submodules the synced base newly added are uninitialized (leading '-')
    // and would be skipped by the reconcile below.
    if let Ok(status) = git::git(path, &["submodule", "status"]) {
        for line in status.lines() {
            let Some(rest) = line.strip_prefix('-') else {
                continue;
            };
            let Some(sub) = rest.split_whitespace().nth(1) else {
                continue;
            };
            tracing::info!(path = %path.display(), sub, "initializing new submodule");
            git::git_quiet(
                path,
                &[
                    "-c",
                    "submodule.recurse=false",
                    "submodule",
                    "update",
                    "--init",
                    "--",
                    sub,
                ],
            );
        }
    }

    // `--force` always runs the checkout, even when a submodule's HEAD
    // already matches the recorded pointer. That match is exactly the husk a
    // killed provision leaves behind - HEAD set, tree never written - and a
    // plain update calls it up to date forever, so the pool recycles the
    // husk back to ready untouched. The dirty re-check above has already
    // refused any tree holding local work, so the only thing `--force` can
    // overwrite here is a working tree that is provably absent or clean.
    git::git(
        path,
        &[
            "-c",
            "submodule.recurse=false",
            "submodule",
            "update",
            "--init",
            "--recursive",
            "--force",
        ],
    )?;

    Ok(RecycleOutcome {
        head_sha: git::head_sha(path),
        recycle_ms: started.elapsed().as_millis() as i64,
    })
}
