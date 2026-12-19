//! Recycle a clean drained site back to `ready` - the same routine serves
//! post-release recycling and the freshness refresh of a stale ready site.
//! Clean worktree refresh: fetch, re-detach the root to the base ref, init
//! submodules the new base added (leading `-` in `submodule status`), then
//! reconcile submodule checkouts to the recorded pointers. Clean sites only -
//! the caller verifies; this re-verifies and refuses rather than stash.

use std::path::{Path, PathBuf};
use std::time::Instant;

use super::git;

#[derive(Debug)]
pub struct RecycleOutcome {
    pub head_sha: Option<String>,
    pub recycle_ms: i64,
}

/// Remove loose ref files whose names contain ASCII whitespace (for example,
/// iCloud Drive / cloud-sync conflict duplicates such as `refs/heads/main 2`
/// or `refs/remotes/origin/HEAD 3`) inside a worksite's own gitdir and its
/// submodule gitdirs.
///
/// Per `git-check-ref-format(1)`, ASCII whitespace is strictly illegal in git
/// ref names, so no valid branch, tag, remote ref, or reflog file can ever
/// match. Leaving such files in place causes `git fetch` and
/// `git submodule update` to abort with `fatal: bad object refs/...`.
pub(crate) fn prune_invalid_worktree_refs(path: &Path) -> usize {
    let Ok(git_dir_raw) = git::git(path, &["rev-parse", "--absolute-git-dir"]) else {
        return 0;
    };
    let git_dir = PathBuf::from(git_dir_raw);
    prune_invalid_refs_in_git_dir(&git_dir)
}

fn prune_invalid_refs_in_git_dir(git_dir: &Path) -> usize {
    let mut removed = 0;
    removed += prune_whitespace_files_under(&git_dir.join("refs"));
    removed += prune_whitespace_files_under(&git_dir.join("logs").join("refs"));
    removed += prune_invalid_refs_in_modules(&git_dir.join("modules"));
    removed
}

fn prune_invalid_refs_in_modules(dir: &Path) -> usize {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let child = entry.path();
        if child.join("HEAD").is_file() || child.join("refs").is_dir() {
            removed += prune_invalid_refs_in_git_dir(&child);
        } else {
            removed += prune_invalid_refs_in_modules(&child);
        }
    }
    removed
}

fn prune_whitespace_files_under(dir: &Path) -> usize {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let entry_path = entry.path();
        if ft.is_dir() {
            removed += prune_whitespace_files_under(&entry_path);
        } else if ft.is_file()
            && entry
                .file_name()
                .to_string_lossy()
                .chars()
                .any(char::is_whitespace)
            && std::fs::remove_file(&entry_path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

pub fn recycle(path: &Path, base_ref: &str) -> Result<RecycleOutcome, String> {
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

    let pruned = prune_invalid_worktree_refs(path);
    if pruned > 0 {
        tracing::warn!(
            path = %path.display(),
            pruned,
            "pruned invalid whitespace ref files from worksite gitdir before recycle"
        );
    }

    git::fetch_base_ref(path, base_ref);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            output.status.success(),
            "git {} failed in {}: {}",
            args.join(" "),
            dir.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    #[test]
    fn recycle_prunes_cloud_sync_conflict_refs_in_worktree_and_submodules() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sub_origin = tmp.path().join("sub-origin.git");
        let root_origin = tmp.path().join("root-origin.git");
        let sub_seed = tmp.path().join("sub-seed");
        let main_checkout = tmp.path().join("main-checkout");
        let worktree = tmp.path().join("worktree-slot");

        run_git(
            tmp.path(),
            &["init", "--bare", "-b", "main", sub_origin.to_str().unwrap()],
        );
        run_git(
            tmp.path(),
            &[
                "init",
                "--bare",
                "-b",
                "main",
                root_origin.to_str().unwrap(),
            ],
        );

        std::fs::create_dir_all(&sub_seed).unwrap();
        run_git(&sub_seed, &["init", "-b", "main"]);
        std::fs::write(sub_seed.join("lib.txt"), "v1\n").unwrap();
        run_git(&sub_seed, &["add", "."]);
        run_git(&sub_seed, &["commit", "-m", "sub v1"]);
        run_git(
            &sub_seed,
            &["remote", "add", "origin", sub_origin.to_str().unwrap()],
        );
        run_git(&sub_seed, &["push", "-u", "origin", "main"]);

        std::fs::create_dir_all(&main_checkout).unwrap();
        run_git(&main_checkout, &["init", "-b", "main"]);
        std::fs::write(main_checkout.join("file with spaces.txt"), "keep me\n").unwrap();
        run_git(&main_checkout, &["add", "."]);
        run_git(&main_checkout, &["commit", "-m", "root v1"]);
        run_git(
            &main_checkout,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                sub_origin.to_str().unwrap(),
                "submod",
            ],
        );
        run_git(&main_checkout, &["commit", "-m", "add submod"]);
        run_git(
            &main_checkout,
            &["remote", "add", "origin", root_origin.to_str().unwrap()],
        );
        run_git(&main_checkout, &["push", "-u", "origin", "main"]);

        // Create linked worktree and initialize its submodule.
        run_git(
            &main_checkout,
            &[
                "worktree",
                "add",
                "--detach",
                worktree.to_str().unwrap(),
                "origin/main",
            ],
        );
        run_git(
            &worktree,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "update",
                "--init",
                "--recursive",
            ],
        );

        // Advance submodule + root on origin/main so recycle must fetch the new submodule commit.
        std::fs::write(sub_seed.join("lib.txt"), "v2\n").unwrap();
        run_git(&sub_seed, &["add", "."]);
        run_git(&sub_seed, &["commit", "-m", "sub v2"]);
        let sub_v2 = run_git(&sub_seed, &["rev-parse", "HEAD"]);
        run_git(&sub_seed, &["push", "origin", "main"]);

        run_git(&main_checkout.join("submod"), &["fetch", "origin", "main"]);
        run_git(&main_checkout.join("submod"), &["checkout", &sub_v2]);
        run_git(&main_checkout, &["add", "submod"]);
        run_git(&main_checkout, &["commit", "-m", "bump submod to v2"]);
        let root_v2 = run_git(&main_checkout, &["rev-parse", "HEAD"]);
        run_git(&main_checkout, &["push", "origin", "main"]);

        // Inject iCloud Drive conflict duplicate ref files into the worktree gitdir & submodule gitdir.
        let wt_git_dir = PathBuf::from(run_git(&worktree, &["rev-parse", "--absolute-git-dir"]));
        let top_bad_ref = wt_git_dir.join("refs/heads/main 2");
        let sub_bad_ref = wt_git_dir.join("modules/submod/refs/heads/main 2");
        let sub_bad_remote = wt_git_dir.join("modules/submod/refs/remotes/origin/HEAD 3");
        let sub_bad_log = wt_git_dir.join("modules/submod/logs/refs/heads/main 2");
        let sub_good_ref = wt_git_dir.join("modules/submod/refs/heads/main");
        std::fs::create_dir_all(top_bad_ref.parent().unwrap()).unwrap();
        std::fs::create_dir_all(sub_bad_ref.parent().unwrap()).unwrap();
        std::fs::create_dir_all(sub_bad_remote.parent().unwrap()).unwrap();
        std::fs::create_dir_all(sub_bad_log.parent().unwrap()).unwrap();
        std::fs::write(&top_bad_ref, "0000000000000000000000000000000000000000\n").unwrap();
        std::fs::write(&sub_bad_ref, "0000000000000000000000000000000000000000\n").unwrap();
        std::fs::write(&sub_bad_remote, "ref: refs/remotes/origin/main\n").unwrap();
        std::fs::write(&sub_bad_log, "stale reflog\n").unwrap();
        std::fs::write(&sub_good_ref, format!("{sub_v2}\n")).unwrap();

        // Sanity-check: before pruning, git rev-parse/fetch sees the corrupt ref.
        let check_bad = Command::new("git")
            .arg("-C")
            .arg(worktree.join("submod"))
            .args(["for-each-ref"])
            .output()
            .expect("git for-each-ref");
        assert!(
            !check_bad.status.success(),
            "expected invalid whitespace ref to break git before recycle"
        );

        // Allow local file:// protocol for the test submodule fetch inside recycle().
        run_git(&worktree, &["config", "protocol.file.allow", "always"]);
        run_git(
            &worktree.join("submod"),
            &["config", "protocol.file.allow", "always"],
        );

        let outcome = recycle(&worktree, "origin/main")
            .expect("recycle should recover after pruning bad refs");
        assert_eq!(outcome.head_sha.as_deref(), Some(root_v2.as_str()));
        assert_eq!(
            run_git(&worktree.join("submod"), &["rev-parse", "HEAD"]),
            sub_v2
        );

        // Conflict ref files were removed, while valid refs and working-tree files with spaces remain intact.
        assert!(!top_bad_ref.exists());
        assert!(!sub_bad_ref.exists());
        assert!(!sub_bad_remote.exists());
        assert!(!sub_bad_log.exists());
        assert!(sub_good_ref.exists());
        assert_eq!(
            std::fs::read_to_string(worktree.join("file with spaces.txt")).unwrap(),
            "keep me\n"
        );
    }

    #[test]
    fn prune_handles_nested_submodule_paths_and_ignores_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let git_dir = tmp.path().join("worktree-gitdir");
        let nested_sub = git_dir.join("modules/outer/modules/src/ext/re2");
        let nested_heads = nested_sub.join("refs/heads");
        let nested_logs = nested_sub.join("logs/refs/heads");
        std::fs::create_dir_all(&nested_heads).unwrap();
        std::fs::create_dir_all(&nested_logs).unwrap();
        std::fs::write(nested_sub.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(nested_heads.join("main"), "abc\n").unwrap();
        std::fs::write(nested_heads.join("main 3"), "bad\n").unwrap();
        std::fs::write(nested_logs.join("main 3"), "bad log\n").unwrap();

        #[cfg(unix)]
        let symlink_path = {
            let outside = tmp.path().join("outside target");
            std::fs::write(&outside, "do not delete").unwrap();
            let link = nested_heads.join("link 2");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            (outside, link)
        };

        let removed = prune_invalid_refs_in_git_dir(&git_dir);
        assert_eq!(removed, 2);
        assert!(nested_heads.join("main").exists());
        assert!(!nested_heads.join("main 3").exists());
        assert!(!nested_logs.join("main 3").exists());
        #[cfg(unix)]
        {
            assert!(symlink_path.0.exists());
            assert!(std::fs::symlink_metadata(&symlink_path.1).is_ok());
        }
    }
}
