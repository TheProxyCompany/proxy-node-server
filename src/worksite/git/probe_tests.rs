use super::*;
use std::process::Command;

fn run_git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

struct UpstreamPinnedFixture {
    _tmp: tempfile::TempDir,
    root_origin: PathBuf,
    sub_origin: PathBuf,
    worksite: PathBuf,
}

fn setup_upstream_pinned_non_main_sub() -> UpstreamPinnedFixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path();

    let sub_origin = base.join("sub_origin.git");
    run_git(
        base,
        &[
            "init",
            "--bare",
            "--initial-branch=main",
            sub_origin.to_str().unwrap(),
        ],
    );

    let sub_seed = base.join("sub_seed");
    run_git(
        base,
        &[
            "clone",
            sub_origin.to_str().unwrap(),
            sub_seed.to_str().unwrap(),
        ],
    );
    std::fs::write(sub_seed.join("f.txt"), "base\n").unwrap();
    run_git(&sub_seed, &["add", "f.txt"]);
    run_git(&sub_seed, &["commit", "-m", "sub base"]);
    run_git(&sub_seed, &["push", "origin", "main"]);

    // Create a feature branch commit in sub that is NOT on sub's origin/main.
    run_git(&sub_seed, &["checkout", "-b", "feat/unlanded"]);
    std::fs::write(sub_seed.join("f.txt"), "branch-work\n").unwrap();
    run_git(&sub_seed, &["commit", "-am", "sub branch commit"]);
    run_git(&sub_seed, &["push", "origin", "feat/unlanded"]);
    let branch_sha = git(&sub_seed, &["rev-parse", "HEAD"]).unwrap();

    // Advance sub's origin/main independently so branch_sha is not an ancestor of origin/main.
    run_git(&sub_seed, &["checkout", "main"]);
    std::fs::write(sub_seed.join("other.txt"), "main-only\n").unwrap();
    run_git(&sub_seed, &["add", "other.txt"]);
    run_git(&sub_seed, &["commit", "-m", "sub main advance"]);
    run_git(&sub_seed, &["push", "origin", "main"]);

    let root_origin = base.join("root_origin.git");
    run_git(
        base,
        &[
            "init",
            "--bare",
            "--initial-branch=main",
            root_origin.to_str().unwrap(),
        ],
    );

    let root_seed = base.join("root_seed");
    run_git(
        base,
        &[
            "clone",
            root_origin.to_str().unwrap(),
            root_seed.to_str().unwrap(),
        ],
    );
    std::fs::write(root_seed.join("README.md"), "root\n").unwrap();
    run_git(&root_seed, &["add", "README.md"]);
    run_git(&root_seed, &["commit", "-m", "root init"]);
    run_git(
        &root_seed,
        &["submodule", "add", sub_origin.to_str().unwrap(), "sub"],
    );
    run_git(&root_seed.join("sub"), &["fetch", "origin", &branch_sha]);
    run_git(
        &root_seed.join("sub"),
        &["checkout", "--detach", &branch_sha],
    );
    run_git(&root_seed, &["add", ".gitmodules", "sub"]);
    run_git(
        &root_seed,
        &["commit", "-m", "pin sub to non-main branch sha"],
    );
    run_git(&root_seed, &["push", "origin", "main"]);

    let worksite = base.join("worksite");
    run_git(
        base,
        &[
            "clone",
            root_origin.to_str().unwrap(),
            worksite.to_str().unwrap(),
        ],
    );
    run_git(&worksite, &["checkout", "--detach", "origin/main"]);
    run_git(&worksite, &["submodule", "update", "--init", "--recursive"]);

    UpstreamPinnedFixture {
        _tmp: tmp,
        root_origin,
        sub_origin,
        worksite,
    }
}

#[test]
fn upstream_root_gitlink_not_on_submodule_origin_main_reads_clean_and_recycles() {
    let fx = setup_upstream_pinned_non_main_sub();

    let health = probe(&fx.worksite);
    assert!(
        health.probe_ok && health.is_clean(),
        "clean worksite pinned by upstream origin/main must read clean, got: {:?}",
        health
    );
    assert_eq!(health.ahead_commits, 0);
    assert!(health.per_submodule.is_empty());

    // Advance root origin/main to point sub back to sub's origin/main and verify recycle succeeds.
    let root_updater = fx._tmp.path().join("root_updater");
    run_git(
        fx._tmp.path(),
        &[
            "clone",
            fx.root_origin.to_str().unwrap(),
            root_updater.to_str().unwrap(),
        ],
    );
    run_git(
        &root_updater,
        &["submodule", "update", "--init", "--recursive"],
    );
    run_git(&root_updater.join("sub"), &["fetch", "origin", "main"]);
    run_git(
        &root_updater.join("sub"),
        &["checkout", "--detach", "origin/main"],
    );
    run_git(&root_updater, &["add", "sub"]);
    run_git(
        &root_updater,
        &["commit", "-m", "advance sub to origin/main"],
    );
    run_git(&root_updater, &["push", "origin", "main"]);

    // Ensure recycle can fetch/checkout the updated submodule commit.
    let _ = &fx.sub_origin;
    let outcome = crate::worksite::recycle::recycle(
        &fx.worksite,
        "origin/main",
        crate::worksite::recycle::BaseSource::Remote,
    )
    .expect("recycle must succeed on clean worksite pinned by upstream root");
    assert!(outcome.head_sha.is_some());
}

#[test]
fn local_submodule_commit_still_reads_ahead_when_root_is_on_origin_main() {
    let fx = setup_upstream_pinned_non_main_sub();
    let sub_dir = fx.worksite.join("sub");

    std::fs::write(sub_dir.join("local.txt"), "local work\n").unwrap();
    run_git(&sub_dir, &["add", "local.txt"]);
    run_git(&sub_dir, &["commit", "-m", "local submodule commit"]);

    let health = probe(&fx.worksite);
    assert!(health.probe_ok);
    assert!(
        !health.is_clean(),
        "local submodule commit must not read clean"
    );
    assert!(health.ahead_commits > 0);
    assert!(health.per_submodule.contains_key("sub"));
}

#[test]
fn local_root_commit_pinning_unpushed_submodule_commit_still_reads_ahead() {
    let fx = setup_upstream_pinned_non_main_sub();
    let sub_dir = fx.worksite.join("sub");

    std::fs::write(sub_dir.join("local.txt"), "local work\n").unwrap();
    run_git(&sub_dir, &["add", "local.txt"]);
    run_git(&sub_dir, &["commit", "-m", "local submodule commit"]);

    // Also commit the gitlink bump locally in root (not pushed to root origin/main).
    run_git(&fx.worksite, &["add", "sub"]);
    run_git(&fx.worksite, &["commit", "-m", "local root pointer bump"]);

    let health = probe(&fx.worksite);
    assert!(health.probe_ok);
    assert!(
        !health.is_clean(),
        "local root commit with unpushed submodule commit must not read clean"
    );
    assert!(health.ahead_commits > 0);
    let (_, sub_ahead) = health.per_submodule.get("sub").copied().unwrap_or((0, 0));
    assert!(
        sub_ahead > 0,
        "submodule must still report ahead when root is ahead of origin/main"
    );
}

#[test]
fn dirty_worktree_in_upstream_pinned_submodule_still_reads_dirty() {
    let fx = setup_upstream_pinned_non_main_sub();
    std::fs::write(fx.worksite.join("sub").join("f.txt"), "uncommitted edit\n").unwrap();

    let health = probe(&fx.worksite);
    assert!(health.probe_ok);
    assert!(!health.is_clean());
    assert_eq!(health.dirty_files, 1);
    assert_eq!(health.ahead_commits, 0);
}
