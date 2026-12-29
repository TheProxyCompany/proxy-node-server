use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use proxy_node_server::worksite::{git, provision, recycle};

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args([
            "-c",
            "protocol.file.allow=always",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
        ])
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        cwd.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn provision_seeds_submodules_offline_with_shared_alternates_and_clean_health() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let rem_super = root.join("rem_super.git");
    let rem_sub = root.join("rem_sub.git");
    let rem_nested = root.join("rem_nested.git");
    for bare in [&rem_super, &rem_sub, &rem_nested] {
        fs::create_dir_all(bare).unwrap();
        run_git(bare, &["init", "--bare", "--initial-branch=main"]);
    }

    let nested_src = root.join("nested_src");
    run_git(
        root,
        &[
            "clone",
            rem_nested.to_str().unwrap(),
            nested_src.to_str().unwrap(),
        ],
    );
    fs::write(nested_src.join("nested.txt"), "nested-v1").unwrap();
    run_git(&nested_src, &["add", "."]);
    run_git(&nested_src, &["commit", "-m", "nested c1"]);
    run_git(&nested_src, &["push", "origin", "HEAD:main"]);

    let sub_src = root.join("sub_src");
    run_git(
        root,
        &[
            "clone",
            rem_sub.to_str().unwrap(),
            sub_src.to_str().unwrap(),
        ],
    );
    fs::write(sub_src.join("payload.bin"), vec![b'a'; 64_000]).unwrap();
    run_git(
        &sub_src,
        &[
            "submodule",
            "add",
            rem_nested.to_str().unwrap(),
            "vendor/nested",
        ],
    );
    run_git(&sub_src, &["add", "."]);
    run_git(&sub_src, &["commit", "-m", "sub c1"]);
    run_git(&sub_src, &["push", "origin", "HEAD:main"]);

    let main_repo = root.join("main_repo");
    run_git(
        root,
        &[
            "clone",
            rem_super.to_str().unwrap(),
            main_repo.to_str().unwrap(),
        ],
    );
    run_git(
        &main_repo,
        &["submodule", "add", rem_sub.to_str().unwrap(), "sub"],
    );
    // Initialize nested submodule in main_repo too so both objects live in <common_dir>/modules
    run_git(
        &main_repo,
        &["submodule", "update", "--init", "--recursive"],
    );
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-m", "root c1"]);
    run_git(&main_repo, &["push", "origin", "HEAD:main"]);

    // Delete both submodule remotes to prove 100% offline provisioning from <common_dir>/modules!
    fs::remove_dir_all(&rem_sub).unwrap();
    fs::remove_dir_all(&rem_nested).unwrap();

    let wt1 = root.join("ws_1").join("repo");
    provision::provision(&main_repo, &wt1, "HEAD", Duration::from_secs(30), false)
        .expect("offline provision must succeed from shared alternates");

    assert_eq!(
        fs::read_to_string(wt1.join("sub/vendor/nested/nested.txt")).unwrap(),
        "nested-v1"
    );
    assert_eq!(
        fs::metadata(wt1.join("sub/payload.bin")).unwrap().len(),
        64_000
    );

    let wt1_gd = PathBuf::from(run_git(
        &wt1,
        &["rev-parse", "--path-format=absolute", "--git-dir"],
    ));
    let alt = fs::read_to_string(wt1_gd.join("modules/sub/objects/info/alternates")).unwrap();
    assert!(
        alt.contains("modules/sub/objects"),
        "unexpected alternate: {alt}"
    );

    let health = git::probe(&wt1);
    assert!(
        health.probe_ok && health.is_clean(),
        "expected clean health, got {health:?}"
    );

    // Local commit inside worktree submodule increments ahead_commits without touching main_repo.
    fs::write(wt1.join("sub/local.txt"), "work").unwrap();
    run_git(&wt1.join("sub"), &["add", "local.txt"]);
    run_git(&wt1.join("sub"), &["commit", "-m", "local work"]);
    let dirty_health = git::probe(&wt1);
    assert_eq!(dirty_health.ahead_commits, 1);

    provision::demolish_force("git", &main_repo, &wt1).unwrap();
    assert!(!wt1.exists());
}

#[test]
fn provision_fetches_missing_gitlink_into_shared_reference_and_recycles_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let rem_super = root.join("rem_super.git");
    let rem_sub = root.join("rem_sub.git");
    for bare in [&rem_super, &rem_sub] {
        fs::create_dir_all(bare).unwrap();
        run_git(bare, &["init", "--bare", "--initial-branch=main"]);
    }

    let sub_src = root.join("sub_src");
    run_git(
        root,
        &[
            "clone",
            rem_sub.to_str().unwrap(),
            sub_src.to_str().unwrap(),
        ],
    );
    fs::write(sub_src.join("ver.txt"), "v1").unwrap();
    run_git(&sub_src, &["add", "."]);
    run_git(&sub_src, &["commit", "-m", "v1"]);
    run_git(&sub_src, &["push", "origin", "HEAD:main"]);

    let main_repo = root.join("main_repo");
    run_git(
        root,
        &[
            "clone",
            rem_super.to_str().unwrap(),
            main_repo.to_str().unwrap(),
        ],
    );
    run_git(
        &main_repo,
        &["submodule", "add", rem_sub.to_str().unwrap(), "sub"],
    );
    run_git(&main_repo, &["commit", "-m", "pin v1"]);
    run_git(&main_repo, &["push", "origin", "HEAD:main"]);

    let wt = root.join("ws_a").join("repo");
    provision::provision(
        &main_repo,
        &wt,
        "origin/main",
        Duration::from_secs(30),
        false,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(wt.join("sub/ver.txt")).unwrap(), "v1");

    // Advance submodule & superproject remote in a separate clone so main_repo/modules/sub lacks v2!
    fs::write(sub_src.join("ver.txt"), "v2").unwrap();
    run_git(&sub_src, &["add", "."]);
    run_git(&sub_src, &["commit", "-m", "v2"]);
    let sha_v2 = run_git(&sub_src, &["rev-parse", "HEAD"]);
    run_git(&sub_src, &["push", "origin", "HEAD:main"]);

    let pusher = root.join("pusher");
    run_git(
        root,
        &[
            "clone",
            rem_super.to_str().unwrap(),
            pusher.to_str().unwrap(),
        ],
    );
    run_git(
        &pusher,
        &[
            "update-index",
            "--cacheinfo",
            &format!("160000,{sha_v2},sub"),
        ],
    );
    run_git(&pusher, &["commit", "-m", "bump sub to v2"]);
    run_git(&pusher, &["push", "origin", "HEAD:main"]);

    recycle::recycle(&wt, "origin/main", recycle::BaseSource::Remote).unwrap();
    assert_eq!(fs::read_to_string(wt.join("sub/ver.txt")).unwrap(), "v2");
    assert!(git::probe(&wt).is_clean());
    provision::demolish_force("git", &main_repo, &wt).unwrap();
}
