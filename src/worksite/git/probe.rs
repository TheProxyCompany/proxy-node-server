//! Live health probing and submodule inspection for worksite trees.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{
    PUSH_TIMEOUT, TimedGitOutcome, contains_commit, git, git_bounded, git_output, git_timed,
};

const CHERRY_TIMEOUT: Duration = Duration::from_secs(30);

pub fn submodule_paths(path: &Path) -> Vec<String> {
    read_submodules(path).unwrap_or_default()
}

fn read_submodules(path: &Path) -> Option<Vec<String>> {
    if !path.join(".gitmodules").try_exists().ok()? {
        return Some(Vec::new());
    }
    let output = git_output(
        path,
        &[
            "config",
            "-z",
            "--file",
            ".gitmodules",
            "--get-regexp",
            r"^submodule\..*\.path$",
        ],
    )
    .ok()?;
    match output.status.code()? {
        1 => return Some(Vec::new()),
        0 => (),
        _ => return None,
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .split_terminator('\0')
        .map(|record| {
            let (_, sub) = record.split_once('\n')?;
            (super::safe_relative_file(sub) && sub != "." && !path.join(sub).is_symlink())
                .then(|| sub.to_owned())
        })
        .collect()
}

pub fn submodule_branch(path: &Path, sub: &str) -> String {
    git(
        path,
        &[
            "config",
            "--file",
            ".gitmodules",
            &format!("submodule.{sub}.branch"),
        ],
    )
    .unwrap_or_else(|_| "main".to_string())
}

fn porcelain_count(dir: &Path, submodules: &[String], root: bool) -> Option<i64> {
    let output = git_output(
        dir,
        &["status", "--porcelain=v1", "-z", "--untracked-files=normal"],
    )
    .ok()?;
    if !output.status.success() {
        return None;
    }
    if output.stdout.is_empty() {
        return Some(0);
    }
    let mut records = output.stdout.strip_suffix(&[0])?.split(|b| *b == 0);
    let mut count = 0;
    while let Some(entry) = records.next() {
        if entry.len() < 4 || entry[2] != b' ' {
            return None;
        }
        if entry[..2].iter().any(|b| matches!(b, b'R' | b'C')) {
            records.next().filter(|source| !source.is_empty())?;
            count += 1;
            continue;
        }
        let name = std::str::from_utf8(&entry[3..]).ok()?.trim_end_matches('/');
        if name.is_empty() {
            return None;
        }
        if root && name == ".worktree-env" {
            continue;
        }
        if submodules.iter().any(|sub| sub == name) && dir.join(name).join(".git").exists() {
            if entry[0] != b' ' {
                count += 1;
            }
        } else {
            count += 1;
        }
    }
    Some(count)
}

fn root_ahead(path: &Path) -> Option<i64> {
    let count = |args: &[&str]| git(path, args).ok()?.parse::<i64>().ok();
    if !git(path, &["for-each-ref", "--count=1", "refs/remotes"])
        .ok()?
        .is_empty()
    {
        return count(&["rev-list", "--count", "HEAD", "--not", "--remotes"]);
    }
    let head = git_output(path, &["symbolic-ref", "--quiet", "HEAD"]).ok()?;
    match head.status.code()? {
        1 => return count(&["rev-list", "--count", "HEAD", "--not", "--branches"]),
        0 => (),
        _ => return None,
    }
    let current = std::str::from_utf8(&head.stdout).ok()?.trim_end();
    let branches = git(path, &["for-each-ref", "--format=%(refname)", "refs/heads"]).ok()?;
    if !branches.lines().any(|name| name == current) {
        return None;
    }
    if branches.lines().any(|name| name != current) {
        // --branches patterns are relative to refs/heads/.
        let branch = current.strip_prefix("refs/heads/")?;
        return count(&[
            "rev-list",
            "--count",
            "HEAD",
            "--not",
            &format!("--exclude={branch}"),
            "--branches",
        ]);
    }
    let primary = super::list_worktrees(path).ok()?.into_iter().next()?;
    if primary.path == path {
        return Some(0);
    }
    if primary.head.is_empty() {
        return None;
    }
    count(&["rev-list", "--count", &format!("{}..HEAD", primary.head)])
}

fn ahead_count(dir: &Path, branch: &str) -> Option<i64> {
    let base = format!("origin/{branch}");
    let range = format!("{base}..HEAD");
    let by_sha: i64 = git(dir, &["rev-list", "--count", &range])
        .ok()?
        .parse()
        .ok()?;
    if by_sha == 0 {
        return Some(0);
    }
    let merges: i64 = git(dir, &["rev-list", "--count", "--min-parents=2", &range])
        .ok()?
        .parse()
        .ok()?;
    let cherry = git_bounded(dir, &["cherry", &base, "HEAD"], CHERRY_TIMEOUT).ok()?;
    let unlanded = cherry.lines().filter(|line| line.starts_with('+')).count() as i64;
    Some(unlanded + merges)
}

fn root_head_is_on_origin_default(path: &Path) -> bool {
    let Some(head) = head_sha(path) else {
        return false;
    };
    contains_commit(path, "origin/main", &head) == Some(true)
        || contains_commit(path, "origin/HEAD", &head) == Some(true)
}

fn submodule_matches_gitlink(parent_dir: &Path, sub_rel: &str, sub_dir: &Path) -> bool {
    let Ok(recorded) = git(
        parent_dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("HEAD:{sub_rel}"),
        ],
    ) else {
        return false;
    };
    let Some(actual) = head_sha(sub_dir) else {
        return false;
    };
    !recorded.is_empty() && recorded == actual
}

pub fn refresh_upstreams(path: &Path) {
    let root_on_origin = root_head_is_on_origin_default(path);
    for sub in submodule_paths(path) {
        let sub_dir = path.join(&sub);
        if !sub_dir.join(".git").exists() {
            continue;
        }
        if root_on_origin && submodule_matches_gitlink(path, &sub, &sub_dir) {
            continue;
        }
        let branch = submodule_branch(path, &sub);
        let holds_work = git(
            &sub_dir,
            &["rev-list", "--count", &format!("origin/{branch}..HEAD")],
        )
        .ok()
        .and_then(|count| count.parse::<i64>().ok())
        .is_none_or(|count| count > 0);
        if !holds_work {
            continue;
        }
        match git_timed(
            &sub_dir,
            &["fetch", "--no-tags", "origin", &branch],
            PUSH_TIMEOUT,
            true,
        ) {
            TimedGitOutcome::Success => {}
            TimedGitOutcome::Failed(error) => {
                tracing::debug!(sub = %sub_dir.display(), %error, "upstream refresh: fetch failed");
            }
            TimedGitOutcome::TimedOut => {
                tracing::warn!(sub = %sub_dir.display(), "upstream refresh: fetch timed out");
            }
        }
    }
}

fn operation_in(dir: &Path) -> Result<Option<&'static str>, String> {
    let git_dir = PathBuf::from(git(dir, &["rev-parse", "--absolute-git-dir"])?);
    for (marker, operation) in [
        ("rebase-merge", "rebase"),
        ("rebase-apply", "rebase"),
        ("MERGE_HEAD", "merge"),
        ("CHERRY_PICK_HEAD", "cherry-pick"),
        ("REVERT_HEAD", "revert"),
        ("BISECT_LOG", "bisect"),
        ("sequencer", "sequencer"),
    ] {
        if git_dir
            .join(marker)
            .try_exists()
            .map_err(|e| e.to_string())?
        {
            return Ok(Some(operation));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Default)]
pub struct SiteHealth {
    pub dirty_files: i64,
    pub ahead_commits: i64,
    pub operation_in_progress: Option<String>,
    pub per_submodule: BTreeMap<String, (i64, i64)>,
    pub root_dirty_files: i64,
    pub branch: Option<String>,
    pub head_subject: Option<String>,
    pub probe_ok: bool,
}

impl SiteHealth {
    pub fn is_clean(&self) -> bool {
        self.probe_ok
            && self.dirty_files == 0
            && self.ahead_commits == 0
            && self.operation_in_progress.is_none()
    }

    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = self
            .per_submodule
            .iter()
            .filter(|(_, (dirty, ahead))| *dirty > 0 || *ahead > 0)
            .map(|(sub, (dirty, ahead))| {
                let mut part = sub.clone();
                if *ahead > 0 {
                    part.push_str(&format!(" +{ahead}"));
                }
                if *dirty > 0 {
                    part.push_str(&format!(" ~{dirty}"));
                }
                part
            })
            .collect();
        if self.root_dirty_files > 0 {
            parts.push(format!("root ~{}", self.root_dirty_files));
        }
        parts.join(", ")
    }
}

pub fn probe_kind(root_kind: &str, project_root: &str, path: &Path) -> SiteHealth {
    if root_kind == "git" {
        return probe(path);
    }
    let mut health = SiteHealth::default();
    let mut source = None;
    if root_kind == "folder" {
        let registered = Path::new(project_root);
        if !registered.is_dir() {
            return health;
        }
        source = Some(registered);
    }
    let Some(changes) = super::super::draft::change_count(path, source) else {
        return health;
    };
    health.probe_ok = true;
    health.dirty_files = changes;
    health.root_dirty_files = changes;
    health
}

pub fn probe(path: &Path) -> SiteHealth {
    let mut health = SiteHealth::default();
    if !path.join(".git").exists() {
        return health;
    }
    health.probe_ok = true;
    let Some(submodules) = read_submodules(path) else {
        return SiteHealth::default();
    };
    match porcelain_count(path, &submodules, true) {
        Some(count) => health.root_dirty_files = count,
        None => health.probe_ok = false,
    }
    health.dirty_files = health.root_dirty_files;
    match root_ahead(path) {
        Some(count) => health.ahead_commits = count,
        None => health.probe_ok = false,
    }
    health.branch = branch(path);
    health.head_subject = head_subject(path);
    match operation_in(path) {
        Ok(Some(op)) => health.operation_in_progress = Some(format!("{op} (root)")),
        Ok(None) => (),
        Err(_) => health.probe_ok = false,
    }
    // An unfinished operation need not change the parent gitlink.
    // A submodule checked out at the exact gitlink recorded by an upstream
    // origin default-branch root commit is upstream state, not local work,
    // even if that pinned commit is not an ancestor of the submodule's
    // origin/<branch>.
    let root_on_origin = root_head_is_on_origin_default(path);
    let mut pending: Vec<_> = submodules
        .into_iter()
        .map(|sub| (path.to_path_buf(), sub.clone(), sub, true, root_on_origin))
        .collect();
    while let Some((parent_dir, rel_sub, sub, direct, parent_pinned)) = pending.pop() {
        let sub_dir = path.join(&sub);
        if !sub_dir.join(".git").exists() {
            continue;
        }
        let Some(children) = read_submodules(&sub_dir) else {
            health.probe_ok = false;
            continue;
        };
        let dirty = porcelain_count(&sub_dir, &children, false);
        let pinned_by_upstream =
            parent_pinned && submodule_matches_gitlink(&parent_dir, &rel_sub, &sub_dir);
        pending.extend(children.into_iter().map(|child| {
            (
                sub_dir.clone(),
                child.clone(),
                format!("{sub}/{child}"),
                false,
                pinned_by_upstream,
            )
        }));
        let ahead = if pinned_by_upstream {
            Some(0)
        } else if direct {
            ahead_count(&sub_dir, &submodule_branch(path, &sub))
        } else {
            root_ahead(&sub_dir)
        };
        let (Some(dirty), Some(ahead), Ok(operation)) = (dirty, ahead, operation_in(&sub_dir))
        else {
            health.probe_ok = false;
            continue;
        };
        health.dirty_files += dirty;
        health.ahead_commits += ahead;
        if let Some(op) = operation {
            health
                .operation_in_progress
                .get_or_insert_with(|| format!("{op} ({sub})"));
        }
        if dirty > 0 || ahead > 0 {
            health.per_submodule.insert(sub, (dirty, ahead));
        }
    }
    health
}

pub fn head_sha(path: &Path) -> Option<String> {
    git(path, &["rev-parse", "HEAD"]).ok()
}

pub fn branch(path: &Path) -> Option<String> {
    git(path, &["symbolic-ref", "--quiet", "--short", "HEAD"])
        .ok()
        .filter(|branch| !branch.is_empty())
}

pub fn head_subject(path: &Path) -> Option<String> {
    git(path, &["log", "-1", "--format=%s"])
        .ok()
        .filter(|subject| !subject.is_empty())
}

#[cfg(test)]
mod tests {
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
}
