//! Local object-alternate submodule seeding for linked git worktrees.
//!
//! `submodule.alternateLocation = superproject` computes submodule alternates
//! relative to `<commondir>/objects/info/alternates`, which does not exist in a
//! `git worktree add` checkout. For linked worktrees (`git_dir != common_dir`),
//! we seed `<wt_gitdir>/modules/` via `git clone --shared --no-checkout` from
//! `ReferencePool` and detach at each recorded gitlink.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::submodule_pool::{ReferencePool, normalize_url};
use super::{git, git_bounded, git_output, git_quiet, safe_relative_file};

const PARALLEL_SUBMODULE_JOBS: usize = 8;

struct SubmoduleSpec {
    name: String,
    path: String,
    url: String,
    norm_url: String,
    branch: String,
    pinned_sha: String,
}

pub(super) fn try_seed_worktree_submodules(
    repo: &Path,
    timeout: Duration,
    force: bool,
    only_path: Option<&str>,
) -> Result<bool, String> {
    let deadline = Instant::now() + timeout;
    let dirs = git(
        repo,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
        ],
    )?;
    let mut lines = dirs.lines();
    let (Some(git_dir), Some(common_dir)) = (lines.next(), lines.next()) else {
        return Ok(false);
    };
    let (git_dir, common_dir) = (
        PathBuf::from(git_dir.trim()),
        PathBuf::from(common_dir.trim()),
    );
    if git_dir == common_dir {
        return Ok(false);
    }
    let pool = ReferencePool::discover(common_dir);
    seed_level(repo, &git_dir, &pool, deadline, force, only_path)?;
    Ok(true)
}

fn seed_level(
    worktree_dir: &Path,
    module_git_root: &Path,
    pool: &ReferencePool,
    deadline: Instant,
    force: bool,
    only_path: Option<&str>,
) -> Result<(), String> {
    if !worktree_dir.join(".gitmodules").is_file() {
        return Ok(());
    }
    let specs = parse_level_specs(worktree_dir, only_path)?;
    if specs.is_empty() {
        return Ok(());
    }

    let mut by_url: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for spec in &specs {
        let entry = by_url
            .entry(spec.norm_url.clone())
            .or_insert_with(|| (spec.url.clone(), Vec::new()));
        if !entry.1.contains(&spec.pinned_sha) {
            entry.1.push(spec.pinned_sha.clone());
        }
    }
    let unique_urls: Vec<_> = by_url.into_iter().collect();
    let ref_map: Mutex<HashMap<String, PathBuf>> = Mutex::new(HashMap::new());
    run_parallel(&unique_urls, |(norm_url, (raw_url, shas))| {
        let dir = pool.ensure_reference(norm_url, raw_url, shas, remaining_budget(deadline)?)?;
        ref_map
            .lock()
            .map_err(|_| "ref_map poisoned".to_string())?
            .insert(norm_url.clone(), dir);
        Ok(())
    })?;
    let refs = ref_map
        .into_inner()
        .map_err(|_| "ref_map poisoned".to_string())?;

    run_parallel(&specs, |spec| {
        let ref_dir = refs
            .get(&spec.norm_url)
            .ok_or_else(|| format!("missing ref {}", spec.name))?;
        materialize_one(
            worktree_dir,
            module_git_root,
            spec,
            ref_dir,
            remaining_budget(deadline)?,
            force,
        )
    })?;

    for spec in &specs {
        git(
            worktree_dir,
            &["config", &format!("submodule.{}.active", spec.name), "true"],
        )?;
        git(
            worktree_dir,
            &["config", &format!("submodule.{}.url", spec.name), &spec.url],
        )?;
    }
    for spec in &specs {
        let sub_wt = worktree_dir.join(&spec.path);
        if sub_wt.join(".gitmodules").is_file() {
            let sub_gd = module_git_root.join("modules").join(&spec.name);
            seed_level(&sub_wt, &sub_gd, pool, deadline, force, None)?;
        }
    }
    Ok(())
}

fn materialize_one(
    worktree_dir: &Path,
    module_git_root: &Path,
    spec: &SubmoduleSpec,
    ref_dir: &Path,
    timeout: Duration,
    force: bool,
) -> Result<(), String> {
    let sub_wt = worktree_dir.join(&spec.path);
    let dst_mod = module_git_root.join("modules").join(&spec.name);
    if !(dst_mod.join("HEAD").is_file() && sub_wt.join(".git").exists()) {
        if dst_mod.exists() || sub_wt.join(".git").exists() {
            return Err(format!(
                "incomplete submodule {}, use git update",
                spec.path
            ));
        }
        if let Some(p) = dst_mod.parent() {
            fs::create_dir_all(p).map_err(|e| format!("create {}: {e}", p.display()))?;
        }
        if let Some(p) = sub_wt.parent() {
            fs::create_dir_all(p).map_err(|e| format!("create {}: {e}", p.display()))?;
        }
        let (dst_s, ref_s, wt_s) = (
            dst_mod.to_string_lossy(),
            ref_dir.to_string_lossy(),
            sub_wt.to_string_lossy(),
        );
        git_bounded(
            worktree_dir,
            &[
                "clone",
                "--quiet",
                "--shared",
                "--no-checkout",
                "--separate-git-dir",
                &dst_s,
                &ref_s,
                &wt_s,
            ],
            timeout,
        )?;
    } else {
        ensure_alternate_line(&dst_mod, &ref_dir.join("objects"))?;
    }

    let dst_gd = dst_mod.to_string_lossy();
    git(
        worktree_dir,
        &[
            "--git-dir",
            &dst_gd,
            "remote",
            "set-url",
            "origin",
            &spec.url,
        ],
    )?;
    let mut args = vec!["checkout", "--quiet", "--detach"];
    if force {
        args.push("--force");
    }
    args.push(&spec.pinned_sha);
    git_bounded(&sub_wt, &args, timeout)?;
    sync_remote_tracking_ref(&dst_mod, ref_dir, &spec.branch, &spec.pinned_sha);
    Ok(())
}

fn ensure_alternate_line(dst_mod: &Path, ref_objects: &Path) -> Result<(), String> {
    let info_dir = dst_mod.join("objects").join("info");
    fs::create_dir_all(&info_dir).map_err(|e| format!("create {}: {e}", info_dir.display()))?;
    let alt_file = info_dir.join("alternates");
    let target = ref_objects.to_string_lossy();
    let existing = fs::read_to_string(&alt_file).unwrap_or_default();
    if !existing.lines().any(|line| line.trim() == target) {
        let sep = if existing.is_empty() || existing.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        fs::write(&alt_file, format!("{existing}{sep}{target}\n"))
            .map_err(|e| format!("write {}: {e}", alt_file.display()))?;
    }
    Ok(())
}

fn sync_remote_tracking_ref(dst_mod: &Path, ref_dir: &Path, branch: &str, pinned_sha: &str) {
    let tracking = format!("refs/remotes/origin/{branch}");
    let (ref_gd, dst_gd) = (ref_dir.to_string_lossy(), dst_mod.to_string_lossy());
    if let Ok(sha) = git(
        ref_dir,
        &["--git-dir", &ref_gd, "rev-parse", "--verify", &tracking],
    ) && !sha.is_empty()
    {
        git_quiet(
            dst_mod,
            &["--git-dir", &dst_gd, "update-ref", &tracking, &sha],
        );
    }
    let advance = match git(
        dst_mod,
        &["--git-dir", &dst_gd, "rev-parse", "--verify", &tracking],
    ) {
        Err(_) => true,
        Ok(cur) if cur == pinned_sha => false,
        Ok(cur) => git_output(
            dst_mod,
            &[
                "--git-dir",
                &dst_gd,
                "merge-base",
                "--is-ancestor",
                &cur,
                pinned_sha,
            ],
        )
        .is_ok_and(|out| out.status.code() == Some(0)),
    };
    if advance {
        git_quiet(
            dst_mod,
            &["--git-dir", &dst_gd, "update-ref", &tracking, pinned_sha],
        );
    }
}

fn parse_level_specs(
    worktree_dir: &Path,
    only_path: Option<&str>,
) -> Result<Vec<SubmoduleSpec>, String> {
    let out = git_output(
        worktree_dir,
        &["config", "-z", "--file", ".gitmodules", "--list"],
    )?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|e| e.to_string())?;
    let (mut paths, mut urls, mut branches) = (BTreeMap::new(), HashMap::new(), HashMap::new());
    for rec in text.split_terminator('\0') {
        let Some((key, val)) = rec.split_once('\n') else {
            continue;
        };
        let Some(rest) = key.strip_prefix("submodule.") else {
            continue;
        };
        if let Some(n) = rest.strip_suffix(".path") {
            paths.insert(n.to_string(), val.trim().to_string());
        } else if let Some(n) = rest.strip_suffix(".url") {
            urls.insert(n.to_string(), val.trim().to_string());
        } else if let Some(n) = rest.strip_suffix(".branch") {
            branches.insert(n.to_string(), val.trim().to_string());
        }
    }

    let mut candidates = Vec::new();
    for (name, sub_path) in paths {
        if only_path.is_some_and(|f| f != sub_path) {
            continue;
        }
        if !safe_relative_file(&name)
            || !safe_relative_file(&sub_path)
            || worktree_dir.join(&sub_path).is_symlink()
        {
            return Err(format!("unsafe submodule {name} -> {sub_path}"));
        }
        let Some(url) = urls.get(&name).cloned().filter(|u| !u.is_empty()) else {
            continue;
        };
        if url.starts_with("./") || url.starts_with("../") {
            return Err(format!("relative submodule url {url}"));
        }
        let branch = branches
            .get(&name)
            .cloned()
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "main".to_string());
        candidates.push((name, sub_path, url, branch));
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let mut ls_args = vec!["ls-tree", "-z", "HEAD", "--"];
    ls_args.extend(candidates.iter().map(|(_, p, _, _)| p.as_str()));
    let tree = git_output(worktree_dir, &ls_args)?;
    if !tree.status.success() {
        return Err("git ls-tree HEAD failed".to_string());
    }
    let tree_str = std::str::from_utf8(&tree.stdout).map_err(|e| e.to_string())?;
    let mut gitlinks = HashMap::new();
    for entry in tree_str.split_terminator('\0') {
        if let Some((meta, p)) = entry.split_once('\t') {
            let mut it = meta.split_whitespace();
            if let (Some("160000"), Some("commit"), Some(sha)) = (it.next(), it.next(), it.next()) {
                gitlinks.insert(p, sha);
            }
        }
    }

    Ok(candidates
        .into_iter()
        .filter_map(|(name, path, url, branch)| {
            let &sha = gitlinks.get(path.as_str())?;
            Some(SubmoduleSpec {
                norm_url: normalize_url(&url),
                name,
                path,
                url,
                branch,
                pinned_sha: sha.to_string(),
            })
        })
        .collect())
}

fn run_parallel<T: Sync, F: Fn(&T) -> Result<(), String> + Sync>(
    items: &[T],
    worker: F,
) -> Result<(), String> {
    if items.is_empty() {
        return Ok(());
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..items.len().min(PARALLEL_SUBMODULE_JOBS) {
            scope.spawn(|| {
                while first_err.lock().is_ok_and(|g| g.is_none()) {
                    let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(item) = items.get(idx) else { return };
                    if let Err(e) = worker(item)
                        && let Ok(mut g) = first_err.lock()
                        && g.is_none()
                    {
                        *g = Some(e);
                        return;
                    }
                }
            });
        }
    });
    first_err.into_inner().ok().flatten().map_or(Ok(()), Err)
}

fn remaining_budget(deadline: Instant) -> Result<Duration, String> {
    let rem = deadline.saturating_duration_since(Instant::now());
    (!rem.is_zero())
        .then_some(rem)
        .ok_or_else(|| "submodule seed timed out".to_string())
}

#[test]
fn forced_seed_preserves_an_incomplete_module_store_and_worktree() {
    let sandbox = tempfile::tempdir().unwrap();
    let root = sandbox.path();
    let store = root.join("modules/child");
    let checkout = root.join("child");
    fs::create_dir_all(&store).unwrap();
    fs::create_dir(&checkout).unwrap();
    fs::write(store.join("HEAD"), "ref: refs/heads/local\n").unwrap();
    fs::write(checkout.join("local"), "draft").unwrap();
    let spec = SubmoduleSpec {
        name: "child".into(),
        path: "child".into(),
        url: String::new(),
        norm_url: String::new(),
        branch: "main".into(),
        pinned_sha: String::new(),
    };
    let result = materialize_one(root, root, &spec, root, Duration::from_secs(1), true);
    assert!(result.is_err());
    assert_eq!(fs::read_to_string(checkout.join("local")).unwrap(), "draft");
    assert_eq!(
        fs::read_to_string(store.join("HEAD")).unwrap(),
        "ref: refs/heads/local\n"
    );
}
