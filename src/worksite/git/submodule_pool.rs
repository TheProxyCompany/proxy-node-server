//! Shared permanent object-reference pool under `<common_dir>` for worktree submodules.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::{git, git_bounded, git_quiet};

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct ReferencePool {
    common_dir: PathBuf,
    permanent: Mutex<HashMap<String, PathBuf>>,
    ephemeral_seeds: HashMap<String, PathBuf>,
}

impl ReferencePool {
    pub(super) fn discover(common_dir: PathBuf) -> Self {
        let (mut permanent, mut ephemeral_seeds) = (HashMap::new(), HashMap::new());
        scan_git_dirs(&common_dir.join("modules"), &mut permanent);
        scan_git_dirs(&common_dir.join("worksite-alternates"), &mut permanent);
        if let Ok(entries) = fs::read_dir(common_dir.join("worktrees")) {
            for entry in entries.flatten() {
                scan_git_dirs(&entry.path().join("modules"), &mut ephemeral_seeds);
            }
        }
        Self {
            common_dir,
            permanent: Mutex::new(permanent),
            ephemeral_seeds,
        }
    }

    pub(super) fn ensure_reference(
        &self,
        norm_url: &str,
        raw_url: &str,
        needed_shas: &[String],
        remaining: Duration,
    ) -> Result<PathBuf, String> {
        let existing = self
            .permanent
            .lock()
            .map_err(|_| "reference pool lock poisoned".to_string())?
            .get(norm_url)
            .cloned();

        let ref_dir = match existing {
            Some(dir) => dir,
            None => self.populate_cache_repo(norm_url, raw_url, remaining)?,
        };
        for sha in needed_shas {
            if !has_commit(&ref_dir, sha) {
                fetch_missing_commit(&ref_dir, raw_url, sha, remaining)?;
            }
        }
        Ok(ref_dir)
    }

    fn populate_cache_repo(
        &self,
        norm_url: &str,
        raw_url: &str,
        remaining: Duration,
    ) -> Result<PathBuf, String> {
        let cache_root = self.common_dir.join("worksite-alternates");
        fs::create_dir_all(&cache_root)
            .map_err(|e| format!("create {}: {e}", cache_root.display()))?;
        let name = cache_dir_name(norm_url);
        let cache_dir = cache_root.join(&name);
        if !is_git_dir(&cache_dir) {
            let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = cache_root.join(format!(".tmp-{}-{seq}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            let tmp_s = tmp.to_string_lossy();
            let seeded = self.ephemeral_seeds.get(norm_url).is_some_and(|seed| {
                let seed_s = seed.to_string_lossy();
                git_bounded(
                    &cache_root,
                    &[
                        "clone",
                        "--quiet",
                        "--bare",
                        "--no-hardlinks",
                        &seed_s,
                        &tmp_s,
                    ],
                    remaining,
                )
                .is_ok()
            });
            if !seeded {
                let _ = fs::remove_dir_all(&tmp);
                git_bounded(
                    &cache_root,
                    &["clone", "--quiet", "--bare", raw_url, &tmp_s],
                    remaining,
                )?;
            }
            git_quiet(
                &tmp,
                &["--git-dir", &tmp_s, "remote", "set-url", "origin", raw_url],
            );
            git_quiet(&tmp, &["--git-dir", &tmp_s, "config", "gc.auto", "0"]);
            git_quiet(
                &tmp,
                &["--git-dir", &tmp_s, "config", "gc.pruneExpire", "never"],
            );
            if let Err(e) = fs::rename(&tmp, &cache_dir) {
                let _ = fs::remove_dir_all(&tmp);
                if !is_git_dir(&cache_dir) {
                    return Err(format!("activate cache {}: {e}", cache_dir.display()));
                }
            }
        }
        self.permanent
            .lock()
            .map_err(|_| "reference pool lock poisoned".to_string())?
            .insert(norm_url.to_string(), cache_dir.clone());
        Ok(cache_dir)
    }
}

fn has_commit(git_dir: &Path, sha: &str) -> bool {
    let gd = git_dir.to_string_lossy();
    git(
        git_dir,
        &[
            "--git-dir",
            &gd,
            "cat-file",
            "-e",
            &format!("{sha}^{{commit}}"),
        ],
    )
    .is_ok()
}

fn fetch_missing_commit(
    git_dir: &Path,
    raw_url: &str,
    sha: &str,
    timeout: Duration,
) -> Result<(), String> {
    let gd = git_dir.to_string_lossy();
    if git_bounded(
        git_dir,
        &[
            "--git-dir",
            &gd,
            "fetch",
            "--quiet",
            "--no-tags",
            raw_url,
            sha,
        ],
        timeout,
    )
    .is_ok()
        && has_commit(git_dir, sha)
    {
        return Ok(());
    }
    git_bounded(
        git_dir,
        &[
            "--git-dir",
            &gd,
            "fetch",
            "--quiet",
            "--no-tags",
            raw_url,
            "+refs/heads/*:refs/remotes/origin/*",
        ],
        timeout,
    )?;
    has_commit(git_dir, sha)
        .then_some(())
        .ok_or_else(|| format!("commit {sha} missing after fetch from {raw_url}"))
}

fn is_git_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir()
}

fn scan_git_dirs(dir: &Path, out: &mut HashMap<String, PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    if is_git_dir(dir) {
        let gd = dir.to_string_lossy();
        if let Ok(url) = git(
            dir,
            &["--git-dir", &gd, "config", "--get", "remote.origin.url"],
        ) && !url.is_empty()
        {
            out.entry(normalize_url(&url))
                .or_insert_with(|| dir.to_path_buf());
        }
        scan_git_dirs(&dir.join("modules"), out);
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
        {
            scan_git_dirs(&e.path(), out);
        }
    }
}

pub(super) fn normalize_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let s = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    if let Some(rest) = s.strip_prefix("git@")
        && let Some((h, p)) = rest.split_once(':')
    {
        return format!("{}/{}", h.to_ascii_lowercase(), p.to_ascii_lowercase());
    }
    for prefix in ["https://", "http://", "ssh://git@", "ssh://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return rest.to_ascii_lowercase();
        }
    }
    s.strip_prefix("file://").unwrap_or(s).to_string()
}

fn cache_dir_name(norm_url: &str) -> String {
    let tail: String = norm_url
        .rsplit('/')
        .next()
        .unwrap_or("repo")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    let digest = Sha256::digest(norm_url.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("{}-{hex}.git", if tail.is_empty() { "repo" } else { &tail })
}
