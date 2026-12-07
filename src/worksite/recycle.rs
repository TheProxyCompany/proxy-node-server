//! Recycle a clean drained site back to `ready` - the same routine serves
//! post-release recycling and the freshness refresh of a stale ready site.
//! Clean worktree refresh: fetch, re-detach the root to the base ref, init
//! submodules the new base added (leading `-` in `submodule status`), then
//! reconcile submodule checkouts to the recorded pointers. Clean sites only -
//! the caller verifies; this re-verifies and refuses rather than stash.

use std::path::Path;
use std::time::Instant;

use super::git;

#[derive(Debug)]
pub struct RecycleOutcome {
    pub head_sha: Option<String>,
    pub recycle_ms: i64,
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
