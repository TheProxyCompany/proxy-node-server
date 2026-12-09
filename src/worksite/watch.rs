//! Copy-up watch over one leased draft site.
//!
//! The seat writes into its canvas; this turns each of those writes into the
//! capture that makes the apply safe - the source's version of the path, kept
//! before the draft stands in front of it. It watches the canvas recursively
//! and the site directory itself for the deleted list, and does nothing else:
//! [`draft::capture_base`] is idempotent and skips a path it already has, so
//! a storm of events costs one `lstat` each.
//!
//! The watch is what a folder site runs on. An apply never captures for
//! itself - a copy of the folder taken while delivering proves nothing about
//! what the seat worked from - so a path this never caught reaches the apply
//! as `unverified` and is refused until a draft view captures it. A site
//! whose watch failed to start still works, it just leans on that reading;
//! why it failed is logged rather than swallowed, because the difference is
//! invisible from the outside.
//!
//! This does not reuse `file_watch`: that module is one process-wide watcher
//! over the data root, keyed on party/loadout/agent import targets with a
//! content-hash registry and a debounce. A draft watch is per-site, starts
//! and stops with a lease, imports nothing, and must capture immediately
//! rather than after a quiet period.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use super::draft;

/// How long the worker waits on the stream before re-checking whether the
/// watch it serves is still alive.
const WORKER_TICK: Duration = Duration::from_millis(500);

/// A live watch. Dropping it stops the FSEvents stream and the worker thread
/// that stream feeds - the worker leaves on its own next tick rather than
/// trusting the stream to close its end of the channel.
pub struct DraftWatch {
    _watcher: RecommendedWatcher,
    stopped: Arc<AtomicBool>,
}

impl Drop for DraftWatch {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}

impl DraftWatch {
    /// Start watching one site's canvas. The error says what stopped it: the
    /// site keeps working either way, but its captures then wait for someone
    /// to read the draft.
    pub fn start(site: &Path, source: &Path) -> Result<DraftWatch, String> {
        // FSEvents reports symlink-resolved paths (`/var/...` becomes
        // `/private/var/...`); resolve the site the same way or every event
        // fails the prefix test and nothing is ever captured.
        let site = site
            .canonicalize()
            .map_err(|error| format!("resolve {}: {error}", site.display()))?;
        if !draft::draft_dir(&site).is_dir() {
            return Err(format!(
                "no canvas at {}",
                draft::draft_dir(&site).display()
            ));
        }
        if !source.is_dir() {
            return Err(format!("no folder at {}", source.display()));
        }
        let source = source.to_path_buf();

        let (tx, rx) = mpsc::channel::<PathBuf>();
        let stopped = Arc::new(AtomicBool::new(false));
        let worker_site = site.clone();
        let worker_source = source.clone();
        let worker_stopped = Arc::clone(&stopped);
        std::thread::spawn(move || {
            let canvas = draft::draft_dir(&worker_site);
            let deleted = draft::deleted_list(&worker_site);
            loop {
                let path = match rx.recv_timeout(WORKER_TICK) {
                    Ok(path) => path,
                    Err(RecvTimeoutError::Disconnected) => return,
                    Err(RecvTimeoutError::Timeout) => {
                        if worker_stopped.load(Ordering::Relaxed) {
                            return;
                        }
                        continue;
                    }
                };
                if let Ok(relative) = path.strip_prefix(&canvas) {
                    let relative = relative.to_string_lossy().to_string();
                    if !relative.is_empty() {
                        draft::capture_base(&worker_site, &worker_source, &relative);
                    }
                } else if path == deleted {
                    draft::capture_deletions(&worker_site, &worker_source);
                }
            }
        });

        let mut watcher = RecommendedWatcher::new(
            move |result: notify::Result<Event>| {
                let Ok(event) = result else { return };
                if matches!(event.kind, EventKind::Access(_)) {
                    return;
                }
                for path in event.paths {
                    let _ = tx.send(path);
                }
            },
            Config::default(),
        )
        .map_err(|error| format!("start a watcher: {error}"))?;
        watcher
            .watch(&draft::draft_dir(&site), RecursiveMode::Recursive)
            .map_err(|error| format!("watch the canvas: {error}"))?;
        // The deleted list lives beside the canvas, not in it. Non-recursive
        // keeps the engine's own capture writes under `.base/` out of the
        // stream.
        watcher
            .watch(&site, RecursiveMode::NonRecursive)
            .map_err(|error| format!("watch the site: {error}"))?;
        Ok(DraftWatch {
            _watcher: watcher,
            stopped,
        })
    }
}
