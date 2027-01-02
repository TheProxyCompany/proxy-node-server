#![allow(unused_imports)]
use super::*;

/// A direct import about to run against a freshly written party folder
/// (editor save, session save, registry sync). Capture before calling
/// [`standing::import_party_folder`], `commit()` once it succeeds: the
/// watcher's debounced flush for those same writes then hash-matches and
/// no-ops instead of running the import -- and firing its events -- a second
/// time. The hash is taken before the import so a concurrent edit can only
/// leave the cache stale (one extra import later), never fresher than the
/// database (a missed one).
pub struct DirectImport {
    key: PathBuf,
    hash: Option<u64>,
}

impl DirectImport {
    pub fn party(folder: &Path) -> Self {
        Self {
            key: folder
                .canonicalize()
                .unwrap_or_else(|_| folder.to_path_buf()),
            hash: match party_hash(folder) {
                TargetHash::Ready(hash) => Some(hash),
                TargetHash::NotReady | TargetHash::Missing => None,
            },
        }
    }

    pub fn agent_identity(data_root: &Path, agent_id: &str, kind: IdentityDocumentKind) -> Self {
        let root = data_root
            .canonicalize()
            .unwrap_or_else(|_| data_root.to_path_buf());
        let folder = root.join("agents").join(agent_id);
        Self {
            key: folder.join(kind.filename()),
            hash: match agent_identity_hash(&folder, kind) {
                TargetHash::Ready(hash) => Some(hash),
                TargetHash::NotReady | TargetHash::Missing => None,
            },
        }
    }

    pub fn loadout_bytes(data_root: &Path, relative: PathBuf, bytes: &[u8], mode: u32) -> Self {
        let root_canon = data_root
            .canonicalize()
            .unwrap_or_else(|_| data_root.to_path_buf());
        let mut hash = DefaultHasher::new();
        bytes.hash(&mut hash);
        #[cfg(unix)]
        ((mode & 0o644).max(0o600)).hash(&mut hash);
        Self {
            key: root_canon.join(relative),
            hash: Some(hash.finish()),
        }
    }

    pub fn commit(self) {
        if let Some(hash) = self.hash {
            record_hash(self.key, hash);
        }
    }
}

// MARK: debounce

/// Per-target debounce: each event pushes the target's deadline out by the
/// quiet period, capped so a sustained storm still flushes.
pub(crate) struct Debouncer {
    pending: HashMap<SyncTarget, PendingTarget>,
    quiet: Duration,
    cap: Duration,
}

pub(crate) struct PendingTarget {
    deadline: Instant,
    cap: Instant,
}

impl Debouncer {
    pub(crate) fn new(quiet: Duration, cap: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            quiet,
            cap,
        }
    }

    pub(crate) fn note(&mut self, target: SyncTarget, now: Instant) {
        let quiet = self.quiet;
        let cap = self.cap;
        self.pending
            .entry(target)
            .and_modify(|pending| pending.deadline = (now + quiet).min(pending.cap))
            .or_insert_with(|| PendingTarget {
                deadline: now + quiet,
                cap: now + cap,
            });
    }

    /// Queue a target at an explicit deadline (retry backoff). An existing
    /// sooner deadline wins, and a later filesystem event can still pull the
    /// flush earlier through `note`.
    pub(crate) fn schedule(&mut self, target: SyncTarget, deadline: Instant) {
        let cap = deadline + self.cap;
        self.pending
            .entry(target)
            .and_modify(|pending| pending.deadline = pending.deadline.min(deadline))
            .or_insert(PendingTarget { deadline, cap });
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|pending| pending.deadline).min()
    }

    pub(crate) fn drain_due(&mut self, now: Instant) -> Vec<SyncTarget> {
        let mut due: Vec<SyncTarget> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(target, _)| target.clone())
            .collect();
        due.sort_by_key(|target| format!("{target:?}"));
        for target in &due {
            self.pending.remove(target);
        }
        due
    }
}

pub use super::sink_core::{
    ImportSink, ImportStatus, SyncOutcome, is_transient_sqlite_error, sync_target,
};

// MARK: watcher

/// Timing knobs for the watch loop; tests shrink them.
pub(crate) struct Tuning {
    pub(crate) quiet: Duration,
    pub(crate) cap: Duration,
    pub(crate) retry: Vec<Duration>,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            quiet: DEBOUNCE,
            cap: STORM_CAP,
            retry: RETRY_BACKOFF.to_vec(),
        }
    }
}

/// Watches the data root's definition folders and keeps proxy.db in sync.
pub struct DataRootWatcher {
    shutdown: Arc<Notify>,
    done: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    handle: tokio::task::JoinHandle<()>,
    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    ready: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl DataRootWatcher {
    /// Start watching. `boot_scan` is the startup import task: the watcher
    /// attaches immediately (events buffer) but dispatches no import until
    /// it finishes, so boot and watcher never import a folder concurrently.
    pub fn start_with_sink(
        runtime: &tokio::runtime::Runtime,
        sink: Arc<dyn ImportSink>,
        data_root: PathBuf,
        boot_scan: Option<tokio::task::JoinHandle<()>>,
    ) -> Self {
        let shutdown = Arc::new(Notify::new());
        let loop_shutdown = Arc::clone(&shutdown);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        #[cfg(any(test, feature = "test-support"))]
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        #[cfg(not(any(test, feature = "test-support")))]
        let ready_tx = None;
        #[cfg(any(test, feature = "test-support"))]
        let ready_tx = Some(ready_tx);
        let handle = runtime.spawn(async move {
            run(
                data_root,
                sink,
                Tuning::default(),
                loop_shutdown,
                boot_scan,
                ready_tx,
            )
            .await;
            let _ = done_tx.send(());
        });
        Self {
            shutdown,
            done: Mutex::new(Some(done_rx)),
            handle,
            #[cfg(any(test, feature = "test-support"))]
            ready: Mutex::new(Some(ready_rx)),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn wait_until_ready(&self) {
        let ready = self
            .ready
            .lock()
            .expect("lock watcher readiness")
            .take()
            .expect("readiness receiver is available once");
        ready
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher did not attach");
    }

    /// Signal the watch loop and wait for it to drain: an import already
    /// running on the blocking pool finishes before this returns, so
    /// shutdown never closes the graph session underneath it. An import
    /// that outlives [`STOP_GRACE`] is detached as a last resort.
    pub fn stop(&self) {
        self.request_stop();
        let receiver = self.done.lock().ok().and_then(|mut slot| slot.take());
        if let Some(receiver) = receiver
            && receiver.recv_timeout(STOP_GRACE).is_err()
        {
            tracing::warn!("Live file sync did not stop within {STOP_GRACE:?}; detaching its task");
            self.handle.abort();
        }
    }

    /// Signal shutdown without waiting for an in-flight import. Application
    /// termination uses this path so AppKit never waits on filesystem or
    /// SQLite work; normal service restarts can still call [`Self::stop`] when
    /// they need the stronger drained guarantee.
    pub fn request_stop(&self) {
        self.shutdown.notify_one();
    }
}

pub(crate) async fn run(
    data_root: PathBuf,
    sink: Arc<dyn ImportSink>,
    tuning: Tuning,
    shutdown: Arc<Notify>,
    boot_gate: Option<tokio::task::JoinHandle<()>>,
    ready: Option<std::sync::mpsc::Sender<()>>,
) {
    #[cfg(test)]
    let watch_started = Instant::now();
    #[cfg(test)]
    trace_watch_startup(&data_root, watch_started, "dirs_begin");
    let dirs = [
        data_root.join("parties"),
        data_root.join("agents"),
        data_root.join("skillsets"),
        data_root.join("widgets"),
        data_root.join("pages"),
    ];
    let mut watch_dirs = Vec::with_capacity(dirs.len());
    for dir in &dirs {
        match fs::create_dir_all(dir) {
            Ok(()) => watch_dirs.push(dir.canonicalize().unwrap_or_else(|_| dir.clone())),
            Err(error) => {
                tracing::warn!(
                    dir = %dir.display(),
                    %error,
                    "Cannot create synced folder; skipping watch for this folder"
                );
            }
        }
    }
    if watch_dirs.is_empty() {
        return;
    }
    #[cfg(test)]
    trace_watch_startup(&data_root, watch_started, "dirs_ready");
    // FSEvents reports symlink-resolved paths (`/var/...` -> `/private/var/...`);
    // classify against the resolved root so the prefix strip matches.
    let data_root = data_root.canonicalize().unwrap_or(data_root);
    #[cfg(test)]
    trace_watch_startup(&data_root, watch_started, "canonicalized");

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
    #[cfg(test)]
    let watch_trace_root = data_root.clone();
    let watcher = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        trace_watch_startup(&watch_trace_root, watch_started, "blocking_enter");
        let mut watcher = match RecommendedWatcher::new(
            move |result: notify::Result<Event>| {
                if let Ok(event) = result {
                    let _ = tx.send(event);
                }
            },
            Config::default(),
        ) {
            Ok(watcher) => watcher,
            Err(error) => {
                tracing::warn!(%error, "Cannot create file watcher; live file sync disabled");
                return None;
            }
        };
        #[cfg(test)]
        trace_watch_startup(&watch_trace_root, watch_started, "watcher_created");
        let mut watched_any = false;
        for dir in &watch_dirs {
            if let Err(error) = watcher.watch(dir, RecursiveMode::Recursive) {
                tracing::warn!(dir = %dir.display(), %error, "Cannot watch folder; skipping folder");
                continue;
            }
            watched_any = true;
            #[cfg(test)]
            trace_watch_startup(dir, watch_started, "attached");
        }
        watched_any.then_some(watcher)
    })
    .await;
    #[cfg(test)]
    trace_watch_startup(&data_root, watch_started, "blocking_joined");
    let _watcher = match watcher {
        Ok(Some(watcher)) => watcher,
        _ => return,
    };
    if let Some(ready) = ready {
        let _ = ready.send(());
        #[cfg(test)]
        trace_watch_startup(&data_root, watch_started, "ready_sent");
    }

    if let Some(boot_scan) = boot_gate {
        // The watcher is attached (events buffer in the channel), but no
        // import dispatches until the boot scan is done with these folders.
        tokio::select! {
            _ = boot_scan => {}
            _ = shutdown.notified() => return,
        }
    }
    tracing::info!(root = %data_root.display(), "Live file sync watching parties/, agents/, skillsets/, widgets/, pages/");

    let mut debouncer = Debouncer::new(tuning.quiet, tuning.cap);
    let mut retries: HashMap<SyncTarget, usize> = HashMap::new();
    loop {
        let deadline = debouncer.next_deadline();
        tokio::select! {
            _ = shutdown.notified() => break,
            maybe_event = rx.recv() => {
                let Some(event) = maybe_event else { break };
                if matches!(event.kind, EventKind::Access(_)) {
                    continue;
                }
                let now = Instant::now();
                for path in &event.paths {
                    if let Some(target) = classify(&data_root, path)
                        && (!matches!(event.kind, EventKind::Modify(ModifyKind::Metadata(_))) || matches!(target, SyncTarget::Agents | SyncTarget::AgentIdentity { .. } | SyncTarget::Loadout(_))) {
                        debouncer.note(target, now);
                    }
                }
            }
            _ = async {
                match deadline {
                    Some(deadline) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await
                    }
                    None => std::future::pending().await,
                }
            } => {
                let due = debouncer.drain_due(Instant::now());
                if !due.is_empty() && sink.catchup_active() {
                    // Coalesce every due scan into one pass after catch-up:
                    // repeated agent/party rescans would otherwise keep
                    // dirtying proxy.db pages while the mesh backlog drains.
                    let retry_at = Instant::now() + CATCHUP_DEFER_INTERVAL;
                    for target in due {
                        debouncer.schedule(target, retry_at);
                    }
                    continue;
                }
                for target in due {
                    let key = target_key(&data_root, &target);
                    let previous = recorded_hash(&key);
                    let job_sink = Arc::clone(&sink);
                    let job_root = data_root.clone();
                    let job_target = target.clone();
                    let outcome = tokio::task::spawn_blocking(move || {
                        sync_target(job_sink.as_ref(), &job_root, &job_target, previous)
                    })
                    .await;
                    match outcome {
                        Ok(SyncOutcome::Imported(hash)) => {
                            record_hash(key, hash);
                            retries.remove(&target);
                        }
                        Ok(SyncOutcome::Unchanged) => {
                            retries.remove(&target);
                        }
                        Ok(SyncOutcome::NotReady) => {
                            forget_hash(&key);
                            retries.remove(&target);
                        }
                        Ok(SyncOutcome::Failed) => {
                            let attempt = retries.entry(target.clone()).or_insert(0);
                            match tuning.retry.get(*attempt).copied() {
                                Some(delay) => {
                                    *attempt += 1;
                                    tracing::warn!(
                                        ?target,
                                        attempt = *attempt,
                                        "Live file sync import failed; retrying in {delay:?}"
                                    );
                                    debouncer.schedule(target, Instant::now() + delay);
                                }
                                None => {
                                    retries.remove(&target);
                                    tracing::warn!(
                                        ?target,
                                        "Live file sync import failed after retries; waiting for the next file change"
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            tracing::warn!(?target, %error, "Live file sync import panicked");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn trace_watch_startup(root: &Path, started: Instant, stage: &str) {
    eprintln!(
        "stage=watch_{stage} root={} elapsed_ms={}",
        root.display(),
        started.elapsed().as_millis()
    );
}
