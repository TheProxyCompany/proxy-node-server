//! The Proxy Pages replicator task: one pass per kick
//! ([`MeshContext::pages_changed`]) or per 60 s tick. A pass sweeps the
//! store ([`sweep_emit`]: adopt pre-mesh bundles, withdraw tombstoned
//! directories, re-emit uncovered rows), finishes tombstones, plans which
//! rows this Mac still lacks bytes for, then lands them one bundle at a
//! time: fetch the missing files from the peer links (origin first), verify
//! and swap in under the store lock. Per-slug state is in memory only; the
//! rows and the disk are the truth it is rebuilt from on every launch.
//!
//! Failures back off per slug (5 s doubling to 10 min) and the backoff is
//! reset whenever reachability or history changes: a `NewLink` kick, or
//! `page_manifests` heads that advanced since the last pass. A refused
//! manifest is not retried until its version changes.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::DeviceId;

use super::PagesStore;
use super::fetch::fetch_bundle;
use super::manifest::{SweepReport, TABLE, sweep_emit};
use super::replicate::{self, Bundle, Plan, Refusal};
use super::store::{local_username, store_guard};
use crate::mesh_sync::context::MeshContext;
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::mesh_sync::op;
use crate::mesh_sync::party_files::PartyAuthorPolicy;
use crate::sqlite::SqliteError;

/// The pass cadence when nothing kicks.
pub const TICK: Duration = Duration::from_secs(60);
/// First retry delay after a failed landing; doubles per attempt.
pub const BACKOFF_BASE: Duration = Duration::from_secs(5);
/// Longest retry delay.
pub const BACKOFF_CAP: Duration = Duration::from_secs(600);

/// Per-slug replicator state, owned by the task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlugState {
    Pending,
    Fetching,
    Landed {
        version: String,
    },
    Failed {
        version: String,
        attempts: u32,
        next_retry_at: Instant,
        last_error: String,
        /// A refused manifest or author, kept so the refusal is logged
        /// once per (version, reason). The planner re-evaluates every pass
        /// and lifts it by planning the bundle again (a manifest refusal
        /// only clears with a new version; an author refusal clears when
        /// trust does), so it never blocks a planned bundle.
        permanent: bool,
    },
}

/// The delay before the retry that follows `attempts` failures.
pub fn backoff_after(attempts: u32) -> Duration {
    let factor = 1u32.checked_shl(attempts.min(31)).unwrap_or(u32::MAX);
    BACKOFF_BASE
        .checked_mul(factor)
        .unwrap_or(BACKOFF_CAP)
        .min(BACKOFF_CAP)
}

/// What one pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassReport {
    pub sweep: SweepReport,
    pub withdrawn: Vec<String>,
    pub landed: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub refused: Vec<String>,
    pub waiting: Vec<String>,
}

impl PassReport {
    fn is_quiet(&self) -> bool {
        self == &PassReport::default()
    }
}

/// The blocking half of a pass.
struct Swept {
    sweep: SweepReport,
    withdrawn: Vec<String>,
    plan: Plan,
    watermark: (i64, i64),
}

/// The replicator's state between passes.
pub struct PagesReplicator<P: MeshPoolHost> {
    pool: Arc<P>,
    mesh: Option<Arc<MeshContext>>,
    store: PagesStore,
    /// A fixed author policy; `None` reads `PROXY_MESH_PARTY_AUTHORS` on
    /// every pass, as the party and widget passes do.
    policy: Option<PartyAuthorPolicy>,
    /// A fixed peer list; `None` asks the mesh context, origin link first.
    peers: Option<Vec<String>>,
    states: HashMap<String, SlugState>,
    watermark: Option<(i64, i64)>,
}

impl<P: MeshPoolHost> PagesReplicator<P> {
    pub fn new(pool: Arc<P>, mesh: Option<Arc<MeshContext>>, data_root: PathBuf) -> Self {
        Self {
            pool,
            mesh,
            store: PagesStore::new(&data_root),
            policy: None,
            peers: None,
            states: HashMap::new(),
            watermark: None,
        }
    }

    pub fn with_policy(mut self, policy: PartyAuthorPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    pub fn with_peers(mut self, peers: Vec<String>) -> Self {
        self.peers = Some(peers);
        self
    }

    pub fn set_peers(&mut self, peers: Vec<String>) {
        self.peers = Some(peers);
    }

    pub fn state(&self, slug: &str) -> Option<&SlugState> {
        self.states.get(slug)
    }

    /// Give every backed-off bundle a fresh attempt on the next pass.
    pub fn reset_backoff(&mut self) {
        let now = Instant::now();
        for state in self.states.values_mut() {
            if let SlugState::Failed {
                next_retry_at,
                permanent: false,
                ..
            } = state
            {
                *next_retry_at = now;
            }
        }
    }

    /// One pass: sweep and plan on the blocking pool, then land each
    /// planned bundle in turn. Never fails; problems are logged and
    /// reported, and the next kick or tick tries again.
    pub async fn run_pass(&mut self) -> PassReport {
        let mut report = PassReport::default();
        let swept = {
            let pool = Arc::clone(&self.pool);
            let store = self.store.clone();
            let policy = self
                .policy
                .clone()
                .unwrap_or_else(PartyAuthorPolicy::from_env);
            tokio::task::spawn_blocking(move || sweep_and_plan(&pool, &store, &policy)).await
        };
        let swept = match swept {
            Ok(Ok(swept)) => swept,
            Ok(Err(error)) => {
                tracing::warn!(target: "pages", %error, "mesh pages: pass failed before planning");
                return report;
            }
            Err(error) => {
                tracing::warn!(target: "pages", %error, "mesh pages: pass panicked before planning");
                return report;
            }
        };
        report.sweep = swept.sweep;
        report.withdrawn = swept.withdrawn;
        let changed = report
            .withdrawn
            .iter()
            .chain(&report.sweep.adopted)
            .chain(&report.sweep.rerecorded);
        for slug in changed {
            self.pool.notify_pages_changed(slug);
        }

        let kicked = self
            .mesh
            .as_ref()
            .is_some_and(|mesh| mesh.take_pages_backoff_reset());
        let advanced = self
            .watermark
            .is_some_and(|previous| previous != swept.watermark);
        self.watermark = Some(swept.watermark);
        if kicked || advanced {
            self.reset_backoff();
        }
        self.states
            .retain(|slug, _| swept.plan.known.iter().any(|known| known == slug));
        self.note_refusals(&swept.plan.refused, &mut report);

        for bundle in swept.plan.bundles {
            let slug = bundle.row.slug.clone();
            let version = bundle.row.version.clone();
            let attempts = match self.states.get(&slug) {
                Some(SlugState::Failed {
                    version: failed,
                    attempts,
                    next_retry_at,
                    permanent,
                    ..
                }) if *failed == version => {
                    if *permanent {
                        0
                    } else if *next_retry_at > Instant::now() {
                        report.waiting.push(slug);
                        continue;
                    } else {
                        *attempts
                    }
                }
                _ => 0,
            };
            self.states.insert(slug.clone(), SlugState::Fetching);
            let started = Instant::now();
            match self.land(&bundle).await {
                Ok((bytes, peer)) => {
                    tracing::info!(
                        target: "pages",
                        "mesh pages: landed {slug} {} from {peer} ({bytes} B in {} ms)",
                        &version[..8.min(version.len())],
                        started.elapsed().as_millis()
                    );
                    self.states
                        .insert(slug.clone(), SlugState::Landed { version });
                    self.pool.notify_pages_changed(&slug);
                    report.landed.push(slug);
                }
                Err(reason) => {
                    let delay = backoff_after(attempts);
                    tracing::warn!(
                        target: "pages",
                        %slug,
                        attempts = attempts + 1,
                        retry_in_secs = delay.as_secs(),
                        %reason,
                        "mesh pages: bundle did not land; will retry"
                    );
                    self.states.insert(
                        slug.clone(),
                        SlugState::Failed {
                            version,
                            attempts: attempts + 1,
                            next_retry_at: Instant::now() + delay,
                            last_error: reason.clone(),
                            permanent: false,
                        },
                    );
                    report.failed.push((slug, reason));
                }
            }
        }
        report
    }

    /// Log each refusal once per (slug, version, reason) and pin the slug
    /// so the fetch loop never picks it up at this version.
    fn note_refusals(&mut self, refused: &[Refusal], report: &mut PassReport) {
        for refusal in refused {
            let already = matches!(
                self.states.get(&refusal.slug),
                Some(SlugState::Failed { version, last_error, permanent: true, .. })
                    if *version == refusal.version && *last_error == refusal.reason
            );
            if !already {
                tracing::warn!(
                    target: "pages",
                    "mesh pages: refusing {} {}",
                    refusal.slug,
                    refusal.reason
                );
                self.states.insert(
                    refusal.slug.clone(),
                    SlugState::Failed {
                        version: refusal.version.clone(),
                        attempts: 0,
                        next_retry_at: Instant::now(),
                        last_error: refusal.reason.clone(),
                        permanent: true,
                    },
                );
            }
            report.refused.push(refusal.slug.clone());
        }
    }

    /// Fetch what `bundle` lacks, then commit it on the blocking pool.
    /// Returns the bytes fetched and the peer that served the last file
    /// (`local content` when nothing needed fetching).
    async fn land(&self, bundle: &Bundle) -> Result<(u64, String), String> {
        let peers = match &self.peers {
            Some(peers) => peers.clone(),
            None => self
                .mesh
                .as_ref()
                .map(|mesh| {
                    let prefer: Vec<DeviceId> = DeviceId::from_hex(&bundle.origin_device_hex)
                        .ok()
                        .into_iter()
                        .collect();
                    mesh.peer_base_urls(self.store.data_dir(), &prefer)
                })
                .unwrap_or_default(),
        };
        let fetched = fetch_bundle(self.store.data_dir(), &bundle.fetch_plan(), &peers)
            .await
            .map_err(|error| error.reason)?;
        let peer = fetched
            .peer
            .clone()
            .unwrap_or_else(|| "local content".to_string());
        let pool = Arc::clone(&self.pool);
        let store = self.store.clone();
        let bundle = bundle.clone();
        tokio::task::spawn_blocking(move || {
            let db = pool.get()?;
            replicate::commit_bundle(&db, &store, &bundle)
        })
        .await
        .map_err(|error| format!("commit task: {error}"))?
        .map_err(|error| error.to_string())?;
        Ok((fetched.bytes, peer))
    }
}

/// The blocking half of a pass: sweep and finish tombstones under the
/// store lock, then plan (reads only) and read the history watermark.
fn sweep_and_plan<P: MeshPoolHost>(
    pool: &P,
    store: &PagesStore,
    policy: &PartyAuthorPolicy,
) -> Result<Swept, SqliteError> {
    let db = pool.get()?;
    let (sweep, withdrawn) = {
        let _guard = store_guard();
        let sweep = sweep_emit(&db, store)?;
        let mut withdrawn = sweep.withdrawn.clone();
        withdrawn.extend(replicate::finish_tombstones(&db, store)?);
        (sweep, withdrawn)
    };
    let username = local_username(store, &db);
    let plan = replicate::plan(&db, store, username.as_deref(), policy)?;
    let watermark = history_watermark(&db)?;
    Ok(Swept {
        sweep,
        withdrawn,
        plan,
        watermark,
    })
}

/// `(count, max hlc)` over this device's `page_manifests` heads: cheap,
/// and it moves whenever a manifest op arrives or is minted, which is
/// exactly when a backed-off bundle deserves a fresh attempt.
fn history_watermark(db: &impl MeshDbHost) -> Result<(i64, i64), SqliteError> {
    db.sqlite_conn()
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(hlc), 0) FROM oplog_db.oplog_heads
             WHERE store_id = ?1 AND table_name = ?2",
            rusqlite::params![op::STORE_ID, TABLE],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| SqliteError::Other(format!("{TABLE} heads watermark: {error}")))
}

/// The replicator task: re-project rows from heads once, then a pass at
/// start and on every kick or tick. Returns only when the driver drops
/// its `JoinSet`, which aborts the future.
pub async fn run_replicator<P: MeshPoolHost>(
    pool: Arc<P>,
    mesh: Arc<MeshContext>,
    data_root: PathBuf,
) {
    let mut replicator = PagesReplicator::new(pool, Some(Arc::clone(&mesh)), data_root);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    loop {
        let report = replicator.run_pass().await;
        if !report.is_quiet() {
            tracing::debug!(target: "pages", ?report, "mesh pages: pass");
        }
        wait_for_kick(&mesh, &mut tick).await;
    }
}

/// Park until the next kick or tick, whichever comes first.
async fn wait_for_kick(mesh: &MeshContext, tick: &mut tokio::time::Interval) {
    tokio::select! {
        _ = mesh.pages_changed.notified() => {}
        _ = tick.tick() => {}
    }
}
