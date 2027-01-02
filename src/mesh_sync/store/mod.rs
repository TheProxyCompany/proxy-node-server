//! Generic SQLite row LWW replication store (`NodeRowStore<H: RowSyncHost>`).
//!
//! Applies remote ops under row-level last-write-wins keyed by the oplog HLC
//! index, handles natural-key twin merging, external-row dependency queues,
//! two-phase `oplog.db -> main` crash-safe projection tickets, byte-bounded
//! background replay, and conversation close gating.

mod address_connection;
mod agent_binding;
mod apply;
mod apply_pending;
mod classify;
mod close_gate;
mod projection;
mod projection_tickets;
mod projection_wakes;
mod replay;
mod replay_jobs;
mod row;
mod subagent_archive;

use std::time::Duration;

use super::op::{Mutation, ORIGIN_REMOTE, ProxyDbOp, Scalar, store_id};
use super::oplog;
use crate::sqlite::{SqliteError, external_row_ids};

pub use crate::sqlite::rows::RowWrite;
pub use classify::{
    RemoteOpClassification, classify_remote_ops, completed_remote_op_ids,
    completion_classification_calls, record_verified_remote_ops_conn,
    remote_completion_probe_calls, reset_completion_classification_calls,
};
pub use projection::{
    enqueue_pending_wakes, has_pending_background_work, has_pending_row_projection_work,
    record_projection_covered,
};
pub use row::thread_conversation_id;

pub fn project_default_sanitized_row_if_newer(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
    order_key: crate::OrderKey,
) -> Result<RowWrite, SqliteError> {
    crate::sqlite::rows::project_row_if_newer(
        conn,
        super::op::STORE_ID,
        op,
        order_key,
        crate::mesh_sync::reconcile_rows::remote_writable_tables(),
    )
}

pub fn project_default_sanitized_row(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
) -> Result<RowWrite, SqliteError> {
    crate::sqlite::rows::project_row(
        conn,
        op,
        crate::mesh_sync::reconcile_rows::remote_writable_tables(),
    )
}

/// Host database callbacks separating pure SQLite row replication from host
/// application caches, UI event buses, and party runtime lifecycle.
pub trait RowSyncHost {
    type CloseGuard;

    fn sqlite_conn(&self) -> &rusqlite::Connection;

    fn with_immediate_transaction<T>(
        &self,
        label: &'static str,
        f: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError>;

    fn with_immediate_transaction_timeout<T>(
        &self,
        label: &'static str,
        timeout: Duration,
        f: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError>;

    fn with_write_lock<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        f(self.sqlite_conn())
    }

    fn is_replicated_app_config_key(&self, key: &str) -> bool;

    fn write_sanitized_row_if_newer_in_txn(
        &self,
        conn: &rusqlite::Connection,
        op: &ProxyDbOp,
        order_key: crate::OrderKey,
    ) -> Result<RowWrite, SqliteError> {
        project_default_sanitized_row_if_newer(conn, op, order_key)
    }

    fn write_projected_conversation_in_txn(
        &self,
        conn: &rusqlite::Connection,
        op: &ProxyDbOp,
        _order_key: crate::OrderKey,
    ) -> Result<RowWrite, SqliteError> {
        project_default_sanitized_row(conn, op)
    }

    fn on_party_file_written_in_txn(
        &self,
        conn: &rusqlite::Connection,
        party_id: &str,
        path: &str,
        is_delete: bool,
    ) -> Result<(), SqliteError>;

    fn on_row_written_in_txn(
        &self,
        op: &ProxyDbOp,
        stats_conversation_id: Option<&str>,
    ) -> Result<(), SqliteError>;

    fn prepare_conversation_close(&self, conversation_id: &str)
    -> Result<Self::CloseGuard, String>;

    fn release_conversation_close(&self, guard: &Self::CloseGuard);

    fn is_conversation_closing(&self, conversation_id: &str) -> bool;

    fn request_row_reconcile(&self);

    fn after_row_committed(&self, op: &ProxyDbOp);

    fn notify_thread_updated(&self, conversation_id: &str);

    fn get_app_config(&self, key: &str) -> Result<Option<String>, SqliteError>;
    fn set_app_config(&self, key: &str, value: &str) -> Result<(), SqliteError>;
    fn delete_app_config(&self, key: &str) -> Result<(), SqliteError>;
}

pub(crate) const LIVE_APPLY_WORK_QUANTUM: Duration = Duration::from_millis(150);
pub(crate) const LIVE_APPLY_TRANSACTION_BUDGET: Duration = Duration::from_millis(1_500);
/// Catch-up batches commit once for the whole batch; the longer budget lets a
/// full batch transaction finish instead of splitting on the 150ms live slice.
pub(crate) const CATCHUP_APPLY_TRANSACTION_BUDGET: Duration = Duration::from_millis(3_000);
pub(crate) const MAINTENANCE_PAGE_MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const REPLAY_COMPLETION_BUDGET: Duration = Duration::from_secs(5);
pub(crate) const REPLAY_COMPLETION_CLAIM_TTL: Duration = Duration::from_secs(30);
pub(crate) const SLOW_REMOTE_STAGE_BUDGET: Duration = Duration::from_secs(5);
pub(crate) const SLOW_REMOTE_REPLAY_ATTEMPT_FLOOR: i64 = 1;
pub(crate) const SLOW_REPLAY_RELEASE_DELAY: Duration = Duration::from_secs(1);
pub(crate) const REPLAY_CLAIM_TTL: Duration = Duration::from_secs(1);
pub(crate) const REPLAY_RELEASE_BUDGET: Duration = Duration::from_millis(250);
pub(crate) const REPLAY_TRANSACTION_MAX_ROWS: usize = 32;
pub(crate) const REPLAY_MIN_COMMIT_RESERVE: Duration = Duration::from_millis(25);
pub(crate) const REPLAY_MAX_COMMIT_RESERVE: Duration = Duration::from_millis(100);

thread_local! {
    pub(crate) static REPLAY_RETIREMENT_YIELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static PROJECTION_POST_STAGE_YIELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn set_replay_retirement_yield_once() {
    REPLAY_RETIREMENT_YIELD.with(|configured| configured.set(true));
}

pub fn set_projection_post_stage_yield_once() {
    PROJECTION_POST_STAGE_YIELD.with(|configured| configured.set(true));
}

pub struct NodeRowStore<H: RowSyncHost> {
    pub(crate) db: H,
    pub(crate) transaction_budget: Duration,
    /// While true, a batch transaction runs until its budget instead of
    /// stopping at the 150ms live-apply work slice.
    pub(crate) catchup_batching: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPendingBatch {
    pub scanned: usize,
    pub failed: usize,
    pub next_after: Option<Vec<u8>>,
    pub retry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWakeBatch {
    pub had_job: bool,
    pub scanned: usize,
    pub failed: usize,
}

pub(crate) struct PendingWakeJob {
    pub(crate) id: i64,
    pub(crate) table: String,
    pub(crate) row_id: String,
    pub(crate) after_op_id: Option<Vec<u8>>,
}

pub(crate) struct ReplayJob {
    pub(crate) id: i64,
    pub(crate) op_id: Vec<u8>,
    pub(crate) attempts: i64,
    pub(crate) envelope: Vec<u8>,
    pub(crate) origin: i64,
}

pub(crate) struct ByteBoundedIdPage {
    pub(crate) ids: Vec<i64>,
    pub(crate) completion_budget: bool,
}

pub(crate) struct ReplayClaim {
    pub(crate) jobs: Vec<ReplayJob>,
    pub(crate) claimed_until: i64,
}

pub(crate) struct ReplayRetirement {
    pub(crate) replay_id: i64,
    pub(crate) op_id: Vec<u8>,
    pub(crate) envelope: Vec<u8>,
    pub(crate) attempts: i64,
    pub(crate) claimed_until: i64,
}

pub(crate) enum ReplayProjection {
    Refused,
    Projected {
        applied: bool,
        materialized: ProxyDbOp,
    },
    Waiting,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayMutationKind {
    Upsert,
    Delete,
}

impl<H: RowSyncHost> NodeRowStore<H> {
    pub fn try_new(db: H) -> Result<Self, SqliteError> {
        if let Err(error) = db.sqlite_conn().execute_batch(
            "PRAGMA main.synchronous = FULL;
             PRAGMA oplog_db.synchronous = FULL;",
        ) {
            let _ = db.sqlite_conn().execute_batch(
                "PRAGMA main.synchronous = NORMAL;
                 PRAGMA oplog_db.synchronous = NORMAL;",
            );
            return Err(SqliteError::Other(format!(
                "mesh store: cannot establish FULL durability on both WALs: {error}"
            )));
        }
        Ok(Self {
            db,
            transaction_budget: LIVE_APPLY_TRANSACTION_BUDGET,
            catchup_batching: false,
        })
    }

    /// Commit each catch-up batch in one transaction and use the longer
    /// catch-up transaction budget.
    pub fn set_catchup_batching(&mut self, enabled: bool) {
        self.catchup_batching = enabled;
        self.transaction_budget = if enabled {
            CATCHUP_APPLY_TRANSACTION_BUDGET
        } else {
            LIVE_APPLY_TRANSACTION_BUDGET
        };
    }

    pub fn new(db: H) -> Self {
        Self::try_new(db).expect("mesh store requires FULL durability on both WALs")
    }

    pub fn inner(&self) -> &H {
        &self.db
    }

    pub fn inner_mut(&mut self) -> &mut H {
        &mut self.db
    }

    pub fn with_transaction_budget_for_test(mut self, budget: Duration) -> Self {
        self.transaction_budget = budget;
        self
    }

    pub fn drain_replay_queue_batch_public(
        &mut self,
        limit: usize,
        deadline: std::time::Instant,
    ) -> Result<PendingWakeBatch, SqliteError> {
        self.drain_replay_queue_batch(limit, deadline)
    }
}

pub(crate) fn remaining_maintenance_time(
    deadline: std::time::Instant,
) -> Result<Duration, SqliteError> {
    deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| {
            SqliteError::Busy("Timed out waiting to begin mesh maintenance transaction".to_string())
        })
}

pub(crate) fn unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

impl<H: RowSyncHost> Drop for NodeRowStore<H> {
    fn drop(&mut self) {
        if let Err(error) = self.db.sqlite_conn().execute_batch(
            "PRAGMA main.synchronous = NORMAL;
             PRAGMA oplog_db.synchronous = NORMAL;",
        ) {
            tracing::warn!(%error, "mesh store: failed to restore WAL synchronous levels");
        }
    }
}
