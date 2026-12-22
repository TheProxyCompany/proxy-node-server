//! Row-store reconcile sweep (the proxy.db counterpart of [`super::trellis`]'s
//! `reconcile`): re-mint an op for any live row of a replicated table the log
//! does not already describe as it now stands. This is both the one-shot
//! backfill that puts pre-mesh rows on the wire and the safety net for writes
//! that bypassed emission (snapshot merges, migrations). Divergence is decided
//! by comparing images, not timestamps -- a pure function of observable state --
//! so the sweep is idempotent: a second pass over a covering log changes
//! nothing.
//!
//! Tombstone rule: a live row whose newest logged op is a `Delete` is *not*
//! re-minted -- the sweep finishes the delete locally instead. Emission is
//! transactional with every sanctioned write, so a sanctioned re-create always
//! leaves an `Upsert` as the newest op; a live row under a tombstone can only
//! be an out-of-band resurrection (an additive snapshot merge replaying a row
//! the user has since deleted). Re-minting would stamp that stale row with a
//! fresh HLC and make the resurrection the LWW winner mesh-wide; deleting it
//! restores agreement with the already-replicated tombstone, with no new op
//! (peers hold the tombstone). A device holding a genuinely newer re-create
//! still wins later through its own upsert op under LWW.
//!
//! Since the oplog moved into the attached oplog.db, this sweep is also the
//! healer for cross-file commit tears (rows in proxy.db, ops in oplog.db;
//! WAL commits are atomic per file, not across them). Row-survives-op is the
//! by-design direction: re-mint, the write survives. Op-survives-row
//! converges to the pre-write image -- the crash swallowed the write, same as
//! a single-file crash-loss -- except on the remote-apply path, where the row
//! image belongs to a peer; that path pins its tear direction instead by
//! running `main` at `synchronous = FULL` on the store connection
//! ([`crate::mesh::store::ProxyDbStore::try_new`]).
//!
//! The one state where re-minting is WRONG is a restore: backups exclude the
//! log, so a restored device has every row Uncovered at once, and sweeping
//! immediately would stamp pre-restore images with fresh HLCs that beat the
//! fleet's newer writes. [`restore_backfill_gate_open`] holds the boot sweep
//! until pull catch-up makes Uncovered mean local-only again.

pub mod cursor;
mod filters;
mod policy;
pub(crate) use policy::{remote_op_allowed, remote_writable_tables};
pub use policy::{remote_write_allowed_kind, replicated_avatar_key, replicated_avatar_value};

#[allow(unused_imports)]
use super::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use crate::{DeviceIdentity, NodeClock};

use super::emit::{self, OpBatch};
use super::host::{MeshDbHost, MeshPoolHost};
use super::oplog;
use crate::sqlite::SqliteError;
use crate::sqlite::rows::{CHUNK_ROWS, RowDivergence, delete_row, key_fields, table_key_page};
pub use crate::sqlite::rows::{
    ROW_RECONCILE_REPAIR_VERSION, RowReconcileCursor, RowReconcilePhase, RowSweep, RowSweepStep,
};
use cursor::{REPLICATED_TABLES, load_row_reconcile_cursor, save_row_reconcile_cursor};
pub use cursor::{
    RESTORE_BACKFILL_MARKER_KEY, ROW_RECONCILE_CURSOR_KEY, ROW_RECONCILE_VERSION_KEY,
    mark_row_reconcile_complete, note_peer_drained, restore_backfill_gate_open,
    row_reconcile_complete,
};
use filters::{for_each_live_row, skip_derived_row};

const CHUNK_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
const CHUNK_PAUSE_UNDER_PRESSURE: std::time::Duration = std::time::Duration::from_millis(250);
const CONTENTION_RETRY_START: std::time::Duration = std::time::Duration::from_millis(25);
const CONTENTION_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(2);
const CONTENTION_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

enum RowPage {
    Advanced {
        cursor: RowReconcileCursor,
        minted: usize,
        deleted: usize,
    },
    Complete,
    Deferred,
}

/// Sweep every replicated table: mint a fresh full-row upsert for each live row
/// with no covering op or a covering upsert whose image diverges, and finish
/// the delete for each live row shadowed by a retained `Delete` tombstone (see
/// the module doc for why the tombstone wins). Tombstones are finished across
/// *all* tables before anything is minted: a finish's FK cascade deletes rows,
/// and minting first would let a cascade invalidate an image this same sweep
/// already put on the wire (a self-referencing parent like
/// `conversations.parent_id` can tombstone-cascade a child re-minted one chunk
/// earlier, leaving peers with a resurrected orphan the local store no longer
/// holds). The caller owns the mesh gate: this takes the attached
/// identity/clock, so with mesh off it is never invoked.
pub fn reconcile_rows(
    db: &impl MeshDbHost,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowSweep, SqliteError> {
    let mut sweep = RowSweep::default();
    let mut cursor = RowReconcileCursor::initial();
    loop {
        let page = db.with_immediate_transaction("mesh_row_reconcile", || {
            let conn = db.sqlite_conn();
            if super::store::has_pending_row_projection_work(conn)? {
                return Ok(RowPage::Deferred);
            }
            reconcile_row_page(conn, &cursor, identity, clock)
        })?;
        match page {
            RowPage::Advanced {
                cursor: next,
                minted,
                deleted,
            } => {
                cursor = next;
                sweep.minted += minted;
                sweep.deleted += deleted;
            }
            RowPage::Complete => {
                db.reconcile_skillset_files()?;
                return Ok(sweep);
            }
            RowPage::Deferred => {
                sweep.deferred = true;
                return Ok(sweep);
            }
        }
    }
}

/// [`reconcile_rows`] for the boot sweep: same two-phase pass, but each chunk
/// checks a connection out of `pool` and returns it, then pauses, before the
/// next chunk. On a large oplog the sweep runs for hours; holding one pooled
/// connection across it pinned a pool row for the whole run, and the tight
/// per-chunk write-mutex loop starved every interactive writer (fanout,
/// party dispatch) behind the unfair mutex. Per-chunk checkout plus the pause
/// bounds any single hold to one chunk and lets waiters interleave.
pub fn reconcile_rows_pooled(
    pool: &impl MeshPoolHost,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowSweep, SqliteError> {
    let mut sweep = RowSweep::default();
    loop {
        let step = retry_contention(|| reconcile_rows_pooled_step(pool, identity, clock))?;
        match step {
            RowSweepStep::Advanced { minted, deleted } => {
                sweep.minted += minted;
                sweep.deleted += deleted;
                pause_between_chunks(pool);
            }
            RowSweepStep::Complete => return Ok(sweep),
            RowSweepStep::Deferred => {
                sweep.deferred = true;
                return Ok(sweep);
            }
        }
    }
}

/// Process exactly one persisted keyset page without sleeping or retrying.
/// The async supervisor owns backoff and cancellation; keeping this call
/// finite prevents a GrandCentral runtime from retaining immortal blocking
/// workers during teardown.
pub fn reconcile_rows_pooled_step(
    pool: &impl MeshPoolHost,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowSweepStep, SqliteError> {
    let db = pool.get()?;
    if super::store::has_pending_row_projection_work(db.sqlite_conn())? {
        return Ok(RowSweepStep::Deferred);
    }
    let page = db.with_immediate_transaction("mesh_row_reconcile", || {
        let conn = db.sqlite_conn();
        if super::store::has_pending_row_projection_work(conn)? {
            return Ok(RowPage::Deferred);
        }
        let cursor = load_row_reconcile_cursor(conn)?;
        let page = reconcile_row_page(conn, &cursor, identity, clock)?;
        match &page {
            RowPage::Advanced { cursor, .. } => save_row_reconcile_cursor(conn, cursor)?,
            RowPage::Complete => mark_row_reconcile_complete(conn)?,
            RowPage::Deferred => {}
        }
        Ok(page)
    })?;
    if matches!(page, RowPage::Complete) {
        db.reconcile_skillset_files()?;
    }
    Ok(match page {
        RowPage::Advanced {
            minted, deleted, ..
        } => RowSweepStep::Advanced { minted, deleted },
        RowPage::Complete => RowSweepStep::Complete,
        RowPage::Deferred => RowSweepStep::Deferred,
    })
}

/// Process one bounded keyset page inside the caller's immediate transaction.
/// The page read, row repair, and next cursor commit atomically, so a crash
/// repeats at most one idempotent page and a concurrent projector can never
/// slip between classification and repair.
fn reconcile_row_page(
    conn: &rusqlite::Connection,
    cursor: &RowReconcileCursor,
    identity: &DeviceIdentity,
    clock: &NodeClock,
) -> Result<RowPage, SqliteError> {
    if cursor.table_index == REPLICATED_TABLES.len() {
        return match cursor.phase {
            RowReconcilePhase::Tombstones => Ok(RowPage::Advanced {
                cursor: RowReconcileCursor {
                    phase: RowReconcilePhase::Mint,
                    ..RowReconcileCursor::initial()
                },
                minted: 0,
                deleted: 0,
            }),
            RowReconcilePhase::Mint => Ok(RowPage::Complete),
        };
    }

    let (table, key_cols) = REPLICATED_TABLES[cursor.table_index];
    let keys = table_key_page(conn, table, key_cols, &cursor.after, CHUNK_ROWS)?;
    if keys.is_empty() {
        let mut next = cursor.clone();
        next.table_index += 1;
        next.after.clear();
        return Ok(RowPage::Advanced {
            cursor: next,
            minted: 0,
            deleted: 0,
        });
    }

    let (minted, deleted) = match cursor.phase {
        RowReconcilePhase::Tombstones => {
            let mut deleted = 0;
            for_each_live_row(
                conn,
                table,
                key_cols,
                &keys,
                |conn, key, _, _, divergence| {
                    if matches!(divergence, RowDivergence::Tombstoned) {
                        delete_row(conn, table, key)?;
                        deleted += 1;
                    }
                    Ok(())
                },
            )?;
            (0, deleted)
        }
        RowReconcilePhase::Mint => {
            let local_device = identity.device_id();
            let mut batch = OpBatch::new();
            for_each_live_row(
                conn,
                table,
                key_cols,
                &keys,
                |conn, key, live, head, divergence| {
                    if matches!(divergence, RowDivergence::Uncovered)
                        && !skip_derived_row(conn, table, &live, head, local_device)?
                    {
                        let mut live = live;
                        if table == "conversations"
                            && let Some(bytes) = head
                            && let super::Mutation::Upsert { columns } =
                                super::ProxyDbOp::decode_bytes(bytes)
                                    .map_err(|e| SqliteError::Other(e.to_string()))?
                                    .mutation
                            && let Some(merged) =
                                super::conversation_image::preserve_party(&live, &columns)
                        {
                            let id = key_fields(key);
                            let mut repaired = super::ProxyDbOp {
                                table: table.into(),
                                key: id,
                                mutation: super::Mutation::Upsert {
                                    columns: merged.clone(),
                                },
                            };
                            super::conversation_image::preserve_local_bearer(
                                conn,
                                &repaired.row_pk(),
                                &mut repaired.mutation,
                            )?;
                            crate::sqlite::rows::write_row(
                                conn,
                                &repaired,
                                remote_writable_tables(),
                            )?;
                            if emit::material_image_matches(
                                &columns,
                                &merged,
                                emit::volatile_columns(table),
                            ) {
                                return Ok(());
                            }
                            live = merged;
                        }
                        emit::strip_device_local_columns(table, &mut live);
                        batch.upsert(table, key_fields(key), live);
                    }
                    Ok(())
                },
            )?;
            let minted = batch.len();
            if !batch.is_empty() {
                emit::emit(conn, identity, clock, &batch)?;
            }
            (minted, 0)
        }
    };

    let mut next = cursor.clone();
    next.after = keys.last().cloned().unwrap_or_default();
    Ok(RowPage::Advanced {
        cursor: next,
        minted,
        deleted,
    })
}

fn retry_contention<T>(
    mut operation: impl FnMut() -> Result<T, SqliteError>,
) -> Result<T, SqliteError> {
    retry_contention_with_budget(CONTENTION_RETRY_BUDGET, &mut operation)
}

fn retry_contention_with_budget<T>(
    budget: std::time::Duration,
    mut operation: impl FnMut() -> Result<T, SqliteError>,
) -> Result<T, SqliteError> {
    let started = std::time::Instant::now();
    let mut delay = CONTENTION_RETRY_START;
    let mut attempt = 0u32;
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(error) if error.is_transient_database_contention() => {
                attempt = attempt.saturating_add(1);
                if started.elapsed() >= budget {
                    return Err(SqliteError::Other(format!(
                        "Row backfill exhausted its database contention retry budget after {attempt} attempts: {error}"
                    )));
                }
                tracing::debug!(
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    %error,
                    "Row backfill yielded to database contention"
                );
                std::thread::sleep(delay.min(budget.saturating_sub(started.elapsed())));
                delay = delay.saturating_mul(2).min(CONTENTION_RETRY_MAX);
            }
            Err(error) => return Err(error),
        }
    }
}

fn pause_between_chunks(pool: &impl MeshPoolHost) {
    let pause = if pool.pool_under_pressure() {
        CHUNK_PAUSE_UNDER_PRESSURE
    } else {
        CHUNK_PAUSE
    };
    std::thread::sleep(pause);
}
