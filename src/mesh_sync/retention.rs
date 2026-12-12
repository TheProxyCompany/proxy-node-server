//! Oplog retention and compaction delegated to `proxy-node-server::sqlite::retention`.

#[allow(unused_imports)]
use super::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use std::collections::BTreeMap;
use std::time::Duration;

use crate::{DeviceId, Hlc, OpId, OrderKey};

use super::op::STORE_ID as PROXYDB_STORE_ID;
use super::oplog;
pub const TRELLIS_STORE_ID: &str = "trellis";
use super::store::RowSyncHost;
use crate::sqlite::SqliteError;

pub use crate::sqlite::retention::{
    CompactionBounds, CompactionPolicy, CompactionProbeIndex, CompactionReport, CompactionScan,
    DEFAULT_RETENTION_HORIZON, DELETE_CHUNK, ORPHAN_OPLOG_SCAN_CURSOR_KEY, OplogCompaction,
    OrphanOplogScan, PEER_ACK_TTL, SCAN_CURSOR_KEY, VERIFIED_OPS_SCAN_CURSOR_KEY,
    compaction_candidates, compaction_candidates_with_lww, compaction_watermark,
    delete_ops_chunk_with_floor, incremental_vacuum_oplog, orphan_oplog_candidates,
    prune_orphaned_verified_ops,
};

pub fn compact_store(
    conn: &rusqlite::Connection,
    store: &str,
    snapshot_watermark: Option<OrderKey>,
    now: Hlc,
    horizon: Duration,
) -> Result<CompactionReport, SqliteError> {
    let watermark = compaction_watermark(snapshot_watermark, now, horizon);
    let Some(c) = watermark else {
        return Ok(CompactionReport {
            store: store.to_string(),
            watermark: None,
            pruned: 0,
        });
    };

    let mut pruned = 0;
    for (table, row_pk) in crate::sqlite::retention::rows_with_ops_below(conn, store, c)? {
        let Some((newest_key, _)) =
            oplog::newest_op_in_store(conn, store, &table, &row_pk, &OpId::from_bytes([0; 32]))?
        else {
            continue;
        };
        let keep = (newest_key >= c).then_some(&newest_key.op_id);
        pruned +=
            crate::sqlite::retention::delete_row_below(conn, store, &table, &row_pk, c, keep)?;
    }

    Ok(CompactionReport {
        store: store.to_string(),
        watermark: Some(c),
        pruned,
    })
}

pub fn compact_all_stores(
    conn: &rusqlite::Connection,
    snapshot_watermarks: &BTreeMap<String, OrderKey>,
    now: Hlc,
    horizon: Duration,
) -> Result<Vec<CompactionReport>, SqliteError> {
    let mut reports = Vec::new();
    for store in [PROXYDB_STORE_ID, TRELLIS_STORE_ID] {
        let watermark = snapshot_watermarks.get(store).copied();
        reports.push(compact_store(conn, store, watermark, now, horizon)?);
    }
    Ok(reports)
}

#[derive(Debug, Clone, Copy)]
pub struct CompactionCycleState {
    pub lww_done: bool,
    pub orphan_done: bool,
    pub verified_ops_done: bool,
    pub needs_vacuum_drain: bool,
}

impl CompactionCycleState {
    pub fn new() -> Self {
        Self {
            lww_done: false,
            orphan_done: false,
            verified_ops_done: false,
            needs_vacuum_drain: true,
        }
    }

    pub fn still_draining(&self) -> bool {
        !self.lww_done || !self.orphan_done || !self.verified_ops_done || self.needs_vacuum_drain
    }
}

impl Default for CompactionCycleState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn compact_oplog(
    db: &impl RowSyncHost,
    policy: &CompactionPolicy,
    local_device: &DeviceId,
    horizon: Duration,
) -> Result<OplogCompaction, SqliteError> {
    let mut cycle = CompactionCycleState::new();
    compact_oplog_cycle_step(db, policy, local_device, horizon, &mut cycle)
}

pub fn compact_oplog_cycle_step(
    db: &impl RowSyncHost,
    policy: &CompactionPolicy,
    local_device: &DeviceId,
    horizon: Duration,
    cycle: &mut CompactionCycleState,
) -> Result<OplogCompaction, SqliteError> {
    let conn = db.sqlite_conn();
    let probe_index = CompactionProbeIndex::detect(conn)?;
    let mut bounds = safe_relay_floor(conn, local_device, horizon, configured_peer_ack_ttl(db))?;
    let safe_floor = bounds.safe_floor;
    let lww_floor = bounds.lww_floor;

    const CHUNK_PAUSE: Duration = Duration::from_millis(10);
    const PASS_BUDGET: Duration = Duration::from_secs(30);
    const INCREMENTAL_VACUUM_PAGES: usize = 4_096;
    let started = std::time::Instant::now();
    let deadline = started + PASS_BUDGET;

    let (resume_after, mut candidates, next_cursor, mut scanned) = if cycle.lww_done {
        (0, Vec::new(), 0, 0)
    } else {
        let resume_after = db
            .get_app_config(SCAN_CURSOR_KEY)?
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0);
        let CompactionScan {
            candidates,
            next_cursor,
            scanned,
        } = compaction_candidates_with_lww(
            conn,
            policy,
            safe_floor,
            lww_floor,
            deadline,
            resume_after,
            probe_index,
        )?;
        if next_cursor != resume_after {
            db.set_app_config(SCAN_CURSOR_KEY, &next_cursor.to_string())?;
        }
        (resume_after, candidates, next_cursor, scanned)
    };

    let mut orphan_after = Vec::new();
    let mut next_orphan_cursor: Option<Vec<u8>> = None;
    let mut had_orphan_candidates = false;
    let mut orphan_cursor_active = false;
    if !cycle.orphan_done {
        if !bounds.ack_covers_horizon || bounds.horizon_hlc_max <= 0 {
            cycle.orphan_done = true;
        } else {
            orphan_after = db
                .get_app_config(ORPHAN_OPLOG_SCAN_CURSOR_KEY)?
                .and_then(|raw| hex::decode(raw).ok())
                .unwrap_or_default();
            orphan_cursor_active = !orphan_after.is_empty();
            if candidates.len() < policy.max_deletes_per_pass
                && std::time::Instant::now() < deadline
            {
                let remaining = policy.max_deletes_per_pass.saturating_sub(candidates.len());
                let orphan_scan = orphan_oplog_candidates(
                    conn,
                    policy,
                    bounds.horizon_hlc_max,
                    remaining,
                    deadline,
                    &orphan_after,
                )?;
                scanned += orphan_scan.scanned;
                had_orphan_candidates = !orphan_scan.candidates.is_empty();
                candidates.extend(orphan_scan.candidates);
                orphan_cursor_active = !orphan_scan.next_cursor.is_empty();
                next_orphan_cursor = Some(orphan_scan.next_cursor);
            }
        }
    }

    bounds.scan_resumed_after = resume_after;
    bounds.scanned = scanned;
    bounds.candidates = candidates.len();
    bounds.scan_cursor = next_cursor;
    let mut report = OplogCompaction {
        bounds,
        orphan_oplog_cursor_active: orphan_cursor_active,
        used_legacy_lww_index: matches!(probe_index, CompactionProbeIndex::LegacyLww),
        ..Default::default()
    };
    let delete_started = std::time::Instant::now();
    let total_chunks = candidates.chunks(DELETE_CHUNK).len();
    let mut completed_chunks = 0usize;
    for chunk in candidates.chunks(DELETE_CHUNK) {
        let (deleted, bytes) = db.with_immediate_transaction("oplog compaction", || {
            delete_ops_chunk_in_txn(db.sqlite_conn(), chunk, safe_floor)
        })?;
        report.deleted_ops += deleted;
        report.reclaimed_bytes += bytes;
        completed_chunks += 1;
        if delete_started.elapsed() >= PASS_BUDGET {
            break;
        }
        std::thread::sleep(CHUNK_PAUSE);
    }
    let delete_budget_exhausted = completed_chunks < total_chunks;
    if !cycle.lww_done && next_cursor == 0 && !delete_budget_exhausted {
        cycle.lww_done = true;
    }
    if let Some(cursor_bytes) = next_orphan_cursor {
        if delete_budget_exhausted && had_orphan_candidates {
            report.orphan_oplog_cursor_active = true;
        } else if cursor_bytes.is_empty() {
            if !orphan_after.is_empty() {
                db.delete_app_config(ORPHAN_OPLOG_SCAN_CURSOR_KEY)?;
            }
            report.orphan_oplog_cursor_active = false;
            cycle.orphan_done = true;
        } else {
            db.set_app_config(ORPHAN_OPLOG_SCAN_CURSOR_KEY, &hex::encode(cursor_bytes))?;
            report.orphan_oplog_cursor_active = true;
        }
    }

    if !cycle.verified_ops_done {
        if policy.batch_limit == 0 {
            cycle.verified_ops_done = true;
        } else if started.elapsed() < PASS_BUDGET {
            let verified_after = db
                .get_app_config(VERIFIED_OPS_SCAN_CURSOR_KEY)?
                .and_then(|raw| hex::decode(raw).ok())
                .unwrap_or_default();
            let (orphans, next_verified_cursor) =
                prune_orphaned_verified_ops(conn, &verified_after, policy.batch_limit)?;
            let mut cursor_to_persist: Option<Vec<u8>> = Some(next_verified_cursor);
            for chunk in orphans.chunks(DELETE_CHUNK) {
                let pruned = db.with_immediate_transaction("oplog verified_ops prune", || {
                    delete_orphaned_verified_ops_chunk(db.sqlite_conn(), chunk)
                })?;
                report.pruned_verified_ops += pruned;
                if started.elapsed() >= PASS_BUDGET {
                    cursor_to_persist = chunk.last().cloned();
                    break;
                }
                std::thread::sleep(CHUNK_PAUSE);
            }
            if let Some(next_cursor_bytes) = cursor_to_persist {
                if next_cursor_bytes.is_empty() {
                    if !verified_after.is_empty() {
                        db.delete_app_config(VERIFIED_OPS_SCAN_CURSOR_KEY)?;
                    }
                    cycle.verified_ops_done = true;
                } else {
                    db.set_app_config(
                        VERIFIED_OPS_SCAN_CURSOR_KEY,
                        &hex::encode(next_cursor_bytes),
                    )?;
                }
            }
        }
    }

    if report.deleted_ops > 0 || report.pruned_verified_ops > 0 || cycle.needs_vacuum_drain {
        report.vacuumed_pages =
            db.with_write_lock(|conn| incremental_vacuum_oplog(conn, INCREMENTAL_VACUUM_PAGES))?;
        cycle.needs_vacuum_drain = report.vacuumed_pages >= INCREMENTAL_VACUUM_PAGES;
    }

    report.relay_floor = crate::sqlite::retention::current_relay_floor(conn)?;
    Ok(report)
}

fn delete_orphaned_verified_ops_chunk(
    conn: &rusqlite::Connection,
    chunk: &[Vec<u8>],
) -> Result<usize, SqliteError> {
    if chunk.is_empty() {
        return Ok(0);
    }
    let placeholders = std::iter::repeat_n("?", chunk.len())
        .collect::<Vec<_>>()
        .join(", ");
    let has_quarantine: bool = conn
        .query_row(
            "SELECT EXISTS (
                SELECT 1 FROM oplog_db.sqlite_master
                WHERE type = 'table' AND name = 'mesh_unverified_ops'
             )",
            [],
            |row| row.get(0),
        )
        .map_err(|e| SqliteError::Other(format!("probe mesh_unverified_ops: {e}")))?;
    let quarantine_guard = if has_quarantine {
        "AND NOT EXISTS (
             SELECT 1 FROM oplog_db.mesh_unverified_ops AS q
             WHERE q.claimed_op_id = mesh_verified_ops.op_id
         )"
    } else {
        ""
    };
    conn.execute(
        &format!(
            "DELETE FROM oplog_db.mesh_verified_ops
             WHERE op_id IN ({placeholders})
               AND NOT EXISTS (
                   SELECT 1 FROM oplog_db.oplog AS o
                   WHERE o.op_id = mesh_verified_ops.op_id
               )
               {quarantine_guard}"
        ),
        rusqlite::params_from_iter(chunk.iter().map(Vec::as_slice)),
    )
    .map_err(|e| SqliteError::Other(format!("prune orphaned verified_ops: {e}")))
}

pub fn safe_relay_floor(
    conn: &rusqlite::Connection,
    local_device: &DeviceId,
    horizon: Duration,
    peer_ack_ttl: Duration,
) -> Result<CompactionBounds, SqliteError> {
    crate::sqlite::retention::safe_relay_floor_with_ttl(conn, local_device, horizon, peer_ack_ttl)
}

/// `app_config` key: seconds of applied ops the oplog keeps. Unset keeps
/// [`DEFAULT_RETENTION_HORIZON`].
pub const RETENTION_HORIZON_SECS_KEY: &str = "oplog.retention_horizon_secs";
/// `app_config` key: seconds a silent peer's ack keeps pinning compaction.
/// Unset keeps [`PEER_ACK_TTL`].
pub const PEER_ACK_TTL_SECS_KEY: &str = "oplog.peer_ack_ttl_secs";
/// The shortest horizon the key may set. A peer offline for longer than the
/// horizon has to catch up from a snapshot, so an hour is the floor.
const MIN_RETENTION_HORIZON: Duration = Duration::from_secs(60 * 60);
/// The shortest peer ack TTL the key may set.
const MIN_PEER_ACK_TTL: Duration = Duration::from_secs(10 * 60);

pub fn configured_retention_horizon(db: &impl RowSyncHost) -> Duration {
    configured_window(
        db,
        RETENTION_HORIZON_SECS_KEY,
        DEFAULT_RETENTION_HORIZON,
        MIN_RETENTION_HORIZON,
    )
}

fn configured_peer_ack_ttl(db: &impl RowSyncHost) -> Duration {
    configured_window(db, PEER_ACK_TTL_SECS_KEY, PEER_ACK_TTL, MIN_PEER_ACK_TTL)
}

fn configured_window(
    db: &impl RowSyncHost,
    key: &str,
    default: Duration,
    minimum: Duration,
) -> Duration {
    match db.get_app_config(key) {
        Ok(None) => default,
        Ok(Some(raw)) => match raw.trim().parse::<u32>() {
            Ok(secs) => Duration::from_secs(u64::from(secs)).max(minimum),
            Err(_) => {
                tracing::warn!(key, value = %raw, "oplog retention setting is not a number of seconds; using the default");
                default
            }
        },
        Err(error) => {
            tracing::warn!(key, %error, "oplog retention setting unreadable; using the default");
            default
        }
    }
}

fn delete_ops_chunk_in_txn(
    conn: &rusqlite::Connection,
    chunk: &[(OpId, i64)],
    horizon_floor: i64,
) -> Result<(usize, u64), SqliteError> {
    delete_ops_chunk_with_floor(conn, chunk, horizon_floor)
}
