//! Per-origin high-water marks and peer acknowledgments.

use crate::mesh_sync::host::MeshDbHost;
use crate::sqlite::SqliteError;
use crate::{DeviceId, OrderKey, SignedOp};

pub use crate::sqlite::coverage::{
    COVERAGE_PRIMED_KEY, CoverageVector, ORIGIN_INDEX_DDL, PRIME_CHUNK, wait_for_trellis_sweep,
};

pub fn is_primed(conn: &rusqlite::Connection) -> Result<bool, SqliteError> {
    crate::sqlite::coverage::is_primed(conn)
}

pub fn local_coverage(conn: &rusqlite::Connection) -> Result<CoverageVector, SqliteError> {
    crate::sqlite::coverage::local_coverage(conn)
}

pub fn advance_local_coverage(
    conn: &rusqlite::Connection,
    origin: &DeviceId,
    key: OrderKey,
) -> Result<(), SqliteError> {
    crate::sqlite::coverage::advance_local_coverage(conn, origin, key)
}

pub fn note_own_op(conn: &rusqlite::Connection, op: &SignedOp) -> Result<(), SqliteError> {
    crate::sqlite::coverage::note_own_op(conn, op)
}

pub fn prime_from_local_log<D: MeshDbHost>(db: &D) -> Result<usize, SqliteError> {
    let conn = db.sqlite_conn();
    let started = std::time::Instant::now();
    if crate::sqlite::coverage::ensure_origin_index(conn)? {
        tracing::info!(
            elapsed_secs = started.elapsed().as_secs(),
            "Mesh origin index built"
        );
    }
    let origins = crate::sqlite::coverage::list_distinct_origins(conn)?;
    let mut primed = 0usize;
    for chunk in origins.chunks(PRIME_CHUNK) {
        primed += db.with_immediate_transaction("origin coverage priming", || {
            crate::sqlite::coverage::prime_origins_chunk_in_txn(db.sqlite_conn(), chunk)
        })?;
    }
    crate::sqlite::coverage::mark_coverage_primed(conn)?;
    Ok(primed)
}

pub fn record_peer_ack(
    conn: &rusqlite::Connection,
    peer: &DeviceId,
    epoch: &[u8; 32],
    seq: u64,
) -> Result<(), SqliteError> {
    crate::sqlite::coverage::record_peer_ack(conn, peer, epoch, seq)
}

pub fn current_stream_epoch(conn: &rusqlite::Connection) -> Result<[u8; 32], SqliteError> {
    crate::sqlite::coverage::current_stream_epoch(conn)
}

pub fn min_peer_ack(
    conn: &rusqlite::Connection,
    local_device: &DeviceId,
    current_epoch: &[u8; 32],
    dormant_before: Option<&str>,
) -> Result<Option<u64>, SqliteError> {
    crate::sqlite::coverage::min_peer_ack(conn, local_device, current_epoch, dormant_before)
}

pub fn origins(conn: &rusqlite::Connection) -> Result<Vec<DeviceId>, SqliteError> {
    crate::sqlite::coverage::origins(conn)
}
