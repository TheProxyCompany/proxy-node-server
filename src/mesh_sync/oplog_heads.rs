//! Materialized LWW winner per `(store, table, row_pk)` delegated to `proxy-node-server`.

use crate::{OpId, OrderKey, SignedOp};
use rusqlite::{OptionalExtension, params};

use crate::sqlite::SqliteError;

pub fn upsert_head(
    conn: &rusqlite::Connection,
    op: &SignedOp,
    table: &str,
    row_pk: &str,
) -> Result<(), SqliteError> {
    crate::sqlite::oplog_heads::upsert_head(conn, op, table, row_pk)
}

pub fn demote_head(conn: &rusqlite::Connection, op_id: &OpId) -> Result<(), SqliteError> {
    crate::sqlite::oplog_heads::demote_head(conn, op_id)
}

pub fn rebuild_head(
    conn: &rusqlite::Connection,
    store: &str,
    table: &str,
    row_pk: &str,
) -> Result<(), SqliteError> {
    crate::sqlite::oplog_heads::rebuild_head(conn, store, table, row_pk)
}

/// Whether `(store, table, row_pk)` already holds a materialized head in
/// `oplog_heads` at or above `order_key` whose historical `oplog` backing was
/// horizon-pruned (either the head op itself was pruned from `oplog`, or the
/// incoming op's wall-clock HLC lies past `DEFAULT_RETENTION_HORIZON` below the
/// current head). Prevents periodic `sweep_store("trellis")` and peer replays
/// from re-appending horizon-pruned ops into `oplog` and `oplog_arrivals`.
pub fn is_covered_by_pruned_head(
    conn: &rusqlite::Connection,
    store: &str,
    table: &str,
    row_pk: &str,
    order_key: OrderKey,
) -> Result<bool, SqliteError> {
    let head: Option<(i64, Vec<u8>, Vec<u8>, bool)> = conn
        .prepare_cached(
            "SELECT h.hlc, h.device_id, h.op_id,
                    EXISTS (SELECT 1 FROM oplog_db.oplog AS o WHERE o.op_id = h.op_id)
             FROM oplog_db.oplog_heads AS h
             WHERE h.store_id = ?1 AND h.table_name = ?2 AND row_pk = ?3",
        )
        .and_then(|mut stmt| {
            stmt.query_row(params![store, table, row_pk], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .optional()
        })
        .map_err(|e| SqliteError::Other(format!("probe covered oplog head: {e}")))?;
    let Some((h_hlc, h_dev, h_op, head_in_oplog)) = head else {
        return Ok(false);
    };
    let incoming = (
        order_key.hlc.0 as i64,
        order_key.device.as_bytes().as_slice(),
        order_key.op_id.as_bytes().as_slice(),
    );
    let stored = (h_hlc, h_dev.as_slice(), h_op.as_slice());
    if incoming > stored {
        return Ok(false);
    }
    if !head_in_oplog {
        return Ok(true);
    }
    let op_secs = (order_key.hlc.0 >> 32) as i64;
    if op_secs <= 0 {
        return Ok(false);
    }
    let cutoff_secs = chrono::Utc::now().timestamp()
        - crate::sqlite::retention::DEFAULT_RETENTION_HORIZON.as_secs() as i64;
    Ok(incoming < stored && op_secs <= cutoff_secs)
}
