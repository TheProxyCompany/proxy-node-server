pub use super::oplog_heads::{demote_head, is_covered_by_pruned_head, rebuild_head, upsert_head};
use crate::SignedOp;
use crate::sqlite::SqliteError;
pub use crate::sqlite::oplog::{
    RelayCursorState, RelayStreamState, contains, head, head_in_store, load_cursor, load_op,
    load_relay_cursor, newest_applied, newest_applied_in_store, newest_op_in_store,
    newest_ops_in_store, ops_for_row_asc, origin_device, origin_since, relay_since,
    relay_since_with_envelopes, relay_stream_state, reset_relay_cursor, rotate_relay_stream_epoch,
    save_cursor, save_relay_cursor, since, since_in_store, stats,
};
pub use crate::sqlite::pending_edges;
pub use pending_edges::discard_undispatched_move_callback;
pub use pending_edges::{
    PendingEdgePage, buffer_pending_edge, mark_move_callback_dispatched, move_callback_recorded,
    pending_edge_wake, pending_edges_for, pending_edges_remain, queue_pending_edge_wake,
    record_move_callback_fire, remove_pending_edge, remove_pending_edge_all,
    remove_pending_edge_wake, remove_pending_edges_for_edge_row, rotate_pending_edge_wake,
    undispatched_move_callback, undispatched_move_callbacks,
};

pub fn append(
    conn: &rusqlite::Connection,
    op: &SignedOp,
    table: &str,
    row_pk: &str,
    origin: i64,
) -> Result<bool, SqliteError> {
    append_envelope(conn, op, table, row_pk, origin, true)
}

pub(crate) fn append_pending(
    conn: &rusqlite::Connection,
    op: &SignedOp,
    table: &str,
    row_pk: &str,
    origin: i64,
) -> Result<bool, SqliteError> {
    append_envelope(conn, op, table, row_pk, origin, false)
}

fn append_envelope(
    conn: &rusqlite::Connection,
    op: &SignedOp,
    table: &str,
    row_pk: &str,
    origin: i64,
    applied: bool,
) -> Result<bool, SqliteError> {
    conn.prepare_cached(
        "DELETE FROM oplog_db.oplog_arrivals
         WHERE op_id = ?1
           AND NOT EXISTS (SELECT 1 FROM oplog_db.oplog WHERE op_id = ?1)",
    )
    .and_then(|mut stmt| stmt.execute(rusqlite::params![op.id.as_bytes().as_slice()]))
    .map_err(|error| SqliteError::Other(format!("prune orphaned oplog arrival: {error}")))?;
    crate::sqlite::oplog::append_with_projection(conn, op, table, row_pk, origin, applied)
}
