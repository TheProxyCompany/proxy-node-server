//! SQLite op-log storage delegated to `proxy-node-server::sqlite::oplog`.

use std::collections::HashMap;

use crate::{DeviceId, OpId, OrderKey, SignedOp};

pub use super::oplog_heads::{demote_head, is_covered_by_pruned_head, rebuild_head, upsert_head};
use crate::sqlite::SqliteError;

pub mod pending_edges {
    use crate::OpId;
    use crate::sqlite::SqliteError;
    pub use crate::sqlite::pending_edges::PendingEdgePage;

    pub fn record_move_callback_fire(
        conn: &rusqlite::Connection,
        move_id: &str,
        resolution_op_id: &OpId,
    ) -> Result<bool, SqliteError> {
        crate::sqlite::pending_edges::record_move_callback_fire(conn, move_id, resolution_op_id)
    }

    pub fn move_callback_recorded(
        conn: &rusqlite::Connection,
        move_id: &str,
    ) -> Result<bool, SqliteError> {
        crate::sqlite::pending_edges::move_callback_recorded(conn, move_id)
    }

    pub fn undispatched_move_callbacks(
        conn: &rusqlite::Connection,
    ) -> Result<Vec<(String, OpId)>, SqliteError> {
        crate::sqlite::pending_edges::undispatched_move_callbacks(conn)
    }

    pub fn undispatched_move_callback(
        conn: &rusqlite::Connection,
        move_id: &str,
    ) -> Result<Option<OpId>, SqliteError> {
        crate::sqlite::pending_edges::undispatched_move_callback(conn, move_id)
    }

    pub fn mark_move_callback_dispatched(
        conn: &rusqlite::Connection,
        move_id: &str,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::mark_move_callback_dispatched(conn, move_id)
    }

    pub fn discard_undispatched_move_callback(
        conn: &rusqlite::Connection,
        move_id: &str,
        resolution_op_id: &OpId,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::discard_undispatched_move_callback(
            conn,
            move_id,
            resolution_op_id,
        )
    }

    pub fn buffer_pending_edge(
        conn: &rusqlite::Connection,
        endpoint_id: &str,
        edge_op_id: &OpId,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::buffer_pending_edge(conn, endpoint_id, edge_op_id)
    }

    pub fn pending_edges_for(
        conn: &rusqlite::Connection,
        endpoint_id: &str,
        limit: usize,
    ) -> Result<PendingEdgePage, SqliteError> {
        crate::sqlite::pending_edges::pending_edges_for(conn, endpoint_id, limit)
    }

    pub fn queue_pending_edge_wake(
        conn: &rusqlite::Connection,
        endpoint_id: &str,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::queue_pending_edge_wake(conn, endpoint_id)
    }

    pub fn pending_edge_wake(
        conn: &rusqlite::Connection,
        requested_endpoint: Option<&str>,
    ) -> Result<Option<(i64, String)>, SqliteError> {
        crate::sqlite::pending_edges::pending_edge_wake(conn, requested_endpoint)
    }

    pub fn rotate_pending_edge_wake(
        conn: &rusqlite::Connection,
        wake_id: i64,
        endpoint_id: &str,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::rotate_pending_edge_wake(conn, wake_id, endpoint_id)
    }

    pub fn remove_pending_edge_wake(
        conn: &rusqlite::Connection,
        wake_id: i64,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::remove_pending_edge_wake(conn, wake_id)
    }

    pub fn pending_edges_remain(
        conn: &rusqlite::Connection,
        endpoint_id: &str,
    ) -> Result<bool, SqliteError> {
        crate::sqlite::pending_edges::pending_edges_remain(conn, endpoint_id)
    }

    pub fn remove_pending_edge(
        conn: &rusqlite::Connection,
        endpoint_id: &str,
        edge_op_id: &OpId,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::remove_pending_edge(conn, endpoint_id, edge_op_id)
    }

    pub fn remove_pending_edge_all(
        conn: &rusqlite::Connection,
        edge_op_id: &OpId,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::remove_pending_edge_all(conn, edge_op_id)
    }

    pub fn remove_pending_edges_for_edge_row(
        conn: &rusqlite::Connection,
        store: &str,
        table: &str,
        edge_row_pk: &str,
    ) -> Result<(), SqliteError> {
        crate::sqlite::pending_edges::remove_pending_edges_for_edge_row(
            conn,
            store,
            table,
            edge_row_pk,
        )
    }
}

pub use crate::sqlite::oplog::{RelayCursorState, RelayStreamState};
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
    conn.prepare_cached(
        "DELETE FROM oplog_db.oplog_arrivals
         WHERE op_id = ?1
           AND NOT EXISTS (SELECT 1 FROM oplog_db.oplog WHERE op_id = ?1)",
    )
    .and_then(|mut stmt| stmt.execute(rusqlite::params![op.id.as_bytes().as_slice()]))
    .map_err(|error| SqliteError::Other(format!("prune orphaned oplog arrival: {error}")))?;
    crate::sqlite::oplog::append(conn, op, table, row_pk, origin)
}

pub fn relay_stream_state(conn: &rusqlite::Connection) -> Result<RelayStreamState, SqliteError> {
    crate::sqlite::oplog::relay_stream_state(conn)
}

pub fn relay_since(
    conn: &rusqlite::Connection,
    after: u64,
    limit: usize,
) -> Result<Vec<(u64, SignedOp)>, SqliteError> {
    crate::sqlite::oplog::relay_since(conn, after, limit)
}

pub fn relay_since_with_envelopes(
    conn: &rusqlite::Connection,
    after: u64,
    limit: usize,
) -> Result<Vec<(u64, SignedOp, Vec<u8>)>, SqliteError> {
    crate::sqlite::oplog::relay_since_with_envelopes(conn, after, limit)
}

pub fn origin_since(
    conn: &rusqlite::Connection,
    origin: &DeviceId,
    after: Option<OrderKey>,
    store: Option<&str>,
    limit: usize,
) -> Result<Vec<(OrderKey, Vec<u8>)>, SqliteError> {
    crate::sqlite::oplog::origin_since(conn, origin, after, store, limit)
}

pub fn load_relay_cursor(
    conn: &rusqlite::Connection,
    peer: &DeviceId,
) -> Result<Option<RelayCursorState>, SqliteError> {
    crate::sqlite::oplog::load_relay_cursor(conn, peer)
}

pub fn reset_relay_cursor(
    conn: &rusqlite::Connection,
    peer: &DeviceId,
    stream_epoch: [u8; 32],
    relay_seq: u64,
) -> Result<(), SqliteError> {
    crate::sqlite::oplog::reset_relay_cursor(conn, peer, stream_epoch, relay_seq)
}

pub fn save_relay_cursor(
    conn: &rusqlite::Connection,
    peer: &DeviceId,
    cursor: RelayCursorState,
) -> Result<(), SqliteError> {
    crate::sqlite::oplog::save_relay_cursor(conn, peer, cursor)
}

pub fn rotate_relay_stream_epoch(conn: &rusqlite::Connection) -> Result<(), SqliteError> {
    crate::sqlite::oplog::rotate_relay_stream_epoch(conn)
}

pub fn newest_applied(
    conn: &rusqlite::Connection,
    table: &str,
    row_pk: &str,
    exclude: &OpId,
) -> Result<Option<OrderKey>, SqliteError> {
    crate::sqlite::oplog::newest_applied(conn, table, row_pk, exclude)
}

pub fn newest_applied_in_store(
    conn: &rusqlite::Connection,
    store: &str,
    table: &str,
    row_pk: &str,
    exclude: &OpId,
) -> Result<Option<OrderKey>, SqliteError> {
    crate::sqlite::oplog::newest_applied_in_store(conn, store, table, row_pk, exclude)
}

pub fn newest_op_in_store(
    conn: &rusqlite::Connection,
    store: &str,
    table: &str,
    row_pk: &str,
    exclude: &OpId,
) -> Result<Option<(OrderKey, Vec<u8>)>, SqliteError> {
    crate::sqlite::oplog::newest_op_in_store(conn, store, table, row_pk, exclude)
}

pub fn newest_ops_in_store(
    conn: &rusqlite::Connection,
    store: &str,
    table: &str,
    row_pks: &[&str],
) -> Result<HashMap<String, Vec<u8>>, SqliteError> {
    crate::sqlite::oplog::newest_ops_in_store(conn, store, table, row_pks)
}

pub fn origin_device(
    conn: &rusqlite::Connection,
    store: &str,
    table: &str,
    row_pk: &str,
) -> Result<Option<DeviceId>, SqliteError> {
    crate::sqlite::oplog::origin_device(conn, store, table, row_pk)
}

pub fn ops_for_row_asc(
    conn: &rusqlite::Connection,
    store: &str,
    table: &str,
    row_pk: &str,
) -> Result<Vec<(OpId, Vec<u8>)>, SqliteError> {
    crate::sqlite::oplog::ops_for_row_asc(conn, store, table, row_pk)
}

pub fn load_op(conn: &rusqlite::Connection, id: &OpId) -> Result<Option<SignedOp>, SqliteError> {
    crate::sqlite::oplog::load_op(conn, id)
}

pub fn contains(conn: &rusqlite::Connection, id: &OpId) -> Result<bool, SqliteError> {
    crate::sqlite::oplog::contains(conn, id)
}

pub fn head(conn: &rusqlite::Connection) -> Result<Option<OrderKey>, SqliteError> {
    crate::sqlite::oplog::head(conn)
}

pub fn head_in_store(
    conn: &rusqlite::Connection,
    store: &str,
) -> Result<Option<OrderKey>, SqliteError> {
    crate::sqlite::oplog::head_in_store(conn, store)
}

pub fn since(
    conn: &rusqlite::Connection,
    cursor: OrderKey,
    limit: usize,
) -> Result<Vec<SignedOp>, SqliteError> {
    crate::sqlite::oplog::since(conn, cursor, limit)
}

pub fn since_in_store(
    conn: &rusqlite::Connection,
    store: &str,
    cursor: OrderKey,
    limit: usize,
) -> Result<Vec<SignedOp>, SqliteError> {
    crate::sqlite::oplog::since_in_store(conn, store, cursor, limit)
}

pub fn stats(conn: &rusqlite::Connection) -> Result<i64, SqliteError> {
    crate::sqlite::oplog::stats(conn)
}

pub fn load_cursor(conn: &rusqlite::Connection, peer: &DeviceId) -> Result<OrderKey, SqliteError> {
    crate::sqlite::oplog::load_cursor(conn, peer)
}

pub fn save_cursor(
    conn: &rusqlite::Connection,
    peer: &DeviceId,
    cursor: OrderKey,
) -> Result<(), SqliteError> {
    crate::sqlite::oplog::save_cursor(conn, peer, cursor)
}
