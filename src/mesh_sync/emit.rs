//! Op emission in the business transaction delegated to `crate::sqlite::rows`.

#[allow(unused_imports)]
use super::op::ProxyDbOpExt as _;

pub use crate::sqlite::rows::{OpBatch, image_matches, material_image_matches};
use crate::{DeviceIdentity, ENVELOPE_VERSION, NodeClock, OpBody, SignedOp};

use super::op::{Column, Mutation, ORIGIN_LOCAL, ProxyDbOp, STORE_ID, row_pk_of, store_id};
use super::oplog;
use crate::sqlite::SqliteError;

pub const EXCLUDE_NONE: crate::OpId = crate::OpId::from_bytes([0; 32]);

pub fn volatile_columns(table: &str) -> &'static [&'static str] {
    match table {
        "agents" => &["updated_at", "pending_update"],
        "agent_loadouts" | "skillsets" | "party_files" | "widget_files" | "app_config" => {
            &["updated_at"]
        }
        "harnesses" => &["configured_binary_path", "updated_at"],
        "thread_source_endpoints" => &["last_synced_at"],
        "proxy_connections" | "address_connections" => &["last_used_at"],
        "conversations" => &["message_count", "last_message_at", "updated_at"],
        _ => &[],
    }
}

/// Columns that are strictly machine-local and must never be emitted onto the
/// mesh or overwritten by incoming peer ops.
pub fn device_local_columns(table: &str) -> &'static [&'static str] {
    match table {
        "harnesses" => &["configured_binary_path"],
        _ => &[],
    }
}

pub fn strip_device_local_columns(table: &str, columns: &mut Vec<Column>) {
    if table == "conversations" {
        super::conversation_image::local_bearer(columns, None);
    }
    let local = device_local_columns(table);
    if !local.is_empty() {
        columns.retain(|col| !local.contains(&col.name.as_str()));
    }
}

pub fn upsert_covered_by_newest(
    conn: &rusqlite::Connection,
    table: &str,
    key: &[(&str, &str)],
    live: &[Column],
) -> Result<bool, SqliteError> {
    let mut sanitized;
    let live = if table == "conversations" {
        sanitized = live.to_vec();
        strip_device_local_columns(table, &mut sanitized);
        sanitized.as_slice()
    } else {
        live
    };
    match newest_mutation(conn, table, key)? {
        Some(Mutation::Upsert { columns: logged }) => Ok(material_image_matches(
            &logged,
            live,
            volatile_columns(table),
        )),
        _ => Ok(false),
    }
}

pub fn delete_covered_by_newest(
    conn: &rusqlite::Connection,
    table: &str,
    key: &[(&str, &str)],
) -> Result<bool, SqliteError> {
    Ok(matches!(
        newest_mutation(conn, table, key)?,
        Some(Mutation::Delete)
    ))
}

fn newest_mutation(
    conn: &rusqlite::Connection,
    table: &str,
    key: &[(&str, &str)],
) -> Result<Option<Mutation>, SqliteError> {
    let row_pk = row_pk_of(key);
    if table == "conversations"
        && let Some(projected) = super::conversation_image::projected_mutation(conn, &row_pk)?
    {
        return Ok(Some(projected));
    }
    let newest = oplog::newest_op_in_store(conn, STORE_ID, table, &row_pk, &EXCLUDE_NONE)?;
    newest
        .map(|(_, payload)| {
            if payload.is_empty() {
                Ok(Mutation::Upsert {
                    columns: Vec::new(),
                })
            } else {
                Ok(ProxyDbOp::decode(&payload)?.mutation)
            }
        })
        .transpose()
}

pub fn read_row_image(
    conn: &rusqlite::Connection,
    table: &str,
    id_col: &str,
    id: &str,
) -> Result<Option<Vec<Column>>, SqliteError> {
    crate::sqlite::rows::read_row_image(conn, table, id_col, id)
}

pub fn read_row_image_keyed(
    conn: &rusqlite::Connection,
    table: &str,
    key: &[(&str, &str)],
) -> Result<Option<Vec<Column>>, SqliteError> {
    crate::sqlite::rows::read_row_image_keyed(conn, table, key)
}

pub fn emit(
    conn: &rusqlite::Connection,
    identity: &DeviceIdentity,
    clock: &NodeClock,
    batch: &OpBatch,
) -> Result<(), SqliteError> {
    let mut dependency_updates = Vec::new();
    for record in &batch.records {
        if !super::reconcile_rows::remote_op_allowed(
            record,
            super::reconcile_rows::replicated_avatar_key,
        ) {
            continue;
        }
        let mut sanitized;
        let record = if record.table == "conversations" {
            sanitized = record.clone();
            if let Mutation::Upsert { columns } = &mut sanitized.mutation {
                strip_device_local_columns(&record.table, columns);
            }
            &sanitized
        } else {
            record
        };
        let payload = record
            .encode_bytes()
            .map_err(|e| SqliteError::Other(format!("encode proxydb op: {e}")))?;
        let row_pk = record.row_pk();
        // The row is written locally whether or not its op is logged, so a
        // replay waiting on it is woken either way.
        if matches!(&record.mutation, Mutation::Upsert { .. }) {
            dependency_updates.push((record.table.clone(), row_pk.clone()));
        }
        if payload.len() > crate::MAX_OP_PAYLOAD_BYTES {
            tracing::error!(
                table = %record.table,
                row_pk = %row_pk,
                payload_bytes = payload.len(),
                max_bytes = crate::MAX_OP_PAYLOAD_BYTES,
                "oversized row op skipped from mesh oplog; local write preserved"
            );
            continue;
        }
        let body = OpBody {
            v: ENVELOPE_VERSION,
            hlc: clock.now(),
            device: identity.device_id(),
            store: store_id(),
            payload,
        };
        let signed = SignedOp::seal(body, identity)
            .map_err(|e| SqliteError::Other(format!("seal proxydb op: {e}")))?;
        if record.table == "conversations" {
            super::conversation_image::record_local(conn, record, signed.order_key())?;
        }
        oplog::append_prepared(conn, &signed, &record.table, &row_pk, ORIGIN_LOCAL)?;
    }
    dependency_updates.sort();
    dependency_updates.dedup();
    super::store::enqueue_pending_wakes(conn, &dependency_updates)?;
    Ok(())
}
