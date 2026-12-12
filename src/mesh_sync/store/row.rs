#[allow(unused_imports)]
use crate::mesh_sync::op::ProxyDbOpExt as _;
pub(super) use crate::sqlite::rows::FkSuspendGuard;
use crate::{OpContext, OrderKey, Store, StoreId};
use rusqlite::{OptionalExtension, params};

use super::{Mutation, NodeRowStore, ProxyDbOp, RowSyncHost, Scalar, SqliteError, store_id};

pub const DEVICE_LOCAL_TABLES: &[&str] = &[
    "worksites",
    "worksite_pool",
    "startable_roots",
    "ask_nonces",
    "move_proposers",
    "seat_runtimes",
    "seat_deliveries",
    "resource_leases",
];

pub fn thread_conversation_id(op: &ProxyDbOp) -> Option<String> {
    match op.table.as_str() {
        "conversations" => Some(op.row_pk()),
        "conversation_participants" | "items" | "sequences" => match &op.mutation {
            Mutation::Upsert { columns } => {
                columns
                    .iter()
                    .find_map(|column| match (column.name.as_str(), &column.value) {
                        ("conversation_id", Scalar::Text(id)) => Some(id.clone()),
                        _ => None,
                    })
            }
            Mutation::Delete => None,
        },
        _ => None,
    }
}

impl<H: RowSyncHost> Store for NodeRowStore<H> {
    type Op = ProxyDbOp;
    type Error = SqliteError;

    fn store_id(&self) -> StoreId {
        store_id()
    }

    fn encode(&self, op: &ProxyDbOp) -> Result<Vec<u8>, SqliteError> {
        op.encode()
    }

    fn decode(&self, payload: &[u8]) -> Result<ProxyDbOp, SqliteError> {
        ProxyDbOp::decode(payload)
    }

    fn apply(&mut self, ctx: OpContext<'_>, op: ProxyDbOp) -> Result<(), SqliteError> {
        let prepared_close =
            super::close_gate::prepare_direct_apply_close(&self.db, &op, ctx.order_key)?;
        let fk = crate::mesh_sync::conversation_image::fk_guard(
            self.db.sqlite_conn(),
            &op,
            ctx.order_key,
        )?;
        let applied_op = self.db.with_immediate_transaction("mesh_apply", || {
            let conn = self.db.sqlite_conn();
            let mut op = resolve_row(conn, op)?;
            if incoming_cdn_suppressed(conn, &op)? {
                return Ok(None);
            }
            let sequence_owner = sequence_owner_before_write(conn, &op)?;
            let applied = write_row_if_newer(&self.db, conn, &mut op, ctx.order_key)?;
            if applied {
                notify_row_written(&self.db, &op, sequence_owner)?;
            }
            Ok(applied.then_some(op))
        })?;
        drop(fk);
        if let Some(op) = applied_op {
            if let Some(prepared) = &prepared_close {
                self.db.release_conversation_close(prepared);
            }
            self.db.after_row_committed(&op);
            if let Some(conversation_id) = thread_conversation_id(&op) {
                self.db.notify_thread_updated(&conversation_id);
            }
        }
        Ok(())
    }
}

pub(super) fn sequence_owner_before_write(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
) -> Result<Option<String>, SqliteError> {
    match (op.table.as_str(), &op.mutation) {
        ("sequences", Mutation::Upsert { columns }) => {
            Ok(columns
                .iter()
                .find_map(|column| match (column.name.as_str(), &column.value) {
                    ("conversation_id", Scalar::Text(id)) => Some(id.clone()),
                    _ => None,
                }))
        }
        ("sequences", Mutation::Delete) => conn
            .query_row(
                "SELECT conversation_id FROM sequences WHERE id = ?1",
                params![op.row_pk()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| {
                SqliteError::Other(format!("sequence delete conversation lookup: {error}"))
            }),
        _ => Ok(None),
    }
}

pub(super) fn notify_row_written(
    host: &impl RowSyncHost,
    op: &ProxyDbOp,
    sequence_owner: Option<String>,
) -> Result<(), SqliteError> {
    let owner = if op.table == "conversations" && matches!(op.mutation, Mutation::Upsert { .. }) {
        host.sqlite_conn()
            .query_row(
                "SELECT conversation_id FROM sequences WHERE conversation_id = ?1 LIMIT 1",
                [op.row_pk()],
                |row| row.get(0),
            )
            .optional()?
    } else {
        sequence_owner
    };
    host.on_row_written_in_txn(op, owner.as_deref())
}

pub(super) fn incoming_cdn_suppressed(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
) -> Result<bool, SqliteError> {
    if !matches!(op.table.as_str(), "agents" | "agent_loadouts") {
        return Ok(false);
    }
    let Mutation::Upsert { columns } = &op.mutation else {
        return Ok(false);
    };
    if !columns
        .iter()
        .any(|col| col.name == "source" && matches!(&col.value, Scalar::Text(v) if v == "cdn"))
    {
        return Ok(false);
    }
    if op.table == "agent_loadouts" {
        let text = |name: &str| {
            columns.iter().find_map(|col| match &col.value {
                Scalar::Text(value) if col.name == name => Some(value.as_str()),
                _ => None,
            })
        };
        return Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_loadouts WHERE source != 'cdn'
             AND (id = ?1 OR (agent_id = ?2 AND name = ?3)))",
            params![op.row_pk(), text("agent_id"), text("name")],
            |row| row.get(0),
        )?);
    }
    Ok(conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM {} WHERE id = ?1 AND source != 'cdn')",
            op.table
        ),
        [op.row_pk()],
        |row| row.get(0),
    )?)
}

pub(super) fn resolve_row(
    conn: &rusqlite::Connection,
    op: ProxyDbOp,
) -> Result<ProxyDbOp, SqliteError> {
    if incoming_cdn_suppressed(conn, &op)? {
        return Ok(op);
    }
    crate::mesh_sync::natural_keys::resolve(conn, op)
}

pub(super) fn needs_post_commit(op: &ProxyDbOp) -> bool {
    matches!(
        op.table.as_str(),
        "agents"
            | "agent_loadouts"
            | "loadout_skills"
            | "loadout_skillsets"
            | "skillsets"
            | "skillset_skills"
            | "app_config"
    )
}

pub(super) fn write_row_if_newer(
    host: &impl RowSyncHost,
    conn: &rusqlite::Connection,
    op: &mut ProxyDbOp,
    order_key: OrderKey,
) -> Result<bool, SqliteError> {
    if op.table == "conversations" {
        return crate::mesh_sync::conversation_image::write(conn, op, order_key);
    }
    let op: &ProxyDbOp = op;
    if op.table == "app_config" && host.is_replicated_app_config_key(&op.row_pk()) {
        let valid_avatar_upsert = match &op.mutation {
            Mutation::Upsert { columns } => columns.iter().any(|col| {
                col.name == "value"
                    && matches!(&col.value, Scalar::Text(v) if v.trim().starts_with("proxy://content/"))
            }),
            Mutation::Delete => false,
        };
        if !valid_avatar_upsert {
            return Ok(false);
        }
    }
    let local_cols = crate::mesh_sync::emit::device_local_columns(&op.table);
    let sanitized;
    let effective_op = if !local_cols.is_empty() {
        if let Mutation::Upsert { columns } = &op.mutation {
            let mut filtered = columns.clone();
            filtered.retain(|col| !local_cols.contains(&col.name.as_str()));
            if filtered
                .iter()
                .all(|col| op.key.iter().any(|key_field| key_field.col == col.name))
            {
                return Ok(false);
            }
            sanitized = ProxyDbOp {
                table: op.table.clone(),
                key: op.key.clone(),
                mutation: Mutation::Upsert { columns: filtered },
            };
            &sanitized
        } else {
            op
        }
    } else {
        op
    };
    let applied = crate::sqlite::rows::write_row_if_newer(
        conn,
        crate::mesh_sync::op::STORE_ID,
        effective_op,
        order_key,
        DEVICE_LOCAL_TABLES,
    )?;
    if applied
        && op.table == "party_files"
        && let Some((party_id, path)) = op.row_pk().split_once('\u{1f}')
    {
        let is_delete = matches!(&op.mutation, Mutation::Delete);
        host.on_party_file_written_in_txn(conn, party_id, path, is_delete)?;
    }
    Ok(applied)
}

pub fn write_row_for_test(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
) -> Result<bool, SqliteError> {
    crate::sqlite::rows::write_row(conn, op, DEVICE_LOCAL_TABLES)
}
