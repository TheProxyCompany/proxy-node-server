#[allow(unused_imports)]
use crate::mesh_sync::op::ProxyDbOpExt as _;
pub(super) use crate::sqlite::rows::FkSuspendGuard;
use crate::{OpContext, OrderKey, Store, StoreId};
use rusqlite::{OptionalExtension, params};

use super::agent_binding::{AgentDeviceIdPolicy, agent_device_id_policy};
use super::{Mutation, NodeRowStore, ProxyDbOp, RowSyncHost, Scalar, SqliteError, store_id};

use crate::mesh_sync::reconcile_rows::{remote_op_allowed, remote_writable_tables};
use crate::sqlite::rows::RowWrite;

pub(super) fn admits(
    host: &impl RowSyncHost,
    op: &ProxyDbOp,
    signer: &crate::DeviceId,
) -> Result<bool, SqliteError> {
    let conn = host.sqlite_conn();
    Ok(
        remote_op_allowed(op, |name| host.is_replicated_app_config_key(name))
            && crate::sqlite::rows::matches_local_schema(conn, op, op.table != "conversations")?
            && agent_device_id_policy(conn, op, signer)? != AgentDeviceIdPolicy::Refuse
            && !incoming_cdn_suppressed(conn, op)?
            && !only_device_local_changes(op),
    )
}

fn only_device_local_changes(op: &ProxyDbOp) -> bool {
    let local = crate::mesh_sync::emit::device_local_columns(&op.table);
    !local.is_empty()
        && matches!(&op.mutation, Mutation::Upsert { columns } if columns.iter().all(|column| local.contains(&column.name.as_str()) || op.key.iter().any(|field| field.col == column.name)))
}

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

pub(super) fn thread_conversation_ids(conn: &rusqlite::Connection, op: &ProxyDbOp) -> Vec<String> {
    if op.table == "items" {
        let mut ids = Vec::new();
        if let Ok(mut stmt) =
            conn.prepare_cached("SELECT DISTINCT conversation_id FROM sequences WHERE item_id = ?1")
            && let Ok(rows) = stmt.query_map(params![op.row_pk()], |row| row.get::<_, String>(0))
        {
            for id in rows.flatten() {
                if !id.is_empty() {
                    ids.push(id);
                }
            }
        }
        return ids;
    }
    thread_conversation_id(op).into_iter().collect()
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
        if !admits(&self.db, &op, &ctx.order_key.device)? {
            return Ok(());
        }
        let prepared_close =
            super::close_gate::prepare_direct_apply_close(&self.db, &op, ctx.order_key)?;
        let fk = crate::mesh_sync::conversation_image::fk_guard(
            self.db.sqlite_conn(),
            &op,
            ctx.order_key,
        )?;
        let applied_op = self.db.with_immediate_transaction("mesh_apply", || {
            let conn = self.db.sqlite_conn();
            crate::sqlite::rows::with_row_savepoint(
                conn,
                || {
                    let mut op = resolve_row(conn, op)?;
                    if incoming_cdn_suppressed(conn, &op)? {
                        return Ok((RowWrite::Refused, op));
                    }
                    let sequence_owner = sequence_owner_before_write(conn, &op)?;
                    let result = write_row_if_newer(&self.db, conn, &mut op, ctx.order_key)?;
                    if result == RowWrite::Changed {
                        notify_row_written(&self.db, &op, sequence_owner)?;
                    }
                    Ok((result, op))
                },
                // An unchanged row still keeps the conversation registers its op advanced.
                |(result, _)| *result != RowWrite::Refused,
            )
        })?;
        drop(fk);
        if let (RowWrite::Changed, op) = applied_op {
            if let Some(prepared) = &prepared_close {
                self.db.release_conversation_close(prepared);
            }
            self.db.after_row_committed(&op);
            for conversation_id in thread_conversation_ids(self.db.sqlite_conn(), &op) {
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

pub(super) fn canonical_row(
    conn: &rusqlite::Connection,
    row: &ProxyDbOp,
) -> Result<Option<ProxyDbOp>, SqliteError> {
    super::external_row_ids::canonicalize_remote_op(conn, row)?
        .map(|op| resolve_row(conn, op))
        .transpose()
}

pub(super) fn preview_row(
    conn: &rusqlite::Connection,
    row: &ProxyDbOp,
) -> Result<Option<ProxyDbOp>, SqliteError> {
    crate::sqlite::rows::with_row_savepoint(conn, || canonical_row(conn, row), |_| false)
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
) -> Result<RowWrite, SqliteError> {
    let agent_policy = agent_device_id_policy(conn, op, &order_key.device)?;
    if !remote_op_allowed(op, |name| host.is_replicated_app_config_key(name))
        || agent_policy == AgentDeviceIdPolicy::Refuse
        || only_device_local_changes(op)
    {
        return Ok(RowWrite::Refused);
    }
    if op.table == "conversations" {
        return write_conversation(host, conn, op, order_key);
    }
    let op: &ProxyDbOp = op;
    let local_cols = crate::mesh_sync::emit::device_local_columns(&op.table);
    let strip_device_id = agent_policy == AgentDeviceIdPolicy::StripDeviceId;
    let sanitized;
    let effective_op = if (!local_cols.is_empty() || strip_device_id)
        && let Mutation::Upsert { columns } = &op.mutation
    {
        let mut filtered = columns.clone();
        filtered.retain(|col| {
            !local_cols.contains(&col.name.as_str())
                && !(strip_device_id && col.name.eq_ignore_ascii_case("device_id"))
        });
        sanitized = ProxyDbOp {
            table: op.table.clone(),
            key: op.key.clone(),
            mutation: Mutation::Upsert { columns: filtered },
        };
        &sanitized
    } else {
        op
    };
    if let Some(result) = super::address_connection::intercept_row_write(conn, effective_op)? {
        return Ok(result);
    }
    let applied = crate::sqlite::rows::project_row_if_newer(
        conn,
        crate::mesh_sync::op::STORE_ID,
        effective_op,
        order_key,
        remote_writable_tables(),
    )?;
    if applied == RowWrite::Changed
        && op.table == "party_files"
        && let Some((party_id, path)) = op.row_pk().split_once('\u{1f}')
    {
        let is_delete = matches!(&op.mutation, Mutation::Delete);
        host.on_party_file_written_in_txn(conn, party_id, path, is_delete)?;
    }
    Ok(applied)
}

/// The row holds the image its registers materialize, and `op` leaves as that
/// image. The signed op still decides whether a running child stays open and
/// how far an older archive advances.
fn write_conversation(
    host: &impl RowSyncHost,
    conn: &rusqlite::Connection,
    op: &mut ProxyDbOp,
    order_key: OrderKey,
) -> Result<RowWrite, SqliteError> {
    use super::subagent_archive::{archived_scope, keep_local_open, single_child};
    let signed = op.clone();
    if !crate::mesh_sync::conversation_image::project(conn, op, order_key)? {
        return Ok(RowWrite::Unchanged);
    }
    let write =
        |row: &ProxyDbOp| crate::sqlite::rows::project_row(conn, row, remote_writable_tables());
    if (single_child(conn, &signed)? || single_child(conn, op)?)
        && keep_local_open(conn, &op.row_pk(), |id| host.is_conversation_closing(id))?
    {
        let result = crate::sqlite::rows::with_row_savepoint(conn, || write(op), |_| false)?;
        return Ok(if result == RowWrite::Refused {
            result
        } else {
            RowWrite::Unchanged
        });
    }
    if let (Some(scope), Mutation::Upsert { columns }) =
        (archived_scope(conn, op)?, &mut op.mutation)
    {
        scope.preserve(columns);
    }
    let result = write(op)?;
    if result != RowWrite::Refused
        && let Mutation::Upsert { columns } = &signed.mutation
        && !super::close_gate::is_newer_than_applied(conn, &signed, order_key)?
        && let Some(scope) = archived_scope(conn, &signed)?
        && scope.apply_older(conn, &signed.row_pk(), columns)?
    {
        return Ok(RowWrite::Changed);
    }
    Ok(result)
}

pub(super) enum Candidate {
    Covered,
    Waiting,
    Evaluated(ProxyDbOp, RowWrite, Option<String>),
}

pub(super) fn project_candidate(
    host: &impl RowSyncHost,
    signed: &crate::SignedOp,
    decoded: &ProxyDbOp,
    origin: i64,
    already_logged: bool,
    check_pruned: bool,
) -> Result<Candidate, SqliteError> {
    let conn = host.sqlite_conn();
    let candidate = crate::sqlite::rows::with_row_savepoint(
        conn,
        || {
            let materialized = canonical_row(conn, decoded)?;
            if check_pruned {
                let row = materialized.as_ref().unwrap_or(decoded);
                if crate::mesh_sync::conversation_image::covered(conn, row, signed.order_key())?
                    && !super::subagent_archive::advances_archive(conn, materialized.as_ref())?
                {
                    return Ok(Candidate::Covered);
                }
            }
            let Some(mut row) = materialized else {
                return Ok(Candidate::Waiting);
            };
            let sequence_owner = sequence_owner_before_write(conn, &row)?;
            let result = project_and_log_row(
                host,
                signed,
                &mut row,
                signed.order_key(),
                origin,
                already_logged,
            )?;
            Ok(Candidate::Evaluated(row, result, sequence_owner))
        },
        |candidate| {
            matches!(
                candidate,
                Candidate::Evaluated(_, RowWrite::Changed | RowWrite::Unchanged, _)
            )
        },
    )?;
    if already_logged && matches!(candidate, Candidate::Evaluated(_, RowWrite::Refused, _)) {
        super::classify::retract_logged_op(conn, &signed.id)?;
    }
    Ok(candidate)
}

fn project_and_log_row(
    host: &impl RowSyncHost,
    signed: &crate::SignedOp,
    op: &mut ProxyDbOp,
    order_key: OrderKey,
    origin: i64,
    already_logged: bool,
) -> Result<RowWrite, SqliteError> {
    let conn = host.sqlite_conn();
    let result = if incoming_cdn_suppressed(conn, op)? {
        RowWrite::Refused
    } else {
        write_row_if_newer(host, conn, op, order_key)?
    };
    if !already_logged {
        if result != RowWrite::Refused {
            super::oplog::append(conn, signed, &op.table, &op.row_pk(), origin)?;
            conn.prepare_cached(
                "INSERT OR IGNORE INTO oplog_db.mesh_verified_ops (op_id, envelope_sha256)
                SELECT p.op_id, p.verified_digest FROM oplog_db.external_row_pending_ops p
                JOIN oplog_db.oplog o ON o.op_id = p.op_id AND o.envelope = p.envelope
                WHERE p.op_id = ?1 AND p.verified_digest IS NOT NULL",
            )?
            .execute([signed.id.as_bytes().as_slice()])?;
        }
    } else if result != RowWrite::Refused {
        conn.prepare_cached(
            "UPDATE oplog_db.oplog SET table_name = ?1, row_pk = ?2, applied = 1 WHERE op_id = ?3",
        )?
        .execute(params![
            &op.table,
            op.row_pk(),
            signed.id.as_bytes().as_slice()
        ])?;
        super::oplog::upsert_head(conn, signed, &op.table, &op.row_pk())?;
    }
    Ok(result)
}
