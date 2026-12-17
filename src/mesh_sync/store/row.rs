#[allow(unused_imports)]
use crate::mesh_sync::op::ProxyDbOpExt as _;
pub(super) use crate::sqlite::rows::FkSuspendGuard;
use crate::{OpContext, OrderKey, Store, StoreId};
use rusqlite::{OptionalExtension, params};

use super::{Mutation, NodeRowStore, ProxyDbOp, RowSyncHost, Scalar, SqliteError, store_id};

use crate::mesh_sync::reconcile_rows::{remote_op_allowed, remote_writable_tables};
use crate::sqlite::rows::RowWrite;

pub(super) fn admits(host: &impl RowSyncHost, op: &ProxyDbOp) -> Result<bool, SqliteError> {
    let conn = host.sqlite_conn();
    Ok(
        remote_op_allowed(op, |name| host.is_replicated_app_config_key(name))
            && crate::sqlite::rows::matches_local_schema(conn, op)?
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
        if !admits(&self.db, &op)? {
            return Ok(());
        }
        let prepared_close =
            super::close_gate::prepare_direct_apply_close(&self.db, &op, ctx.order_key)?;
        let fk = FkSuspendGuard::for_mutation(self.db.sqlite_conn(), &op.mutation)?;
        let applied_op = self.db.with_immediate_transaction("mesh_apply", || {
            let conn = self.db.sqlite_conn();
            crate::sqlite::rows::with_row_savepoint(
                conn,
                || {
                    let op = resolve_row(conn, op)?;
                    if incoming_cdn_suppressed(conn, &op)? {
                        return Ok(None);
                    }
                    let stats_conversation = stats_refresh_conversation_id(conn, &op)?;
                    let applied = write_row_if_newer(&self.db, conn, &op, ctx.order_key)?
                        == RowWrite::Changed;
                    if applied {
                        self.db
                            .on_row_written_in_txn(&op, stats_conversation.as_deref())?;
                    }
                    Ok(applied.then_some(op))
                },
                Option::is_some,
            )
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

pub(super) fn stats_refresh_conversation_id(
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
        ("conversations", Mutation::Upsert { .. }) => {
            let id = op.row_pk();
            let has_local_rows = conn
                .query_row(
                    "SELECT 1 FROM sequences WHERE conversation_id = ?1 LIMIT 1",
                    params![&id],
                    |_| Ok(()),
                )
                .optional()
                .map_err(|error| {
                    SqliteError::Other(format!("conversation stats presence lookup: {error}"))
                })?
                .is_some();
            Ok(has_local_rows.then_some(id))
        }
        _ => Ok(None),
    }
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
    op: &ProxyDbOp,
    order_key: OrderKey,
) -> Result<RowWrite, SqliteError> {
    if !remote_op_allowed(op, |name| host.is_replicated_app_config_key(name))
        || only_device_local_changes(op)
    {
        return Ok(RowWrite::Refused);
    }
    let project = |row: &ProxyDbOp| {
        crate::sqlite::rows::project_row_if_newer(
            conn,
            crate::mesh_sync::op::STORE_ID,
            row,
            order_key,
            remote_writable_tables(),
        )
    };
    if super::subagent_archive::single_child(conn, op)?
        && super::subagent_archive::keep_local_open(conn, &op.row_pk(), |id| {
            host.is_conversation_closing(id)
        })?
    {
        let result = crate::sqlite::rows::with_row_savepoint(conn, || project(op), |_| false)?;
        return Ok(if result == RowWrite::Refused {
            result
        } else {
            RowWrite::Unchanged
        });
    }
    let scope = super::subagent_archive::archived_scope(conn, op)?;
    if let (Some(scope), Mutation::Upsert { columns }) = (&scope, &op.mutation)
        && !super::close_gate::is_newer_than_applied(conn, op, order_key)?
    {
        let result = project(op)?;
        return Ok(
            if result != RowWrite::Refused && scope.apply_older(conn, &op.row_pk(), columns)? {
                RowWrite::Changed
            } else {
                result
            },
        );
    }
    let local_cols = crate::mesh_sync::emit::device_local_columns(&op.table);
    let sanitized;
    let effective_op = if !local_cols.is_empty() || scope.is_some() {
        if let Mutation::Upsert { columns } = &op.mutation {
            let mut filtered = columns.clone();
            filtered.retain(|col| !local_cols.contains(&col.name.as_str()));
            if let Some(scope) = scope {
                scope.preserve(&mut filtered);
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
    let applied = project(effective_op)?;
    if applied == RowWrite::Changed
        && matches!(op.table.as_str(), "party_files" | "agent_files")
        && let Some((owner_id, path)) = op.row_pk().split_once('\u{1f}')
    {
        let is_delete = matches!(&op.mutation, Mutation::Delete);
        if op.table == "party_files" {
            host.on_party_file_written_in_txn(conn, owner_id, path, is_delete)?;
        } else {
            host.on_agent_file_written_in_txn(conn, owner_id, path, is_delete)?;
        }
    }
    if applied == RowWrite::Changed && op.table == "agents" {
        host.on_agent_row_written_in_txn(conn, &op.row_pk())?;
    }
    Ok(applied)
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
                if super::oplog::is_covered_by_pruned_head(
                    conn,
                    crate::mesh_sync::op::STORE_ID,
                    &row.table,
                    &row.row_pk(),
                    signed.order_key(),
                )? && !super::subagent_archive::advances_archive(conn, materialized.as_ref())?
                {
                    return Ok(Candidate::Covered);
                }
            }
            let Some(row) = materialized else {
                return Ok(Candidate::Waiting);
            };
            let conversation = stats_refresh_conversation_id(conn, &row)?;
            let result = project_and_log_row(
                host,
                signed,
                &row,
                signed.order_key(),
                origin,
                already_logged,
            )?;
            Ok(Candidate::Evaluated(row, result, conversation))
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
    op: &ProxyDbOp,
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
