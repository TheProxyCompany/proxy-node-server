use super::{Mutation, ProxyDbOp, Scalar, SqliteError};
use crate::mesh_sync::subagent::{Subagent, ancestors_open};
use crate::row_op::Column;
use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;

pub(super) struct ArchiveScope {
    child_id: Option<String>,
    archived: bool,
    metadata: Value,
}

pub(super) fn single_child(conn: &Connection, op: &ProxyDbOp) -> Result<bool, SqliteError> {
    if op.table != "conversations" {
        return Ok(false);
    }
    let Mutation::Upsert { columns } = &op.mutation else {
        return Ok(false);
    };
    if !columns
        .iter()
        .any(|column| column.name == "archived" && column.value == Scalar::Int(1))
    {
        return Ok(false);
    }
    let text = |name: &str| {
        columns.iter().find_map(|column| match &column.value {
            Scalar::Text(value) if column.name == name => Some(value.as_str()),
            _ => None,
        })
    };
    if !columns.iter().any(|column| column.name == "metadata") {
        return Ok(local_subagent(conn, &op.row_pk())?.is_some_and(|row| row.finished_child()));
    }
    let Some(meta) = text("metadata").and_then(|raw| serde_json::from_str::<Value>(raw).ok())
    else {
        return Ok(false);
    };
    if meta["archive_scope"] != "finished_child" {
        return Ok(false);
    }
    if Subagent::from_row(
        &op.row_pk(),
        text("kind"),
        text("source_provider"),
        text("title"),
        text("source_id"),
        &meta,
    )
    .is_some()
    {
        return Ok(true);
    }
    Ok(
        (text("kind").is_none() || text("source_provider").is_none())
            && local_subagent(conn, &op.row_pk())?.is_some_and(|row| row.child_id.is_some()),
    )
}

fn local_subagent(conn: &Connection, id: &str) -> Result<Option<ArchiveScope>, SqliteError> {
    Ok(conn
        .prepare_cached("SELECT * FROM conversations WHERE id=?1")?
        .query_row([id], |row| {
            let text = |column: &str| {
                row.get_ref(column)
                    .ok()
                    .and_then(|value| value.as_str().ok())
            };
            let meta = text("metadata")
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_default();
            let title = text("title");
            let source = text("source_id");
            let child_id = Subagent::from_row(
                id,
                text("kind"),
                text("source_provider"),
                title,
                source,
                &meta,
            )
            .map(|kind| {
                kind.durable_child_id(id, title, source, meta["proxy-harness"]["childId"].as_str())
            });
            Ok(ArchiveScope {
                child_id,
                archived: row.get("archived")?,
                metadata: meta,
            })
        })
        .optional()?)
}

pub(super) fn archived_scope(
    conn: &Connection,
    op: &ProxyDbOp,
) -> Result<Option<ArchiveScope>, SqliteError> {
    if op.table == "conversations"
        && matches!(&op.mutation, Mutation::Upsert {columns} if columns.iter().any(|column| matches!(column.name.as_str(), "archived" | "metadata" | "title")))
    {
        return Ok(local_subagent(conn, &op.row_pk())?.filter(|row| row.child_id.is_some()));
    }
    Ok(None)
}

impl ArchiveScope {
    fn finished_child(&self) -> bool {
        self.child_id.is_some()
            && self.archived
            && self.metadata["archive_scope"] == "finished_child"
    }

    pub(super) fn preserve(self, columns: &mut Vec<Column>) {
        let mut explicit_archive = false;
        if let Some(column) = columns.iter_mut().find(|column| column.name == "archived") {
            explicit_archive = column.value == Scalar::Int(1);
            if self.archived {
                column.value = Scalar::Int(1);
            }
        }
        let source = columns.iter_mut().find(|column| column.name == "metadata");
        let explicit_local = self.archived && !self.finished_child();
        let finished = self.finished_child() && !(explicit_archive && source.is_some());
        let Some(child) = self.child_id else { return };
        if source.is_none() && self.metadata["proxy-harness"]["childId"] == child {
            return;
        }
        let mut meta = match source.as_deref().map(|col| &col.value) {
            Some(Scalar::Text(raw)) => serde_json::from_str(raw).unwrap_or_default(),
            Some(_) => Value::Null,
            None => self.metadata.clone(),
        };
        let strip_scope = explicit_local && meta["archive_scope"] == "finished_child";
        if !meta.is_object() {
            meta = serde_json::json!({});
        }
        if finished {
            meta["archive_scope"] = "finished_child".into();
        } else if let Some(obj) = meta.as_object_mut().filter(|_| strip_scope) {
            obj.remove("archive_scope");
        }
        if !meta["proxy-harness"].is_object() {
            meta["proxy-harness"] = serde_json::json!({});
        }
        meta["proxy-harness"]["childId"] = child.into();
        let value = Scalar::Text(meta.to_string());
        match source {
            Some(column) => column.value = value,
            None => columns.push(Column {
                name: "metadata".into(),
                value,
            }),
        }
    }
}

pub(super) fn keep_local_open(
    conn: &Connection,
    id: &str,
    closing: impl FnMut(&str) -> bool,
) -> Result<bool, SqliteError> {
    if local_subagent(conn, id)?.is_some_and(|row| row.child_id.is_none()) {
        return Ok(true);
    }
    let (busy, resident, parent): (bool, bool, Option<String>) = conn.prepare_cached("SELECT
        EXISTS(SELECT 1 FROM seat_runtimes WHERE conversation_id=?1 AND state IN ('busy','starting')),
        EXISTS(SELECT 1 FROM seat_runtimes WHERE conversation_id=?1 AND lifetime='resident' AND state IN ('idle','parked','cold')),
        (SELECT parent_id FROM conversations WHERE id=?1)")?.query_row([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    Ok(busy || (resident && ancestors_open(conn, parent.as_deref(), closing)?))
}
