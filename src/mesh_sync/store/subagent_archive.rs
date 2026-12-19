use super::{Mutation, ProxyDbOp, Scalar, SqliteError};
use crate::mesh_sync::subagent::{Subagent, ancestors_open};
use crate::row_op::Column;
use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;

pub(super) struct ArchiveScope {
    conversation_id: String,
    child_id: Option<String>,
    can_accept_remote_child_archive: bool,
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
        conn,
        &op.row_pk(),
        (text("kind"), text("source_provider")),
        text("parent_id"),
        text("title"),
        text("source_id"),
        &meta,
    )?
    .is_some()
    {
        return Ok(true);
    }
    Ok((text("kind").is_none()
        || text("source_provider").is_none()
        || !columns.iter().any(|column| column.name == "parent_id"))
        && local_subagent(conn, &op.row_pk())?.is_some_and(|row| row.child_id.is_some()))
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
            let kind = text("kind");
            let source_provider = text("source_provider");
            let parent_id = text("parent_id");
            let child_id = Subagent::from_row(
                conn,
                id,
                (kind, source_provider),
                parent_id,
                title,
                source,
                &meta,
            )?
            .map(|(_, child)| child);
            let can_accept_remote_child_archive = child_id.is_some()
                || (matches!(
                    (kind, source_provider),
                    (Some("direct"), Some("proxy" | "proxy-harness"))
                ) && parent_id.is_some_and(|value| !value.trim().is_empty())
                    && source.is_none()
                    && meta.is_null()
                    && !id.starts_with("proxy.direct.")
                    && !id.starts_with("proxy.habit."));
            Ok(ArchiveScope {
                conversation_id: id.to_owned(),
                child_id,
                can_accept_remote_child_archive,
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

pub(super) fn advances_archive(
    conn: &Connection,
    op: Option<&ProxyDbOp>,
) -> Result<bool, SqliteError> {
    let Some(op) = op else { return Ok(false) };
    let Mutation::Upsert { columns } = &op.mutation else {
        return Ok(false);
    };
    Ok(archived_scope(conn, op)?.is_some_and(|local| local.incoming(columns).0 > local.state()))
}

impl ArchiveScope {
    fn finished_child(&self) -> bool {
        self.child_id.is_some()
            && self.archived
            && self.metadata["archive_scope"] == "finished_child"
    }

    fn state(&self) -> (u64, u8) {
        (
            self.metadata["archive_generation"].as_u64().unwrap_or(0),
            if !self.archived {
                0
            } else if self.finished_child() {
                1
            } else {
                2
            },
        )
    }

    fn incoming(&self, columns: &[Column]) -> ((u64, u8), Value) {
        let source = columns.iter().find(|column| column.name == "metadata");
        let meta = match source.map(|column| &column.value) {
            Some(Scalar::Text(raw)) => serde_json::from_str(raw).unwrap_or_default(),
            _ => Value::Null,
        };
        let archived = columns.iter().find(|column| column.name == "archived");
        let rank = match archived.map(|column| &column.value) {
            Some(Scalar::Int(1))
                if meta["archive_scope"] == "finished_child"
                    || (source.is_none() && self.finished_child()) =>
            {
                1
            }
            Some(Scalar::Int(1)) => 2,
            _ => 0,
        };
        let generation = if archived.is_some() {
            meta["archive_generation"].as_u64().unwrap_or(0)
        } else {
            0
        };
        ((generation, rank), meta)
    }

    pub(super) fn should_close(&self, columns: &[Column]) -> bool {
        let (incoming, _) = self.incoming(columns);
        incoming.1 == 2 && incoming > self.state()
    }

    fn metadata(&self, mut meta: Value, state: (u64, u8)) -> Value {
        if !meta.is_object() {
            meta = serde_json::json!({});
        }
        if state.0 != 0 {
            meta["archive_generation"] = state.0.into();
        } else {
            meta.as_object_mut().unwrap().remove("archive_generation");
        }
        if state.1 == 1 {
            meta["archive_scope"] = "finished_child".into();
        } else {
            meta.as_object_mut().unwrap().remove("archive_scope");
        }
        if !meta["proxy-harness"].is_object() {
            meta["proxy-harness"] = serde_json::json!({});
        }
        let incoming_child = meta["proxy-harness"]["childId"]
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != self.conversation_id)
            .map(str::to_owned);
        let resolved_child = match self.child_id.as_deref() {
            Some(existing) if existing == self.conversation_id => {
                incoming_child.or_else(|| self.child_id.clone())
            }
            Some(_) => self.child_id.clone(),
            None => incoming_child,
        };
        if let Some(child) = resolved_child {
            meta["proxy-harness"]["childId"] = child.into();
        }
        meta
    }

    pub(super) fn apply_older(
        &self,
        conn: &Connection,
        id: &str,
        columns: &[Column],
    ) -> Result<bool, SqliteError> {
        let (incoming, _) = self.incoming(columns);
        if incoming <= self.state() {
            return Ok(false);
        }
        let meta = self.metadata(self.metadata.clone(), incoming);
        Ok(conn.execute(
            "UPDATE conversations SET archived=?1,metadata=?2 WHERE id=?3",
            rusqlite::params![incoming.1 != 0, meta.to_string(), id],
        )? != 0)
    }

    pub(super) fn preserve(self, columns: &mut Vec<Column>) {
        let (incoming, meta) = self.incoming(columns);
        let state = self.state().max(incoming);
        if let Some(column) = columns.iter_mut().find(|column| column.name == "archived") {
            column.value = Scalar::Int(i64::from(state.1 != 0));
        }
        let source = columns.iter_mut().find(|column| column.name == "metadata");
        let meta = self.metadata(
            if source.is_none() {
                self.metadata.clone()
            } else {
                meta
            },
            state,
        );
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
    if local_subagent(conn, id)?.is_some_and(|row| !row.can_accept_remote_child_archive) {
        return Ok(true);
    }
    let (busy, resident, parent): (bool, bool, Option<String>) = conn.prepare_cached("SELECT
        EXISTS(SELECT 1 FROM seat_runtimes WHERE conversation_id=?1 AND state IN ('busy','starting')),
        EXISTS(SELECT 1 FROM seat_runtimes WHERE conversation_id=?1 AND lifetime='resident' AND state IN ('idle','parked','cold')),
        (SELECT parent_id FROM conversations WHERE id=?1)")?.query_row([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    Ok(busy || (resident && ancestors_open(conn, parent.as_deref(), closing)?))
}
