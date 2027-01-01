use rusqlite::{Connection, OptionalExtension, params};

use super::{
    CONVERSATIONS, ENDPOINTS, ITEMS, PARTICIPANTS, SEQUENCES, canonical_conversation_id,
    canonical_endpoint_id, canonical_item_id, canonical_self_participant_id, canonical_sequence_id,
    remember_alias, resolve_alias,
};
use crate::row_op::{Column, KeyField, Mutation, ProxyDbOp, Scalar};
use crate::sqlite::SqliteError;

fn text_column<'a>(columns: &'a [Column], name: &str) -> Option<&'a str> {
    columns.iter().find_map(|column| {
        (column.name == name)
            .then_some(&column.value)
            .and_then(|value| {
                if let Scalar::Text(value) = value {
                    Some(value.as_str())
                } else {
                    None
                }
            })
    })
}

fn replace_text_column(columns: &mut [Column], name: &str, value: String) {
    if let Some(column) = columns.iter_mut().find(|column| column.name == name) {
        column.value = Scalar::Text(value);
    }
}

fn op_text_id(op: &ProxyDbOp) -> Result<String, SqliteError> {
    match op.key.as_slice() {
        [
            KeyField {
                col,
                val: Scalar::Text(id),
            },
        ] if col == "id" => Ok(id.clone()),
        _ => Err(SqliteError::Other(format!(
            "{} compatibility op does not have one text id key",
            op.table
        ))),
    }
}

fn replace_op_id(op: &mut ProxyDbOp, id: String) {
    if let Some(field) = op.key.first_mut() {
        field.val = Scalar::Text(id.clone());
    }
    if let Mutation::Upsert { columns } = &mut op.mutation {
        replace_text_column(columns, "id", id);
    }
}

fn existing_or_alias(
    conn: &Connection,
    table: &str,
    id: &str,
) -> Result<Option<String>, SqliteError> {
    if let Some(canonical) = resolve_alias(conn, table, id)? {
        return Ok(Some(canonical));
    }
    let exists = conn
        .query_row(
            &format!("SELECT 1 FROM {table} WHERE id = ?1"),
            params![id],
            |_| Ok(()),
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("check {table} dependency {id}: {error}")))?
        .is_some();
    Ok(exists.then(|| id.to_string()))
}

fn has_external_identity(conn: &Connection, table: &str, id: &str) -> Result<bool, SqliteError> {
    conn.query_row(
        &format!(
            "SELECT 1 FROM {table}
             WHERE id = ?1 AND source_provider IS NOT NULL
               AND source_id IS NOT NULL AND source_id != ''"
        ),
        params![id],
        |_| Ok(()),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|error| SqliteError::Other(format!("check {table} external identity {id}: {error}")))
}

fn map_optional_column(
    conn: &Connection,
    columns: &mut [Column],
    name: &str,
    referenced_table: &str,
) -> Result<(), SqliteError> {
    let Some(id) = text_column(columns, name).map(str::to_string) else {
        return Ok(());
    };
    if let Some(canonical) = resolve_alias(conn, referenced_table, &id)? {
        replace_text_column(columns, name, canonical);
    }
    Ok(())
}

fn map_required_column(
    conn: &Connection,
    columns: &mut [Column],
    name: &str,
    referenced_table: &str,
) -> Result<bool, SqliteError> {
    let Some(id) = text_column(columns, name).map(str::to_string) else {
        return Ok(false);
    };
    let Some(canonical) = existing_or_alias(conn, referenced_table, &id)? else {
        return Ok(false);
    };
    replace_text_column(columns, name, canonical);
    Ok(true)
}

pub fn is_dependency_target_table(table: &str) -> bool {
    matches!(
        table,
        ENDPOINTS | CONVERSATIONS | PARTICIPANTS | ITEMS | SEQUENCES
    )
}

/// Required identity rows that must exist before a compatibility op can be
/// canonicalized.
pub fn remote_op_dependencies(op: &ProxyDbOp) -> Vec<(String, String)> {
    let mut dependencies = Vec::new();
    let Mutation::Upsert { columns } = &op.mutation else {
        if is_dependency_target_table(&op.table) {
            if let Ok(id) = op_text_id(op) {
                dependencies.push((op.table.clone(), id));
            }
        }
        return dependencies;
    };
    let mut add = |column: &str, table: &str| {
        if let Some(id) = text_column(columns, column) {
            dependencies.push((table.to_string(), id.to_string()));
        }
    };
    match op.table.as_str() {
        PARTICIPANTS | ITEMS => add("conversation_id", CONVERSATIONS),
        SEQUENCES => {
            add("conversation_id", CONVERSATIONS);
            add("item_id", ITEMS);
        }
        "message_attachments" => add("message_id", ITEMS),
        "party_reactions" => {
            add("party_conversation_id", CONVERSATIONS);
            add("message_id", ITEMS);
            add("reactor_participant_id", PARTICIPANTS);
        }
        _ => {}
    }
    dependencies
}

/// Normalize one decoded legacy op for materialization. `None` means a required
/// parent alias has not arrived yet.
pub fn canonicalize_remote_op(
    conn: &Connection,
    original: &ProxyDbOp,
) -> Result<Option<ProxyDbOp>, SqliteError> {
    let mut op = original.clone();
    let original_id = is_dependency_target_table(&op.table)
        .then(|| op_text_id(&op))
        .transpose()?;

    if matches!(op.mutation, Mutation::Delete) {
        if let Some(original_id) = original_id {
            let Some(canonical) = existing_or_alias(conn, &op.table, &original_id)? else {
                return Ok(None);
            };
            replace_op_id(&mut op, canonical);
        }
        return Ok(Some(op));
    }

    let Mutation::Upsert { columns } = &mut op.mutation else {
        unreachable!();
    };
    let table = op.table.as_str();
    let derived_id = match table {
        ENDPOINTS => {
            let Some(provider) = text_column(columns, "provider") else {
                return Ok(Some(op));
            };
            let Some(device_id) = text_column(columns, "device_id") else {
                return Ok(Some(op));
            };
            let Some(home_path) = text_column(columns, "home_path") else {
                return Ok(Some(op));
            };
            let Some(profile_name) = text_column(columns, "profile_name") else {
                return Ok(Some(op));
            };
            Some(canonical_endpoint_id(
                provider,
                device_id,
                home_path,
                profile_name,
            ))
        }
        CONVERSATIONS => {
            map_optional_column(conn, columns, "parent_id", CONVERSATIONS)?;
            map_optional_column(conn, columns, "group_parent_id", CONVERSATIONS)?;
            map_optional_column(conn, columns, "anchor_item_id", ITEMS)?;
            map_optional_column(conn, columns, "owner_participant_id", PARTICIPANTS)?;
            map_optional_column(conn, columns, "source_endpoint_id", ENDPOINTS)?;
            map_optional_column(conn, columns, "summary_up_to", ITEMS)?;
            match (
                text_column(columns, "source_provider"),
                text_column(columns, "source_id"),
            ) {
                (Some(provider), Some(source_id)) if !source_id.is_empty() => {
                    Some(canonical_conversation_id(provider, source_id))
                }
                _ => None,
            }
        }
        PARTICIPANTS => {
            if !map_required_column(conn, columns, "conversation_id", CONVERSATIONS)? {
                return Ok(None);
            }
            map_optional_column(conn, columns, "parent_participant_id", PARTICIPANTS)?;
            let conversation = text_column(columns, "conversation_id");
            match (text_column(columns, "kind"), conversation) {
                (Some("self"), Some(conversation))
                    if has_external_identity(conn, CONVERSATIONS, conversation)? =>
                {
                    Some(canonical_self_participant_id(conversation))
                }
                _ => None,
            }
        }
        ITEMS => {
            if !map_required_column(conn, columns, "conversation_id", CONVERSATIONS)? {
                return Ok(None);
            }
            map_optional_column(conn, columns, "author_id", PARTICIPANTS)?;
            match (
                text_column(columns, "conversation_id"),
                text_column(columns, "source_provider"),
                text_column(columns, "source_id"),
            ) {
                (Some(conversation), Some(provider), Some(source_id)) if !source_id.is_empty() => {
                    Some(canonical_item_id(conversation, provider, source_id))
                }
                _ => None,
            }
        }
        SEQUENCES => {
            if !map_required_column(conn, columns, "conversation_id", CONVERSATIONS)?
                || !map_required_column(conn, columns, "item_id", ITEMS)?
            {
                return Ok(None);
            }
            map_optional_column(conn, columns, "parent_id", SEQUENCES)?;
            map_optional_column(conn, columns, "active_branch_child_id", SEQUENCES)?;
            map_optional_column(conn, columns, "compaction_through_id", SEQUENCES)?;
            let conversation = text_column(columns, "conversation_id");
            let item = text_column(columns, "item_id");
            match (conversation, item) {
                (Some(conversation), Some(item)) if has_external_identity(conn, ITEMS, item)? => {
                    Some(canonical_sequence_id(conversation, item))
                }
                _ => None,
            }
        }
        "message_attachments" => {
            if !map_required_column(conn, columns, "message_id", ITEMS)? {
                return Ok(None);
            }
            None
        }
        "party_reactions" => {
            if !map_required_column(conn, columns, "party_conversation_id", CONVERSATIONS)?
                || !map_required_column(conn, columns, "message_id", ITEMS)?
                || !map_required_column(conn, columns, "reactor_participant_id", PARTICIPANTS)?
            {
                return Ok(None);
            }
            None
        }
        _ => None,
    };

    if let Some(original_id) = original_id {
        let canonical = match resolve_alias(conn, table, &original_id)? {
            Some(existing) => existing,
            None => match derived_id {
                Some(derived) => {
                    let resolved_derived = resolve_alias(conn, table, &derived)?;
                    if resolved_derived.as_deref() == Some(original_id.as_str()) {
                        original_id
                    } else {
                        let target = resolved_derived.unwrap_or(derived);
                        remember_alias(conn, table, &original_id, &target)?;
                        target
                    }
                }
                None => original_id,
            },
        };
        replace_op_id(&mut op, canonical);
    }
    Ok(Some(op))
}
