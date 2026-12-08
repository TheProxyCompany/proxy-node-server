//! Compatibility identities for rows projected from external harness stores.
//!
//! Maps retained signed legacy ops into deterministic UUIDv5 primary keys
//! without mutating their signed envelopes.

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params};

use crate::row_op::{Column, KeyField, Mutation, ProxyDbOp, Scalar};
use crate::sqlite::SqliteError;

mod migrate;

pub fn derived_row_id(parts: &[&str]) -> String {
    uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("theproxycompany:{}", parts.join("\u{1f}")).as_bytes(),
    )
    .to_string()
}

pub use migrate::migrate_legacy_external_ids;

pub const ALIAS_TABLE: &str = "external_row_id_aliases";

pub(super) const ENDPOINTS: &str = "thread_source_endpoints";
pub(super) const CONVERSATIONS: &str = "conversations";
pub(super) const PARTICIPANTS: &str = "conversation_participants";
pub(super) const ITEMS: &str = "items";
pub(super) const SEQUENCES: &str = "sequences";

pub fn canonical_endpoint_id(
    provider: &str,
    device_id: &str,
    home_path: &str,
    profile_name: &str,
) -> String {
    derived_row_id(&[ENDPOINTS, provider, device_id, home_path, profile_name])
}

pub fn canonical_conversation_id(provider: &str, source_id: &str) -> String {
    derived_row_id(&[CONVERSATIONS, "source", provider, source_id])
}

pub fn canonical_self_participant_id(conversation_id: &str) -> String {
    derived_row_id(&[PARTICIPANTS, "self", conversation_id])
}

pub fn canonical_item_id(conversation_id: &str, provider: &str, source_id: &str) -> String {
    derived_row_id(&[ITEMS, "source", conversation_id, provider, source_id])
}

pub fn canonical_sequence_id(conversation_id: &str, item_id: &str) -> String {
    derived_row_id(&[SEQUENCES, conversation_id, item_id])
}

pub fn canonical_private_thread_id(party_conversation_id: &str, participant_id: &str) -> String {
    derived_row_id(&[
        CONVERSATIONS,
        "private",
        party_conversation_id,
        participant_id,
    ])
}

pub fn resolve_alias(
    conn: &Connection,
    table: &str,
    id: &str,
) -> Result<Option<String>, SqliteError> {
    let mut current = id.to_string();
    let mut path = Vec::new();
    let mut visited = HashSet::new();

    loop {
        if !visited.insert(current.clone()) {
            path.push(current.clone());
            return Err(SqliteError::Other(format!(
                "resolve {table} row alias {id}: alias cycle detected ({})",
                path.join(" -> ")
            )));
        }
        let next = conn
            .prepare_cached(
                "SELECT canonical_id FROM external_row_id_aliases
                 WHERE table_name = ?1 AND legacy_id = ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_row(params![table, &current], |row| row.get::<_, String>(0))
                    .optional()
            })
            .map_err(|error| {
                SqliteError::Other(format!("resolve {table} row alias {current}: {error}"))
            })?;
        let Some(next) = next else {
            if path.is_empty() {
                return Ok(None);
            }
            for legacy_id in &path {
                if legacy_id == &current {
                    continue;
                }
                conn.execute(
                    "UPDATE external_row_id_aliases
                     SET canonical_id = ?1
                     WHERE table_name = ?2 AND legacy_id = ?3
                       AND canonical_id != ?1",
                    params![&current, table, legacy_id],
                )
                .map_err(|error| {
                    SqliteError::Other(format!(
                        "compress {table} row alias {legacy_id} -> {current}: {error}"
                    ))
                })?;
            }
            return Ok(Some(current));
        };
        path.push(current);
        current = next;
    }
}

pub fn repair_endpoint_aliases(conn: &Connection) -> Result<(usize, usize), SqliteError> {
    let aliases = {
        let mut stmt = conn
            .prepare(
                "SELECT legacy_id, canonical_id, learned_at
                 FROM external_row_id_aliases
                 WHERE table_name = ?1
                 ORDER BY legacy_id",
            )
            .map_err(|error| {
                SqliteError::Other(format!("prepare endpoint alias repair: {error}"))
            })?;
        let rows = stmt
            .query_map(params![ENDPOINTS], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|error| SqliteError::Other(format!("query endpoint alias repair: {error}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| SqliteError::Other(format!("read endpoint alias repair: {error}")))?
    };
    let live_ids = {
        let mut stmt = conn
            .prepare("SELECT id FROM thread_source_endpoints")
            .map_err(|error| SqliteError::Other(format!("prepare live endpoint ids: {error}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| SqliteError::Other(format!("query live endpoint ids: {error}")))?;
        rows.collect::<Result<HashSet<_>, _>>()
            .map_err(|error| SqliteError::Other(format!("read live endpoint ids: {error}")))?
    };
    let targets = aliases
        .iter()
        .map(|(legacy, canonical, _)| (legacy.clone(), canonical.clone()))
        .collect::<HashMap<_, _>>();
    let mut repaired = Vec::new();
    for (legacy_id, _, learned_at) in &aliases {
        if live_ids.contains(legacy_id) {
            continue;
        }
        let mut current = legacy_id.as_str();
        let mut visited = HashSet::new();
        let terminal = loop {
            if !visited.insert(current.to_string()) {
                break None;
            }
            let Some(next) = targets.get(current) else {
                break None;
            };
            if live_ids.contains(next) {
                break Some(next.clone());
            }
            current = next;
        };
        if let Some(terminal) = terminal.filter(|terminal| terminal != legacy_id) {
            repaired.push((legacy_id.clone(), terminal, learned_at.clone()));
        }
    }

    for (legacy_id, canonical_id, _) in &repaired {
        conn.execute(
            "UPDATE oplog_db.oplog SET row_pk = ?1
             WHERE store_id = 'proxydb' AND table_name = ?2 AND row_pk = ?3",
            params![canonical_id, ENDPOINTS, legacy_id],
        )
        .map_err(|error| {
            SqliteError::Other(format!(
                "repair endpoint alias oplog {legacy_id} -> {canonical_id}: {error}"
            ))
        })?;
        fold_alias_head(conn, ENDPOINTS, legacy_id, canonical_id)?;
        crate::sqlite::oplog_heads::rebuild_head(conn, "proxydb", ENDPOINTS, legacy_id)?;
        crate::sqlite::oplog_heads::rebuild_head(conn, "proxydb", ENDPOINTS, canonical_id)?;
    }

    conn.execute(
        "DELETE FROM external_row_id_aliases WHERE table_name = ?1",
        params![ENDPOINTS],
    )
    .map_err(|error| SqliteError::Other(format!("clear endpoint aliases for repair: {error}")))?;
    for (legacy_id, canonical_id, learned_at) in &repaired {
        conn.execute(
            "INSERT INTO external_row_id_aliases (
                table_name, legacy_id, canonical_id, learned_at
             ) VALUES (?1, ?2, ?3, ?4)",
            params![ENDPOINTS, legacy_id, canonical_id, learned_at],
        )
        .map_err(|error| {
            SqliteError::Other(format!(
                "store repaired endpoint alias {legacy_id} -> {canonical_id}: {error}"
            ))
        })?;
    }
    Ok((repaired.len(), aliases.len().saturating_sub(repaired.len())))
}

pub fn remember_alias(
    conn: &Connection,
    table: &str,
    legacy_id: &str,
    canonical_id: &str,
) -> Result<(), SqliteError> {
    if legacy_id == canonical_id {
        return Ok(());
    }
    let canonical_id =
        resolve_alias(conn, table, canonical_id)?.unwrap_or_else(|| canonical_id.to_string());
    if canonical_id == legacy_id {
        return Err(SqliteError::Other(format!(
            "refusing {table} alias cycle for {legacy_id} -> {canonical_id}"
        )));
    }
    if let Some(existing) = resolve_alias(conn, table, legacy_id)? {
        if existing != canonical_id {
            return Err(SqliteError::Other(format!(
                "conflicting {table} alias for {legacy_id}: {existing} vs {canonical_id}"
            )));
        }
    } else {
        conn.execute(
            "INSERT INTO external_row_id_aliases (
                table_name, legacy_id, canonical_id, learned_at
             ) VALUES (?1, ?2, ?3, datetime('now'))",
            params![table, legacy_id, &canonical_id],
        )
        .map_err(|error| {
            SqliteError::Other(format!(
                "remember {table} row alias {legacy_id} -> {canonical_id}: {error}"
            ))
        })?;
    }
    // Always re-run the log fold and head rebuild so a prior crash between
    // committing `proxy.db` and `oplog.db` heals idempotently.
    conn.execute(
        "UPDATE oplog_db.oplog SET row_pk = ?1
         WHERE store_id = 'proxydb' AND table_name = ?2 AND row_pk = ?3",
        params![&canonical_id, table, legacy_id],
    )
    .map_err(|error| SqliteError::Other(format!("merge {table} alias LWW history: {error}")))?;
    fold_alias_head(conn, table, legacy_id, &canonical_id)?;
    crate::sqlite::oplog_heads::rebuild_head(conn, "proxydb", table, legacy_id)?;
    crate::sqlite::oplog_heads::rebuild_head(conn, "proxydb", table, &canonical_id)?;
    Ok(())
}

type LegacyHeadRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>);

fn fold_alias_head(
    conn: &Connection,
    table: &str,
    legacy_id: &str,
    canonical_id: &str,
) -> Result<(), SqliteError> {
    let legacy_head: Option<LegacyHeadRow> = conn
        .prepare_cached(
            "SELECT hlc, device_id, op_id, payload, origin_device
             FROM oplog_db.oplog_heads
             WHERE store_id = 'proxydb' AND table_name = ?1 AND row_pk = ?2",
        )
        .and_then(|mut stmt| {
            stmt.query_row(params![table, legacy_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .optional()
        })
        .map_err(|error| {
            SqliteError::Other(format!("read {table} legacy head {legacy_id}: {error}"))
        })?;
    let Some((hlc, device_id, op_id, payload, origin_device)) = legacy_head else {
        return Ok(());
    };
    conn.execute(
        "UPDATE oplog_db.oplog_heads
         SET origin_device = COALESCE(?4, oplog_heads.origin_device)
         WHERE store_id = 'proxydb' AND table_name = ?1 AND row_pk = ?2
           AND (
             oplog_heads.origin_device IS NULL
             OR (?3, ?5, ?6) < (oplog_heads.hlc, oplog_heads.device_id, oplog_heads.op_id)
           )",
        params![table, canonical_id, hlc, &origin_device, &device_id, &op_id],
    )
    .map_err(|error| {
        SqliteError::Other(format!(
            "fold {table} legacy head origin {legacy_id} -> {canonical_id}: {error}"
        ))
    })?;
    conn.execute(
        "INSERT INTO oplog_db.oplog_heads
            (store_id, table_name, row_pk, hlc, device_id, op_id, payload, origin_device)
         VALUES ('proxydb', ?1, ?2, ?3, ?4, ?5, ?6, COALESCE(?7, ?4))
         ON CONFLICT(store_id, table_name, row_pk) DO UPDATE SET
             hlc = excluded.hlc,
             device_id = excluded.device_id,
             op_id = excluded.op_id,
             payload = excluded.payload
         WHERE (excluded.hlc, excluded.device_id, excluded.op_id)
             > (oplog_heads.hlc, oplog_heads.device_id, oplog_heads.op_id)",
        params![
            table,
            canonical_id,
            hlc,
            &device_id,
            &op_id,
            &payload,
            &origin_device,
        ],
    )
    .map_err(|error| {
        SqliteError::Other(format!(
            "fold {table} legacy head {legacy_id} -> {canonical_id}: {error}"
        ))
    })?;
    conn.execute(
        "DELETE FROM oplog_db.oplog_heads
         WHERE store_id = 'proxydb' AND table_name = ?1 AND row_pk = ?2",
        params![table, legacy_id],
    )
    .map_err(|error| {
        SqliteError::Other(format!("clear {table} legacy head {legacy_id}: {error}"))
    })?;
    Ok(())
}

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

#[cfg(test)]
mod tests;
