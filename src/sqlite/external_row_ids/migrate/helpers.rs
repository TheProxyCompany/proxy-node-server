use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params};

use super::super::{ALIAS_TABLE, CONVERSATIONS, ENDPOINTS, ITEMS, PARTICIPANTS, SEQUENCES};
use crate::sqlite::SqliteError;

/// Every table the canonical rekey renames or whose references it rewrites.
pub(super) const REKEYED_TABLES: &[&str] = &[
    ENDPOINTS,
    CONVERSATIONS,
    PARTICIPANTS,
    ITEMS,
    SEQUENCES,
    "participant_loaded_tools",
    "move_event_drains",
    "party_reactions",
    "party_events",
    "party_definitions",
    "message_references",
    "message_attachments",
];

/// Probe table presence + columns via `PRAGMA table_info` so attached schemas
/// (`oplog_db` vs `main`) resolve identically to the statements that follow.
pub(super) fn table_has_columns(
    conn: &Connection,
    table: &str,
    required: &[&str],
) -> Result<bool, SqliteError> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|error| {
            SqliteError::Other(format!("canonical id columns for {table}: {error}"))
        })?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|error| {
            SqliteError::Other(format!("query canonical id columns for {table}: {error}"))
        })?;
    let columns = rows.collect::<Result<HashSet<_>, _>>().map_err(|error| {
        SqliteError::Other(format!("read canonical id columns for {table}: {error}"))
    })?;
    Ok(!columns.is_empty() && required.iter().all(|column| columns.contains(*column)))
}

pub(super) fn final_id<'a>(mapping: &'a HashMap<String, String>, id: &'a str) -> &'a str {
    mapping.get(id).map(String::as_str).unwrap_or(id)
}

pub(super) fn changed_mapping(
    rows: impl IntoIterator<Item = (String, String)>,
) -> HashMap<String, String> {
    rows.into_iter()
        .filter(|(legacy, canonical)| legacy != canonical)
        .collect()
}

pub(crate) fn validate_mapping(
    conn: &Connection,
    table: &str,
    mapping: &HashMap<String, String>,
) -> Result<(), SqliteError> {
    if mapping.is_empty() {
        return Ok(());
    }
    let mut targets = HashSet::with_capacity(mapping.len());
    for (legacy, canonical) in mapping {
        if !targets.insert(canonical) {
            return Err(SqliteError::Other(format!(
                "v73: {table} canonical id {canonical} has more than one local legacy row"
            )));
        }
        let occupied = conn
            .query_row(
                &format!("SELECT id FROM {table} WHERE id = ?1"),
                params![canonical],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| {
                SqliteError::Other(format!(
                    "v73: check {table} canonical target {canonical}: {error}"
                ))
            })?;
        if occupied.as_deref().is_some_and(|id| id != legacy) {
            return Err(SqliteError::Other(format!(
                "v73: refusing to overwrite occupied {table} canonical id {canonical}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn insert_aliases(
    conn: &Connection,
    table: &str,
    mapping: &HashMap<String, String>,
) -> Result<(), SqliteError> {
    let mut stmt = conn
        .prepare_cached(
            "INSERT INTO external_row_id_aliases (
                table_name, legacy_id, canonical_id, learned_at
             ) VALUES (?1, ?2, ?3, datetime('now'))
             ON CONFLICT(table_name, legacy_id) DO UPDATE
             SET canonical_id = excluded.canonical_id
             WHERE external_row_id_aliases.canonical_id = excluded.canonical_id",
        )
        .map_err(|error| SqliteError::Other(format!("v73: prepare alias insert: {error}")))?;
    for (legacy, canonical) in mapping {
        let changed = stmt
            .execute(params![table, legacy, canonical])
            .map_err(|error| {
                SqliteError::Other(format!(
                    "v73: record {table} alias {legacy} -> {canonical}: {error}"
                ))
            })?;
        if changed == 0 {
            return Err(SqliteError::Other(format!(
                "v73: conflicting persisted {table} alias for {legacy}"
            )));
        }
    }
    Ok(())
}

/// Rename only the rows validated in `mapping` so pre-existing aliases cannot
/// collide with occupied primary keys.
pub(crate) fn rekey_rows(
    conn: &Connection,
    table: &str,
    mapping: &HashMap<String, String>,
) -> Result<(), SqliteError> {
    if mapping.is_empty() {
        return Ok(());
    }
    let mut stmt = conn
        .prepare(&format!("UPDATE {table} SET id = ?1 WHERE id = ?2"))
        .map_err(|error| SqliteError::Other(format!("v73: prepare rekey {table}: {error}")))?;
    let mut pairs: Vec<(&String, &String)> = mapping.iter().collect();
    pairs.sort();
    for (legacy, canonical) in pairs {
        stmt.execute(params![canonical, legacy]).map_err(|error| {
            SqliteError::Other(format!(
                "v73: rekey {table} {legacy} -> {canonical}: {error}"
            ))
        })?;
    }
    Ok(())
}

/// Merge duplicate endpoint rows that canonicalize to the same id: keep the row
/// already holding `canonical_id` (or the highest-rowid legacy twin), delete
/// the rest, and return `(survivors_to_rekey, merged_aliases)`.
pub(crate) fn merge_duplicate_endpoints(
    conn: &Connection,
    mapping: HashMap<String, String>,
) -> Result<(HashMap<String, String>, HashMap<String, String>), SqliteError> {
    let mut by_canonical: HashMap<String, Vec<String>> = HashMap::new();
    for (legacy, canonical) in mapping {
        by_canonical.entry(canonical).or_default().push(legacy);
    }
    let mut survivors = HashMap::new();
    let mut merged = HashMap::new();
    for (canonical, mut legacies) in by_canonical {
        legacies.sort();
        let occupied = conn
            .query_row(
                "SELECT id FROM thread_source_endpoints WHERE id = ?1",
                params![canonical],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| {
                SqliteError::Other(format!(
                    "v73: check endpoint {canonical} for a twin: {error}"
                ))
            })?;
        let survivor = if occupied.is_some() {
            None
        } else {
            let mut newest: Option<(i64, String)> = None;
            for legacy in &legacies {
                let rowid = conn
                    .query_row(
                        "SELECT rowid FROM thread_source_endpoints WHERE id = ?1",
                        params![legacy],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|error| {
                        SqliteError::Other(format!("v73: read endpoint {legacy} rowid: {error}"))
                    })?;
                if newest.as_ref().is_none_or(|(best, _)| rowid > *best) {
                    newest = Some((rowid, legacy.clone()));
                }
            }
            newest.map(|(_, id)| id)
        };
        for legacy in legacies {
            if survivor.as_deref() == Some(legacy.as_str()) {
                survivors.insert(legacy, canonical.clone());
                continue;
            }
            conn.execute(
                "DELETE FROM thread_source_endpoints WHERE id = ?1",
                params![legacy],
            )
            .map_err(|error| {
                SqliteError::Other(format!("v73: merge endpoint twin {legacy}: {error}"))
            })?;
            tracing::warn!(
                legacy = %legacy,
                canonical = %canonical,
                "v73: merged a duplicate endpoint row into its canonical twin"
            );
            merged.insert(legacy, canonical.clone());
        }
    }
    Ok((survivors, merged))
}

pub(super) fn rewrite_reference(
    conn: &Connection,
    referenced_table: &str,
    table: &str,
    column: &str,
) -> Result<(), SqliteError> {
    if !table_has_columns(conn, table, &[column])? {
        return Ok(());
    }
    conn.execute(
        &format!(
            "UPDATE {table}
             SET {column} = (SELECT canonical_id FROM {ALIAS_TABLE} aliases
                             WHERE aliases.table_name = ?1
                               AND aliases.legacy_id = {table}.{column})
             WHERE {column} IS NOT NULL
               AND EXISTS (SELECT 1 FROM {ALIAS_TABLE} aliases
                           WHERE aliases.table_name = ?1
                             AND aliases.legacy_id = {table}.{column})"
        ),
        params![referenced_table],
    )
    .map_err(|error| {
        SqliteError::Other(format!(
            "v73: rewrite {table}.{column} through {referenced_table}: {error}"
        ))
    })?;
    Ok(())
}

fn rewrite_json_text(
    value: &str,
    endpoint_mapping: &HashMap<String, String>,
    conversation_mapping: &HashMap<String, String>,
    participant_mapping: &HashMap<String, String>,
    item_mapping: &HashMap<String, String>,
) -> Option<String> {
    let mut json = serde_json::from_str::<serde_json::Value>(value).ok()?;
    let mut changed = false;

    fn replace_exact(
        value: &mut serde_json::Value,
        mapping: &HashMap<String, String>,
        changed: &mut bool,
    ) {
        let Some(current) = value.as_str() else {
            return;
        };
        if let Some(canonical) = mapping.get(current) {
            *value = serde_json::Value::String(canonical.clone());
            *changed = true;
        }
    }

    if let Some(join) = json
        .get_mut("party_join")
        .and_then(serde_json::Value::as_object_mut)
    {
        if let Some(value) = join.get_mut("bound_source_endpoint_id") {
            replace_exact(value, endpoint_mapping, &mut changed);
        }
        if let Some(value) = join.get_mut("bound_conversation_id") {
            replace_exact(value, conversation_mapping, &mut changed);
        }
        if let Some(value) = join.get_mut("bound_item_id") {
            replace_exact(value, item_mapping, &mut changed);
        }
    }
    for key in ["invoking_thread", "party_conversation_id"] {
        if let Some(value) = json.get_mut(key) {
            replace_exact(value, conversation_mapping, &mut changed);
        }
    }
    if let Some(value) = json.get_mut("participant_id") {
        replace_exact(value, participant_mapping, &mut changed);
    }
    for key in ["source_message_id", "approval_id", "message_id", "poll_id"] {
        if let Some(value) = json.get_mut(key) {
            replace_exact(value, item_mapping, &mut changed);
        }
    }

    changed.then(|| json.to_string())
}

pub(super) fn rewrite_json_column(
    conn: &Connection,
    table: &str,
    column: &str,
    endpoint_mapping: &HashMap<String, String>,
    conversation_mapping: &HashMap<String, String>,
    participant_mapping: &HashMap<String, String>,
    item_mapping: &HashMap<String, String>,
) -> Result<(), SqliteError> {
    if !table_has_columns(conn, table, &[column])? {
        return Ok(());
    }
    let sql = format!("SELECT rowid, {column} FROM {table} WHERE {column} IS NOT NULL");
    let rows = {
        let mut stmt = conn.prepare(&sql).map_err(|error| {
            SqliteError::Other(format!("v73: prepare {table}.{column}: {error}"))
        })?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| SqliteError::Other(format!("v73: query {table}.{column}: {error}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| SqliteError::Other(format!("v73: read {table}.{column}: {error}")))?
    };
    let update = format!("UPDATE {table} SET {column} = ?1 WHERE rowid = ?2");
    for (rowid, value) in rows {
        if let Some(rewritten) = rewrite_json_text(
            &value,
            endpoint_mapping,
            conversation_mapping,
            participant_mapping,
            item_mapping,
        ) {
            conn.execute(&update, params![rewritten, rowid])
                .map_err(|error| {
                    SqliteError::Other(format!("v73: update {table}.{column}: {error}"))
                })?;
        }
    }
    Ok(())
}
