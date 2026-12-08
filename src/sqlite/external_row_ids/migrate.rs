use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params};

use super::{
    ALIAS_TABLE, CONVERSATIONS, ENDPOINTS, ITEMS, PARTICIPANTS, SEQUENCES,
    canonical_conversation_id, canonical_endpoint_id, canonical_item_id,
    canonical_self_participant_id, canonical_sequence_id,
};
use crate::sqlite::SqliteError;

/// Every table the canonical rekey renames or whose references it rewrites.
const REKEYED_TABLES: &[&str] = &[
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
fn table_has_columns(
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

fn final_id<'a>(mapping: &'a HashMap<String, String>, id: &'a str) -> &'a str {
    mapping.get(id).map(String::as_str).unwrap_or(id)
}

fn changed_mapping(rows: impl IntoIterator<Item = (String, String)>) -> HashMap<String, String> {
    rows.into_iter()
        .filter(|(legacy, canonical)| legacy != canonical)
        .collect()
}

pub(super) fn validate_mapping(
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

pub(super) fn insert_aliases(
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
pub(super) fn rekey_rows(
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
pub(super) fn merge_duplicate_endpoints(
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

fn rewrite_reference(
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

fn rewrite_json_column(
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

/// Rekey every persisted row whose current creation path has a deterministic
/// identity without mutating signed envelopes.
pub fn migrate_legacy_external_ids(conn: &Connection) -> Result<usize, SqliteError> {
    for (table, columns) in [
        (
            ENDPOINTS,
            &["id", "provider", "device_id", "home_path", "profile_name"][..],
        ),
        (CONVERSATIONS, &["id", "source_provider", "source_id"][..]),
        (
            PARTICIPANTS,
            &["id", "conversation_id", "kind", "left_at", "joined_at"][..],
        ),
        (
            ITEMS,
            &["id", "conversation_id", "source_provider", "source_id"][..],
        ),
        (SEQUENCES, &["id", "conversation_id", "item_id"][..]),
        ("oplog", &["store_id", "table_name", "row_pk"][..]),
    ] {
        if !table_has_columns(conn, table, columns)? {
            return Ok(0);
        }
    }

    let result: Result<usize, SqliteError> = (|| {
        conn.execute_batch("PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE;")
            .map_err(|error| SqliteError::Other(format!("v73: begin canonical rekey: {error}")))?;

        let endpoint_rows = {
            let mut stmt = conn
                .prepare(
                    "SELECT id, provider, device_id, home_path, profile_name
                     FROM thread_source_endpoints ORDER BY id",
                )
                .map_err(|error| SqliteError::Other(format!("v73: query endpoints: {error}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        canonical_endpoint_id(
                            &row.get::<_, String>(1)?,
                            &row.get::<_, String>(2)?,
                            &row.get::<_, String>(3)?,
                            &row.get::<_, String>(4)?,
                        ),
                    ))
                })
                .map_err(|error| SqliteError::Other(format!("v73: read endpoints: {error}")))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| SqliteError::Other(format!("v73: collect endpoints: {error}")))?
        };
        let (endpoint_mapping, merged_endpoints) =
            merge_duplicate_endpoints(conn, changed_mapping(endpoint_rows))?;

        let conversation_rows = {
            let mut stmt = conn
                .prepare(
                    "SELECT id, source_provider, source_id
                     FROM conversations
                     WHERE source_id IS NOT NULL AND source_id != ''
                     ORDER BY id",
                )
                .map_err(|error| {
                    SqliteError::Other(format!("v73: query conversations: {error}"))
                })?;
            let rows = stmt
                .query_map([], |row| {
                    let legacy = row.get::<_, String>(0)?;
                    let provider = row.get::<_, String>(1)?;
                    let source_id = row.get::<_, String>(2)?;
                    Ok((legacy, canonical_conversation_id(&provider, &source_id)))
                })
                .map_err(|error| SqliteError::Other(format!("v73: read conversations: {error}")))?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|error| {
                SqliteError::Other(format!("v73: collect conversations: {error}"))
            })?
        };
        let conversation_mapping = changed_mapping(conversation_rows);

        let participant_rows = {
            let mut stmt = conn
                .prepare(
                    "SELECT participants.id, conversations.source_provider,
                            conversations.source_id, participants.joined_at
                     FROM conversation_participants participants
                     JOIN conversations
                       ON conversations.id = participants.conversation_id
                     WHERE participants.kind = 'self'
                       AND participants.left_at IS NULL
                       AND conversations.source_id IS NOT NULL
                       AND conversations.source_id != ''
                     ORDER BY conversations.id, participants.joined_at DESC,
                              participants.id DESC",
                )
                .map_err(|error| {
                    SqliteError::Other(format!("v73: query self participants: {error}"))
                })?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(|error| {
                    SqliteError::Other(format!("v73: read self participants: {error}"))
                })?;
            let mut seen = HashSet::new();
            let mut mappings = Vec::new();
            for row in rows {
                let (legacy, provider, source_id) = row.map_err(|error| {
                    SqliteError::Other(format!("v73: collect self participant: {error}"))
                })?;
                let conversation = canonical_conversation_id(&provider, &source_id);
                if seen.insert(conversation.clone()) {
                    mappings.push((legacy, canonical_self_participant_id(&conversation)));
                }
            }
            mappings
        };
        let participant_mapping = changed_mapping(participant_rows);

        let item_rows = {
            let mut stmt = conn
                .prepare(
                    "SELECT id, conversation_id, source_provider, source_id
                     FROM items
                     WHERE source_provider IS NOT NULL AND source_id IS NOT NULL
                       AND source_id != ''
                     ORDER BY id",
                )
                .map_err(|error| {
                    SqliteError::Other(format!("v73: query external items: {error}"))
                })?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(|error| {
                    SqliteError::Other(format!("v73: read external items: {error}"))
                })?;
            let mut mappings = Vec::new();
            for row in rows {
                let (legacy, conversation, provider, source_id) = row.map_err(|error| {
                    SqliteError::Other(format!("v73: collect external item: {error}"))
                })?;
                let conversation = final_id(&conversation_mapping, &conversation);
                mappings.push((
                    legacy,
                    canonical_item_id(conversation, &provider, &source_id),
                ));
            }
            mappings
        };
        let item_mapping = changed_mapping(item_rows);

        let sequence_rows = {
            let mut stmt = conn
                .prepare(
                    "SELECT sequences.id, sequences.conversation_id,
                            items.source_provider, items.source_id
                     FROM sequences
                     JOIN items
                       ON items.id = sequences.item_id
                      AND items.conversation_id = sequences.conversation_id
                     WHERE items.source_provider IS NOT NULL
                       AND items.source_id IS NOT NULL
                       AND items.source_id != ''
                     ORDER BY sequences.id",
                )
                .map_err(|error| SqliteError::Other(format!("v73: query sequences: {error}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(|error| SqliteError::Other(format!("v73: read sequences: {error}")))?;
            let mut mappings = Vec::new();
            for row in rows {
                let (legacy, conversation, provider, source_id) = row.map_err(|error| {
                    SqliteError::Other(format!("v73: collect sequence: {error}"))
                })?;
                let conversation = final_id(&conversation_mapping, &conversation);
                let item = canonical_item_id(conversation, &provider, &source_id);
                mappings.push((legacy, canonical_sequence_id(conversation, &item)));
            }
            mappings
        };
        let sequence_mapping = changed_mapping(sequence_rows);

        for (table, mapping) in [
            (ENDPOINTS, &endpoint_mapping),
            (CONVERSATIONS, &conversation_mapping),
            (PARTICIPANTS, &participant_mapping),
            (ITEMS, &item_mapping),
            (SEQUENCES, &sequence_mapping),
        ] {
            validate_mapping(conn, table, mapping)?;
            insert_aliases(conn, table, mapping)?;
        }
        insert_aliases(conn, ENDPOINTS, &merged_endpoints)?;

        for (table, mapping) in [
            (ENDPOINTS, &endpoint_mapping),
            (CONVERSATIONS, &conversation_mapping),
            (PARTICIPANTS, &participant_mapping),
            (ITEMS, &item_mapping),
            (SEQUENCES, &sequence_mapping),
        ] {
            rekey_rows(conn, table, mapping)?;
        }

        for (referenced, table, column) in [
            (ENDPOINTS, CONVERSATIONS, "source_endpoint_id"),
            (CONVERSATIONS, CONVERSATIONS, "parent_id"),
            (CONVERSATIONS, PARTICIPANTS, "conversation_id"),
            (CONVERSATIONS, "participant_loaded_tools", "conversation_id"),
            (CONVERSATIONS, ITEMS, "conversation_id"),
            (CONVERSATIONS, "move_event_drains", "conversation_id"),
            (CONVERSATIONS, SEQUENCES, "conversation_id"),
            (CONVERSATIONS, "party_reactions", "party_conversation_id"),
            (CONVERSATIONS, "party_events", "conversation_id"),
            (CONVERSATIONS, "party_definitions", "conversation_id"),
            (PARTICIPANTS, CONVERSATIONS, "owner_participant_id"),
            (PARTICIPANTS, PARTICIPANTS, "parent_participant_id"),
            (PARTICIPANTS, "participant_loaded_tools", "participant_id"),
            (PARTICIPANTS, ITEMS, "author_id"),
            (PARTICIPANTS, "party_reactions", "reactor_participant_id"),
            (PARTICIPANTS, "party_events", "actor_participant_id"),
            (ITEMS, CONVERSATIONS, "anchor_item_id"),
            (ITEMS, CONVERSATIONS, "summary_up_to"),
            (ITEMS, "participant_loaded_tools", "loaded_by_item_id"),
            (ITEMS, "move_event_drains", "item_id"),
            (ITEMS, SEQUENCES, "item_id"),
            (ITEMS, "message_references", "from_message_id"),
            (ITEMS, "message_references", "to_message_id"),
            (ITEMS, "message_attachments", "message_id"),
            (ITEMS, "party_reactions", "message_id"),
            (SEQUENCES, SEQUENCES, "parent_id"),
            (SEQUENCES, SEQUENCES, "active_branch_child_id"),
            (SEQUENCES, SEQUENCES, "compaction_through_id"),
        ] {
            rewrite_reference(conn, referenced, table, column)?;
        }

        for (table, column) in [
            (CONVERSATIONS, "metadata"),
            (PARTICIPANTS, "config_overrides"),
            (ITEMS, "metadata"),
            (ITEMS, "arguments"),
        ] {
            rewrite_json_column(
                conn,
                table,
                column,
                &endpoint_mapping,
                &conversation_mapping,
                &participant_mapping,
                &item_mapping,
            )?;
        }

        for (table, mapping) in [
            (ENDPOINTS, &endpoint_mapping),
            (CONVERSATIONS, &conversation_mapping),
            (PARTICIPANTS, &participant_mapping),
            (ITEMS, &item_mapping),
            (SEQUENCES, &sequence_mapping),
        ] {
            if !mapping.is_empty() {
                // Unqualified `oplog` resolves to `main.oplog` during v73 and
                // `oplog_db.oplog` after v94.
                conn.execute(
                    "UPDATE oplog
                     SET row_pk = (SELECT canonical_id FROM external_row_id_aliases aliases
                                   WHERE aliases.table_name = ?1
                                     AND aliases.legacy_id = oplog.row_pk)
                     WHERE store_id = 'proxydb' AND table_name = ?1
                       AND EXISTS (SELECT 1 FROM external_row_id_aliases aliases
                                   WHERE aliases.table_name = ?1
                                     AND aliases.legacy_id = oplog.row_pk)",
                    params![table],
                )
                .map_err(|error| {
                    SqliteError::Other(format!(
                        "v73: canonicalize {table} oplog projection: {error}"
                    ))
                })?;
            }
        }

        crate::sqlite::fk_repair::repair_orphan_foreign_keys(conn, Some(REKEYED_TABLES), "v73")?;

        let changed = endpoint_mapping.len()
            + merged_endpoints.len()
            + conversation_mapping.len()
            + participant_mapping.len()
            + item_mapping.len()
            + sequence_mapping.len();
        conn.execute_batch("COMMIT;")
            .map_err(|error| SqliteError::Other(format!("v73: commit canonical rekey: {error}")))?;
        Ok(changed)
    })();

    if result.is_err() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|error| SqliteError::Other(format!("v73: restore foreign keys: {error}")))?;
    result
}
