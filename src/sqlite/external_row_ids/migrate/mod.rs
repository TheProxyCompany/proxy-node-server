mod helpers;

use std::collections::HashSet;

use rusqlite::{Connection, params};

use super::{
    CONVERSATIONS, ENDPOINTS, ITEMS, PARTICIPANTS, SEQUENCES, canonical_conversation_id,
    canonical_endpoint_id, canonical_item_id, canonical_self_participant_id, canonical_sequence_id,
};
use crate::sqlite::SqliteError;

use helpers::{
    REKEYED_TABLES, changed_mapping, final_id, insert_aliases as write_aliases,
    merge_duplicate_endpoints as merge_endpoints, rekey_rows as apply_rekey_rows,
    rewrite_json_column, rewrite_reference, table_has_columns, validate_mapping as check_mapping,
};
#[cfg(test)]
pub(super) use helpers::{insert_aliases, merge_duplicate_endpoints, rekey_rows, validate_mapping};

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
            merge_endpoints(conn, changed_mapping(endpoint_rows))?;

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
            check_mapping(conn, table, mapping)?;
            write_aliases(conn, table, mapping)?;
        }
        write_aliases(conn, ENDPOINTS, &merged_endpoints)?;

        for (table, mapping) in [
            (ENDPOINTS, &endpoint_mapping),
            (CONVERSATIONS, &conversation_mapping),
            (PARTICIPANTS, &participant_mapping),
            (ITEMS, &item_mapping),
            (SEQUENCES, &sequence_mapping),
        ] {
            apply_rekey_rows(conn, table, mapping)?;
        }

        for (referenced, table, column) in [
            (ENDPOINTS, CONVERSATIONS, "source_endpoint_id"),
            (CONVERSATIONS, CONVERSATIONS, "parent_id"),
            (CONVERSATIONS, CONVERSATIONS, "group_parent_id"),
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
