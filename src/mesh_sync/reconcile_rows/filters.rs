//! Derived-row exclusion rules and live-row chunk visitor for row reconciliation.

use rusqlite::{OptionalExtension, params};

use super::{emit, oplog};
use crate::DeviceId;
use crate::mesh_sync::op::{Column, ProxyDbOpExt as _, STORE_ID, row_pk_of};
use crate::sqlite::SqliteError;
use crate::sqlite::rows::{RowDivergence, read_row_images_chunk, row_divergence};

fn col_text<'a>(columns: &'a [Column], name: &str) -> Option<&'a str> {
    columns
        .iter()
        .find_map(|col| match (col.name.as_str(), &col.value) {
            (n, crate::mesh_sync::op::Scalar::Text(val)) if n == name => Some(val.as_str()),
            _ => None,
        })
}

/// Skip CDN/registry rows, shipped file rows whose head is absent or
/// CDN/registry, and peer-originated `:self` participant placeholders so boot
/// backfill never stamps derived or local-only rows with a fresh HLC.
pub(super) fn skip_derived_row(
    conn: &rusqlite::Connection,
    table: &str,
    live: &[Column],
    head: Option<&[u8]>,
    local_device: DeviceId,
) -> Result<bool, SqliteError> {
    if table == "conversation_participants" {
        // Replicated conversations seed a local-only `:self` placeholder with
        // no oplog head so the originating device's signed participant op wins
        // on arrival. Skip minting that placeholder when another device
        // originated the parent conversation; locally originated pre-oplog
        // conversations still backfill normally.
        if head.is_none()
            && col_text(live, "kind") == Some("self")
            && let Some(conversation_id) = col_text(live, "conversation_id")
        {
            let parent_pk = row_pk_of(&[("id", conversation_id)]);
            if let Some(origin) = oplog::origin_device(conn, STORE_ID, "conversations", &parent_pk)?
            {
                return Ok(origin != local_device);
            }
        }
        return Ok(false);
    }
    let parent_source: Option<String> = if table == "skillset_skills" {
        match col_text(live, "skillset_id") {
            Some(skillset_id) => conn
                .query_row(
                    "SELECT source FROM skillsets WHERE id = ?1",
                    params![skillset_id],
                    |row| row.get(0),
                )
                .optional()?,
            None => None,
        }
    } else {
        None
    };
    let source = col_text(live, "source").or(parent_source.as_deref());
    let origin_table = if table == "skillset_skills" {
        "skillsets"
    } else {
        table
    };
    if matches!(
        (origin_table, source),
        ("agents" | "agent_loadouts", Some("cdn"))
            | ("loadout_skills" | "loadout_skillsets", Some("registry"))
            | ("skillsets", Some("builtin"))
    ) {
        return Ok(true);
    }
    if source != Some("file")
        || !matches!(
            table,
            "agents" | "agent_loadouts" | "loadout_skills" | "loadout_skillsets"
        )
    {
        return Ok(false);
    }
    if let Some(bytes) = head {
        if bytes.is_empty() {
            return Ok(false);
        }
        let previous = crate::mesh_sync::ProxyDbOp::decode(bytes)?;
        let crate::mesh_sync::Mutation::Upsert { columns } = previous.mutation else {
            return Ok(false);
        };
        let expected = if matches!(table, "loadout_skills" | "loadout_skillsets") {
            "registry"
        } else {
            "cdn"
        };
        if col_text(&columns, "source") != Some(expected) {
            return Ok(false);
        }
    }
    Ok(match table {
        "agents" => col_text(live, "id").is_some_and(is_builtin_agent_id_default),
        "agent_loadouts" => is_shipped_loadout_name_default(
            col_text(live, "agent_id").unwrap_or_default(),
            col_text(live, "name").unwrap_or_default(),
        ),
        "loadout_skills" | "loadout_skillsets" => {
            let Some(id) = col_text(live, "loadout_id") else {
                return Ok(false);
            };
            let parent: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT h.payload, CASE WHEN length(h.payload) = 0 THEN o.envelope END
                     FROM oplog_db.oplog_heads AS h
                     LEFT JOIN oplog_db.oplog AS o ON o.op_id = h.op_id
                     WHERE h.store_id=?1 AND h.table_name='agent_loadouts' AND h.row_pk=?2",
                    params![STORE_ID, row_pk_of(&[("id", id)])],
                    |row| {
                        let envelope: Option<Vec<u8>> = row.get(1)?;
                        Ok(crate::sqlite::oplog_heads::resolve_payload(
                            row.get(0)?,
                            envelope.as_deref(),
                        ))
                    },
                )
                .optional()?;
            match parent {
                None => true,
                Some(bytes) if bytes.is_empty() => false,
                Some(bytes) => matches!(
                    crate::mesh_sync::ProxyDbOp::decode(&bytes)?.mutation,
                    crate::mesh_sync::Mutation::Upsert { columns } if col_text(&columns, "source") == Some("cdn")
                ),
            }
        }
        _ => false,
    })
}

/// Visit each still-live row of `chunk` with its image and divergence. A row
/// deleted since the scan (or by a tombstone finish's FK cascade earlier in
/// this sweep) is skipped: its delete owns the log.
pub(super) fn for_each_live_row(
    conn: &rusqlite::Connection,
    table: &str,
    key_cols: &[&str],
    chunk: &[Vec<String>],
    mut visit: impl FnMut(
        &rusqlite::Connection,
        &[(&str, &str)],
        Vec<Column>,
        Option<&[u8]>,
        &RowDivergence,
    ) -> Result<(), SqliteError>,
) -> Result<(), SqliteError> {
    let keys: Vec<Vec<(&str, &str)>> = chunk
        .iter()
        .map(|key_vals| {
            key_cols
                .iter()
                .zip(key_vals)
                .map(|(col, val)| (*col, val.as_str()))
                .collect()
        })
        .collect();
    let row_pks: Vec<String> = keys.iter().map(|key| row_pk_of(key)).collect();
    let row_pk_refs: Vec<&str> = row_pks.iter().map(String::as_str).collect();
    let newest = oplog::newest_ops_in_store(conn, STORE_ID, table, &row_pk_refs)?;
    let mut live_rows = read_row_images_chunk(conn, table, key_cols, chunk)?;

    for (key, row_pk) in keys.iter().zip(&row_pks) {
        let Some(live) = live_rows.remove(row_pk) else {
            continue;
        };
        let newest_bytes = newest.get(row_pk).map(Vec::as_slice);
        let projection = if table == "conversations"
            && let Some(raw) = newest_bytes
        {
            super::super::conversation_image::projected_head(conn, row_pk, raw)?
        } else {
            None
        };
        let newest_bytes = projection.as_deref().or(newest_bytes);
        let divergence = row_divergence(newest_bytes, &live, emit::volatile_columns(table))?;
        visit(conn, key, live, newest_bytes, &divergence)?;
    }
    Ok(())
}

fn is_builtin_agent_id_default(id: &str) -> bool {
    matches!(id, "proxy" | "the-mogul" | "my-quant" | "the-savant")
}

fn is_shipped_loadout_name_default(_agent_id: &str, name: &str) -> bool {
    name == "Default"
}
