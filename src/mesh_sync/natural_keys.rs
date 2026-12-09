//! Natural-key twin resolution for mesh apply.
//!
//! Some replicated tables carry a secondary UNIQUE constraint over a natural
//! key next to their `id` primary key (`agent_loadouts` is
//! `UNIQUE(agent_id, name)`). Rows derived from shared inputs -- standing-party
//! folder imports, registry onboarding on older builds -- were minted with
//! per-device random ids, so two devices can hold the same logical row under
//! different ids. Replicating either row onto the other device then violates
//! the natural-key UNIQUE, and because a failed apply backs the drain off, the
//! peer's entire op stream wedges behind that one op (fleet incident,
//! 2026-07-29).
//!
//! This module merges such twins at apply time instead of failing. The
//! lexicographically smaller id wins on every device -- both sides of a twin
//! pair see both ids, so both pick the same winner and the fleet converges
//! with no coordination. The losing id is recorded in
//! `external_row_id_aliases` (which also folds its LWW oplog projection into
//! the winner's row partition), local columns referencing the losing id are
//! re-pointed, and the op is materialized under the winner. Aliases make the
//! merge sticky: later ops still keyed by a losing id -- including deletes --
//! land on the winner. Re-resolving an already-merged op finds the winner row
//! under its own id and changes nothing, so the path is idempotent.

#[allow(unused_imports)]
use super::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};

use super::op::{Mutation, ProxyDbOp, Scalar};
use crate::sqlite::SqliteError;
use crate::sqlite::external_row_ids::{ALIAS_TABLE, remember_alias, resolve_alias};

/// A replicated table whose `id` primary key coexists with a natural-key
/// UNIQUE constraint, plus the local columns that reference that id.
///
/// Not covered (collisions there fail the op as before):
/// `default_assignments` holds two overlapping UNIQUEs
/// (`(scope, role, agent_id)` and `(scope, role, position)`), so one incoming
/// row can collide with two different local rows and a single-winner merge is
/// not well-defined; `agents.party_slot` is a nullable slot claim, not a row
/// identity. The external-thread tables (`conversations`, `items`, ...) derive
/// deterministic ids in [`crate::database::external_row_ids`] instead.
struct NaturalKey {
    table: &'static str,
    columns: &'static [&'static str],
    /// Local `(table, column)` pairs holding this table's id.
    id_references: &'static [(&'static str, &'static str)],
}

const NATURAL_KEYS: &[NaturalKey] = &[
    NaturalKey {
        table: "agent_loadouts",
        columns: &["agent_id", "name"],
        id_references: &[
            ("loadout_skills", "loadout_id"),
            ("loadout_skillsets", "loadout_id"),
            ("loadout_integrations", "loadout_id"),
            ("loadout_equipment_removals", "loadout_id"),
            ("thread_source_endpoints", "loadout_id"),
            ("conversation_participants", "loadout_id"),
        ],
    },
    NaturalKey {
        table: "format_roles",
        columns: &["format_id", "role"],
        id_references: &[],
    },
    NaturalKey {
        table: "harness_settings_schema",
        columns: &["harness_id", "key"],
        id_references: &[],
    },
    NaturalKey {
        table: "party_reactions",
        columns: &["message_id", "reactor_participant_id", "emoji"],
        id_references: &[],
    },
];

/// Materialize `op` against this replica's natural-key state: follow any
/// recorded twin alias, and when the op's image collides with a local row of a
/// different id on the natural key, merge the twins under the smaller id and
/// re-key the op onto the winner. Runs inside the apply transaction (FKs are
/// suspended for upserts by the caller's guard). Never fails on a collision.
pub(super) fn resolve(conn: &Connection, mut op: ProxyDbOp) -> Result<ProxyDbOp, SqliteError> {
    let Some(spec) = NATURAL_KEYS.iter().find(|spec| spec.table == op.table) else {
        return Ok(op);
    };
    let Some(mut op_id) = op_text_id(&op) else {
        return Ok(op);
    };
    if let Some(winner) = resolve_alias(conn, spec.table, &op_id)? {
        replace_op_id(&mut op, &winner);
        op_id = winner;
    }
    let Mutation::Upsert { columns } = &op.mutation else {
        return Ok(op);
    };
    let mut natural_key = Vec::with_capacity(spec.columns.len());
    for name in spec.columns {
        let Some(column) = columns.iter().find(|column| column.name == *name) else {
            return Ok(op);
        };
        natural_key.push(column.value.clone().into_sql());
    }
    let clause = spec
        .columns
        .iter()
        .enumerate()
        .map(|(i, name)| format!("{name} = ?{}", i + 1))
        .collect::<Vec<_>>()
        .join(" AND ");
    let local_id: Option<String> = conn
        .query_row(
            &format!("SELECT id FROM {} WHERE {clause}", spec.table),
            params_from_iter(natural_key),
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| {
            SqliteError::Other(format!("natural key probe {}: {error}", spec.table))
        })?;
    let Some(local_id) = local_id else {
        return Ok(op);
    };
    if local_id == op_id {
        return Ok(op);
    }
    if op_id < local_id {
        merge_local_twin(conn, spec, &local_id, &op_id)?;
    } else {
        remember_alias(conn, spec.table, &op_id, &local_id)?;
        redirect_aliases(conn, spec.table, &op_id, &local_id)?;
        replace_op_id(&mut op, &local_id);
    }
    tracing::info!(
        table = spec.table,
        "merged natural-key twin rows during mesh apply"
    );
    Ok(op)
}

/// Fold the local `loser` row into `winner`: re-point id references, move the
/// row onto the winner id, and record the alias (which also rewrites the
/// loser's LWW oplog projection so its history counts toward the winner row).
fn merge_local_twin(
    conn: &Connection,
    spec: &NaturalKey,
    loser: &str,
    winner: &str,
) -> Result<(), SqliteError> {
    for (table, column) in spec.id_references {
        conn.execute(
            &format!("UPDATE OR IGNORE {table} SET {column} = ?1 WHERE {column} = ?2"),
            params![winner, loser],
        )
        .map_err(|error| {
            SqliteError::Other(format!("twin merge re-point {table}.{column}: {error}"))
        })?;
        // A leftover means the winner already holds an equivalent row (a
        // junction PK collision made the UPDATE ignore it): drop the duplicate.
        conn.execute(
            &format!("DELETE FROM {table} WHERE {column} = ?1"),
            params![loser],
        )
        .map_err(|error| {
            SqliteError::Other(format!("twin merge dedupe {table}.{column}: {error}"))
        })?;
    }
    let winner_exists = conn
        .query_row(
            &format!("SELECT 1 FROM {} WHERE id = ?1", spec.table),
            params![winner],
            |_| Ok(()),
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("twin merge probe {}: {error}", spec.table)))?
        .is_some();
    if winner_exists {
        conn.execute(
            &format!("DELETE FROM {} WHERE id = ?1", spec.table),
            params![loser],
        )
        .map_err(|error| SqliteError::Other(format!("twin merge drop {}: {error}", spec.table)))?;
    } else {
        conn.execute(
            &format!("UPDATE {} SET id = ?1 WHERE id = ?2", spec.table),
            params![winner, loser],
        )
        .map_err(|error| {
            SqliteError::Other(format!("twin merge re-key {}: {error}", spec.table))
        })?;
    }
    remember_alias(conn, spec.table, loser, winner)?;
    redirect_aliases(conn, spec.table, loser, winner)
}

/// Keep alias chains flat: anything that previously merged into `loser` now
/// points straight at `winner`, so one lookup resolves any historical id.
fn redirect_aliases(
    conn: &Connection,
    table: &str,
    loser: &str,
    winner: &str,
) -> Result<(), SqliteError> {
    conn.execute(
        &format!(
            "UPDATE {ALIAS_TABLE} SET canonical_id = ?1 WHERE table_name = ?2 AND canonical_id = ?3"
        ),
        params![winner, table, loser],
    )
    .map_err(|error| SqliteError::Other(format!("twin merge redirect {table} aliases: {error}")))?;
    Ok(())
}

fn op_text_id(op: &ProxyDbOp) -> Option<String> {
    match op.key.as_slice() {
        [field] if field.col == "id" => match &field.val {
            Scalar::Text(id) => Some(id.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn replace_op_id(op: &mut ProxyDbOp, id: &str) {
    if let Some(field) = op.key.first_mut() {
        field.val = Scalar::Text(id.to_string());
    }
    if let Mutation::Upsert { columns } = &mut op.mutation
        && let Some(column) = columns.iter_mut().find(|column| column.name == "id")
    {
        column.value = Scalar::Text(id.to_string());
    }
}
