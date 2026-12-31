//! Generic SQLite relational row-store and row-reconcile engine (`RowOp` apply,
//! `OpBatch` emission, full-row image reads, and keyset row reconciliation).

mod reconcile;
pub use reconcile::*;

use std::collections::HashSet;

use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{OptionalExtension, params, params_from_iter};

use super::SqliteError;
use super::oplog;
use crate::op::OrderKey;
use crate::row_op::{Column, Mutation, ProxyDbOp, Scalar, is_valid_ident};

pub trait ScalarSqlExt {
    fn into_sql(self) -> SqlValue;
    fn from_sql(v: ValueRef<'_>) -> Scalar;
}

impl ScalarSqlExt for Scalar {
    fn into_sql(self) -> SqlValue {
        match self {
            Scalar::Null => SqlValue::Null,
            Scalar::Int(i) => SqlValue::Integer(i),
            Scalar::Real(f) => SqlValue::Real(f),
            Scalar::Text(s) => SqlValue::Text(s),
            Scalar::Blob(b) => SqlValue::Blob(b),
        }
    }

    fn from_sql(v: ValueRef<'_>) -> Scalar {
        match v {
            ValueRef::Null => Scalar::Null,
            ValueRef::Integer(i) => Scalar::Int(i),
            ValueRef::Real(f) => Scalar::Real(f),
            ValueRef::Text(bytes) => Scalar::Text(String::from_utf8_lossy(bytes).into_owned()),
            ValueRef::Blob(bytes) => Scalar::Blob(bytes.to_vec()),
        }
    }
}

pub struct FkSuspendGuard<'a> {
    conn: &'a rusqlite::Connection,
}

impl<'a> FkSuspendGuard<'a> {
    pub fn for_mutation(
        conn: &'a rusqlite::Connection,
        mutation: &Mutation,
    ) -> Result<Option<Self>, SqliteError> {
        match mutation {
            Mutation::Upsert { .. } => {
                conn.execute_batch("PRAGMA foreign_keys = OFF;")
                    .map_err(|e| SqliteError::Other(format!("mesh fk suspend: {e}")))?;
                Ok(Some(Self { conn }))
            }
            Mutation::Delete => Ok(None),
        }
    }
}

impl Drop for FkSuspendGuard<'_> {
    fn drop(&mut self) {
        let _ = self.conn.execute_batch("PRAGMA foreign_keys = ON;");
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum RowWrite {
    Changed,
    Unchanged,
    Refused,
}

pub(crate) fn with_row_savepoint<T>(
    conn: &rusqlite::Connection,
    run: impl FnOnce() -> Result<T, SqliteError>,
    keep: impl FnOnce(&T) -> bool,
) -> Result<T, SqliteError> {
    conn.execute_batch("SAVEPOINT row_candidate")?;
    let result = run();
    if !result.as_ref().is_ok_and(keep) {
        conn.execute_batch("ROLLBACK TO row_candidate")?;
    }
    conn.execute_batch("RELEASE row_candidate")?;
    result
}

pub fn write_row_if_newer(
    conn: &rusqlite::Connection,
    store_id: &str,
    op: &ProxyDbOp,
    order_key: OrderKey,
    replicated_tables: &[&str],
) -> Result<bool, SqliteError> {
    Ok(
        project_row_if_newer(conn, store_id, op, order_key, replicated_tables)?
            == RowWrite::Changed,
    )
}

pub(crate) fn project_row_if_newer(
    conn: &rusqlite::Connection,
    store_id: &str,
    op: &ProxyDbOp,
    order_key: OrderKey,
    replicated_tables: &[&str],
) -> Result<RowWrite, SqliteError> {
    if !replicated_tables.contains(&op.table.as_str()) {
        return Ok(RowWrite::Refused);
    }
    let newest =
        oplog::newest_applied_in_store(conn, store_id, &op.table, &op.row_pk(), &order_key.op_id)?;
    if newest.is_some_and(|current| order_key <= current) {
        if matches!(op.mutation, Mutation::Upsert { .. }) {
            if with_row_savepoint(conn, || project_row(conn, op, replicated_tables), |_| false)?
                == RowWrite::Refused
            {
                return Ok(RowWrite::Refused);
            }
        }
        return Ok(RowWrite::Unchanged);
    }
    project_row(conn, op, replicated_tables)
}

pub fn upsert_matches_current_row(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
    columns: &[&Column],
) -> Result<bool, SqliteError> {
    let select = columns
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let clause = op
        .key
        .iter()
        .enumerate()
        .map(|(i, f)| format!("{} = ?{}", f.col, i + 1))
        .collect::<Vec<_>>()
        .join(" AND ");
    let sql = format!("SELECT {select} FROM {} WHERE {clause}", op.table);
    let key_values = op
        .key
        .iter()
        .map(|f| f.val.clone().into_sql())
        .collect::<Vec<_>>();
    conn.prepare_cached(&sql)
        .and_then(|mut stmt| {
            stmt.query_row(params_from_iter(key_values), |row| {
                for (i, column) in columns.iter().enumerate() {
                    if Scalar::from_sql(row.get_ref(i)?) != column.value {
                        return Ok(false);
                    }
                }
                Ok(true)
            })
            .optional()
        })
        .map(|matched| matched.unwrap_or(false))
        .map_err(|e| SqliteError::Other(format!("mesh row compare {}: {e}", op.table)))
}

struct TableSchema {
    columns: HashSet<String>,
    primary_key: Vec<String>,
    required_columns: Vec<String>,
}

fn local_table_schema(
    conn: &rusqlite::Connection,
    table: &str,
) -> Result<TableSchema, SqliteError> {
    let mut statement = conn.prepare_cached(&format!("PRAGMA main.table_info({table})"))?;
    let mut rows = statement.query([])?;
    let mut columns = HashSet::new();
    let mut primary_key = Vec::new();
    let mut required_columns = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let rank: i64 = row.get(5)?;
        if row.get::<_, bool>(3)? && row.get_ref(4)? == ValueRef::Null {
            required_columns.push(name.clone());
        }
        if rank > 0 {
            primary_key.push((rank, name.clone()));
        }
        columns.insert(name);
    }
    primary_key.sort_unstable_by_key(|(rank, _)| *rank);
    Ok(TableSchema {
        columns,
        required_columns,
        primary_key: primary_key.into_iter().map(|(_, name)| name).collect(),
    })
}

impl TableSchema {
    fn admits(&self, op: &ProxyDbOp) -> bool {
        self.admits_identity(op)
            && match &op.mutation {
                Mutation::Upsert { columns } => self
                    .required_columns
                    .iter()
                    .all(|name| columns.iter().any(|column| column.name == *name)),
                Mutation::Delete => true,
            }
    }

    fn admits_identity(&self, op: &ProxyDbOp) -> bool {
        if self.primary_key.is_empty()
            || self.primary_key.len() != op.key.len()
            || !self.primary_key.iter().zip(&op.key).all(|(name, key)| {
                *name == key.col && is_valid_ident(name) && key.val != Scalar::Null
            })
        {
            return false;
        }
        let Mutation::Upsert { columns } = &op.mutation else {
            return true;
        };
        let mut names = HashSet::with_capacity(columns.len());
        columns
            .iter()
            .all(|column| is_valid_ident(&column.name) && names.insert(column.name.as_str()))
            && op.key.iter().all(|key| {
                columns
                    .iter()
                    .any(|column| column.name == key.col && column.value == key.val)
            })
    }
}

/// `complete` is false for a table whose projection supplies the required
/// columns an upsert leaves out.
#[cfg(feature = "node-host")]
pub(crate) fn matches_local_schema(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
    complete: bool,
) -> Result<bool, SqliteError> {
    if !is_valid_ident(&op.table) {
        return Ok(false);
    }
    let schema = local_table_schema(conn, &op.table)?;
    Ok(if complete {
        schema.admits(op)
    } else {
        schema.admits_identity(op)
    })
}

/// Refuse a remote `sequences` upsert whose `parent_id` would create (or join)
/// a `parent_id` cycle. The edge is written as NULL so the row becomes a root
/// and the mesh converges without looping walks. Missing parent rows are
/// tolerated (they may arrive later through the dependency queue).
fn guard_sequence_parent_cycle(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
    columns: &mut [Column],
) -> Result<(), SqliteError> {
    let Some(pos) = columns.iter().position(|c| c.name == "parent_id") else {
        return Ok(());
    };
    let parent_id = match &columns[pos].value {
        Scalar::Text(parent_id) if !parent_id.is_empty() => parent_id.clone(),
        _ => return Ok(()),
    };
    let row_id = op.row_pk();
    if parent_id == row_id {
        tracing::warn!(
            child_id = %row_id,
            rejected_parent_id = %parent_id,
            "Refusing self-parented sequence row on mesh upsert"
        );
        columns[pos].value = Scalar::Null;
        return Ok(());
    }
    let conversation_id = columns
        .iter()
        .find_map(|c| match (&c.name as &str, &c.value) {
            ("conversation_id", Scalar::Text(v)) => Some(v.clone()),
            _ => None,
        })
        .or_else(|| {
            conn.query_row(
                "SELECT conversation_id FROM sequences WHERE id = ?1",
                params![row_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
        });
    let Some(conversation_id) = conversation_id else {
        return Ok(());
    };
    let (nodes, contains_child, reaches_root): (i64, bool, bool) = conn
        .query_row(
            "WITH RECURSIVE anc(id, parent_id) AS (
                 SELECT id, parent_id FROM sequences
                 WHERE conversation_id = ?1 AND id = ?2
                 UNION
                 SELECT p.id, p.parent_id FROM sequences p
                 JOIN anc ON p.id = anc.parent_id
                 WHERE p.conversation_id = ?1
             )
             SELECT
                 (SELECT COUNT(*) FROM anc),
                 EXISTS(SELECT 1 FROM anc WHERE id = ?3),
                 EXISTS(
                     SELECT 1 FROM anc a
                     WHERE a.parent_id IS NULL
                        OR NOT EXISTS (
                            SELECT 1 FROM sequences p
                            WHERE p.conversation_id = ?1 AND p.id = a.parent_id
                        )
                 )",
            params![conversation_id, &parent_id, &row_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|e| SqliteError::Other(format!("mesh sequences parent cycle probe: {e}")))?;
    if nodes == 0 {
        return Ok(());
    }
    if contains_child || !reaches_root {
        tracing::warn!(
            conversation_id = %conversation_id,
            child_id = %row_id,
            rejected_parent_id = %parent_id,
            "Refusing cyclic sequence parent_id on mesh row upsert"
        );
        columns[pos].value = Scalar::Null;
    }
    Ok(())
}

pub fn write_row(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
    replicated_tables: &[&str],
) -> Result<bool, SqliteError> {
    Ok(project_row(conn, op, replicated_tables)? == RowWrite::Changed)
}

pub(crate) fn project_row(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
    replicated_tables: &[&str],
) -> Result<RowWrite, SqliteError> {
    if !replicated_tables.contains(&op.table.as_str()) || !is_valid_ident(&op.table) {
        return Ok(RowWrite::Refused);
    }
    let schema = local_table_schema(conn, &op.table)?;
    if !schema.admits(op) {
        return Ok(RowWrite::Refused);
    }
    match &op.mutation {
        Mutation::Upsert { columns } => {
            let mut columns = columns
                .iter()
                .filter(|c| schema.columns.contains(&c.name))
                .cloned()
                .collect::<Vec<_>>();
            if op.table == "sequences" {
                guard_sequence_parent_cycle(conn, op, &mut columns)?;
            }
            let column_refs = columns.iter().collect::<Vec<_>>();
            if upsert_matches_current_row(conn, op, &column_refs)? {
                return Ok(RowWrite::Unchanged);
            }
            let names = columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let placeholders = (1..=columns.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let conflict_target = op
                .key
                .iter()
                .map(|f| f.col.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let assignments = columns
                .iter()
                .filter(|c| !op.key.iter().any(|f| f.col == c.name))
                .map(|c| format!("{} = excluded.{}", c.name, c.name))
                .collect::<Vec<_>>();
            let sql = if assignments.is_empty() {
                format!(
                    "INSERT INTO {} ({names}) VALUES ({placeholders})
                     ON CONFLICT ({conflict_target}) DO NOTHING",
                    op.table
                )
            } else {
                format!(
                    "INSERT INTO {} ({names}) VALUES ({placeholders})
                     ON CONFLICT ({conflict_target}) DO UPDATE SET {}",
                    op.table,
                    assignments.join(", ")
                )
            };
            let values = columns
                .iter()
                .map(|c| c.value.clone().into_sql())
                .collect::<Vec<_>>();
            match conn
                .prepare_cached(&sql)
                .and_then(|mut stmt| stmt.execute(params_from_iter(values)))
            {
                Ok(_) => Ok(RowWrite::Changed),
                Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.code == rusqlite::ErrorCode::ConstraintViolation
                        && !matches!(
                            error.extended_code,
                            rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
                                | rusqlite::ffi::SQLITE_CONSTRAINT_PINNED
                        ) =>
                {
                    Ok(RowWrite::Refused)
                }
                Err(e) => Err(SqliteError::Other(format!("mesh upsert {}: {e}", op.table))),
            }
        }
        Mutation::Delete => {
            let clause = op
                .key
                .iter()
                .enumerate()
                .map(|(i, f)| format!("{} = ?{}", f.col, i + 1))
                .collect::<Vec<_>>()
                .join(" AND ");
            let sql = format!("DELETE FROM {} WHERE {clause}", op.table);
            let values = op
                .key
                .iter()
                .map(|f| f.val.clone().into_sql())
                .collect::<Vec<_>>();
            match conn
                .prepare_cached(&sql)
                .and_then(|mut stmt| stmt.execute(params_from_iter(values)))
            {
                Ok(_) => Ok(RowWrite::Changed),
                Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
                {
                    Ok(RowWrite::Refused)
                }
                Err(e) => Err(SqliteError::Other(format!("mesh delete {}: {e}", op.table))),
            }
        }
    }
}
