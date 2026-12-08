use super::{Connection, SqliteError};

/// Install and verify the dependency index used to wake deferred external-row
/// operations. This table was added after `external_row_pending_ops`, so it is
/// an explicit every-start invariant for databases created by older binaries.
/// Creating it is constant-time with respect to the oplog: the table starts
/// empty and pending rows are classified incrementally after startup.
pub(super) fn ensure_external_row_pending_dependency_schema(
    conn: &Connection,
) -> Result<(), SqliteError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS oplog_db.external_row_pending_dependencies (
             op_id       BLOB NOT NULL REFERENCES external_row_pending_ops(op_id) ON DELETE CASCADE,
             table_name  TEXT NOT NULL,
             row_id      TEXT NOT NULL,
             PRIMARY KEY (op_id, table_name, row_id)
         );
         CREATE INDEX IF NOT EXISTS oplog_db.idx_external_row_pending_dependency
             ON external_row_pending_dependencies(table_name, row_id, op_id);
         CREATE TABLE IF NOT EXISTS oplog_db.mesh_verified_ops (
             op_id            BLOB PRIMARY KEY REFERENCES oplog(op_id) ON DELETE CASCADE,
             envelope_sha256  BLOB NOT NULL CHECK (length(envelope_sha256) = 32)
         );",
    )
    .map_err(|error| {
        SqliteError::Other(format!(
            "create external-row pending dependency schema: {error}"
        ))
    })?;

    let (table_exists, index_exists, index_owner): (bool, bool, Option<String>) = conn
        .query_row(
            "SELECT
                 EXISTS (
                     SELECT 1 FROM oplog_db.sqlite_master
                     WHERE type = 'table' AND name = 'external_row_pending_dependencies'
                 ),
                 EXISTS (
                     SELECT 1 FROM oplog_db.sqlite_master
                     WHERE type = 'index' AND name = 'idx_external_row_pending_dependency'
                 ),
                 (
                     SELECT tbl_name FROM oplog_db.sqlite_master
                     WHERE type = 'index' AND name = 'idx_external_row_pending_dependency'
                 )",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| {
            SqliteError::Other(format!(
                "verify external-row pending dependency schema: {error}"
            ))
        })?;
    let table_columns = conn
        .prepare("PRAGMA oplog_db.table_info('external_row_pending_dependencies')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency table: {error}"
            ))
        })?;
    let expected_table_columns = vec![
        ("op_id".to_string(), "BLOB".to_string(), 1, 1),
        ("table_name".to_string(), "TEXT".to_string(), 1, 2),
        ("row_id".to_string(), "TEXT".to_string(), 1, 3),
    ];
    let index_columns = conn
        .prepare("PRAGMA oplog_db.index_info('idx_external_row_pending_dependency')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| row.get::<_, String>(2))?
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency index: {error}"
            ))
        })?;
    let expected_index_columns = vec![
        "table_name".to_string(),
        "row_id".to_string(),
        "op_id".to_string(),
    ];
    let index_key_shape = conn
        .prepare("PRAGMA oplog_db.index_xinfo('idx_external_row_pending_dependency')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency index key shape: {error}"
            ))
        })?
        .into_iter()
        .filter(|(_, _, _, key)| *key == 1)
        .collect::<Vec<_>>();
    let expected_index_key_shape = vec![
        (Some("table_name".to_string()), 0, "BINARY".to_string(), 1),
        (Some("row_id".to_string()), 0, "BINARY".to_string(), 1),
        (Some("op_id".to_string()), 0, "BINARY".to_string(), 1),
    ];
    let index_flags = conn
        .prepare("PRAGMA oplog_db.index_list('external_row_pending_dependencies')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency index flags: {error}"
            ))
        })?
        .into_iter()
        .find(|(name, _, _, _)| name == "idx_external_row_pending_dependency");
    let dependency_fks = conn
        .prepare("PRAGMA oplog_db.foreign_key_list('external_row_pending_dependencies')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "inspect external-row pending dependency foreign key: {error}"
            ))
        })?;
    let expected_dependency_fks = vec![(
        "external_row_pending_ops".to_string(),
        "op_id".to_string(),
        "op_id".to_string(),
        "NO ACTION".to_string(),
        "CASCADE".to_string(),
        "NONE".to_string(),
    )];
    let verified_columns = conn
        .prepare("PRAGMA oplog_db.table_info('mesh_verified_ops')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("inspect verified-op table: {error}")))?;
    let expected_verified_columns = vec![
        ("op_id".to_string(), "BLOB".to_string(), 0, 1),
        ("envelope_sha256".to_string(), "BLOB".to_string(), 1, 0),
    ];
    let verified_fks = conn
        .prepare("PRAGMA oplog_db.foreign_key_list('mesh_verified_ops')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("inspect verified-op foreign key: {error}")))?;
    let expected_verified_fks = vec![(
        "oplog".to_string(),
        "op_id".to_string(),
        "op_id".to_string(),
        "NO ACTION".to_string(),
        "CASCADE".to_string(),
        "NONE".to_string(),
    )];
    if !table_exists
        || !index_exists
        || index_owner.as_deref() != Some("external_row_pending_dependencies")
        || table_columns != expected_table_columns
        || index_columns != expected_index_columns
        || index_key_shape != expected_index_key_shape
        || index_flags
            != Some((
                "idx_external_row_pending_dependency".to_string(),
                0,
                "c".to_string(),
                0,
            ))
        || dependency_fks != expected_dependency_fks
        || verified_columns != expected_verified_columns
        || verified_fks != expected_verified_fks
    {
        return Err(SqliteError::Other(format!(
            "mesh runtime schema incomplete: table={table_exists} index={index_exists} index_owner={index_owner:?} table_columns={table_columns:?} index_columns={index_columns:?} index_key_shape={index_key_shape:?} index_flags={index_flags:?} dependency_fks={dependency_fks:?} verified_columns={verified_columns:?} verified_fks={verified_fks:?}"
        )));
    }
    Ok(())
}

/// Validate the append-ordered projection queue without attempting to repair
/// its unique index. The uniqueness constraint is created with a brand-new
/// table; if a populated queue later drifts, startup fails closed instead of
/// constructing an unbounded full-history index while the app is opening.
pub(super) fn validate_proxydb_projection_queue_schema(
    conn: &Connection,
) -> Result<(), SqliteError> {
    let table_sql: String = conn
        .query_row(
            "SELECT COALESCE((
                 SELECT sql FROM oplog_db.sqlite_master
                 WHERE type = 'table' AND name = 'proxydb_projection_queue'
             ), '')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| SqliteError::Other(format!("inspect projection queue SQL: {error}")))?;
    let columns = conn
        .prepare("PRAGMA oplog_db.table_info('proxydb_projection_queue')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("inspect projection queue columns: {error}"))
        })?;
    let expected_columns = vec![
        (
            "projection_seq".to_string(),
            "INTEGER".to_string(),
            0,
            None,
            1,
        ),
        ("op_id".to_string(), "BLOB".to_string(), 1, None, 0),
    ];
    let indexes = conn
        .prepare("PRAGMA oplog_db.index_list('proxydb_projection_queue')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("inspect projection queue indexes: {error}"))
        })?;
    let expected_indexes = vec![(
        "sqlite_autoindex_proxydb_projection_queue_1".to_string(),
        1,
        "u".to_string(),
        0,
    )];
    let index_keys = conn
        .prepare("PRAGMA oplog_db.index_xinfo('sqlite_autoindex_proxydb_projection_queue_1')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| SqliteError::Other(format!("inspect projection queue index: {error}")))?
        .into_iter()
        .filter(|(_, _, _, key)| *key == 1)
        .collect::<Vec<_>>();
    let expected_index_keys = vec![(Some("op_id".to_string()), 0, "BINARY".to_string(), 1)];
    let foreign_keys = conn
        .prepare("PRAGMA oplog_db.foreign_key_list('proxydb_projection_queue')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("inspect projection queue foreign key: {error}"))
        })?;
    let expected_foreign_keys = vec![(
        "oplog".to_string(),
        "op_id".to_string(),
        "op_id".to_string(),
        "NO ACTION".to_string(),
        "CASCADE".to_string(),
        "NONE".to_string(),
    )];
    let compact_sql = table_sql
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .flat_map(char::to_lowercase)
        .collect::<String>();

    if !compact_sql.contains("integerprimarykeyautoincrement")
        || columns != expected_columns
        || indexes != expected_indexes
        || index_keys != expected_index_keys
        || foreign_keys != expected_foreign_keys
    {
        return Err(SqliteError::Other(format!(
            "invalid proxydb projection queue schema: sql={table_sql:?} columns={columns:?} indexes={indexes:?} index_keys={index_keys:?} foreign_keys={foreign_keys:?}"
        )));
    }
    Ok(())
}
