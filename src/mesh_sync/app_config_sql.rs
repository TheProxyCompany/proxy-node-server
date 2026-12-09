//! Direct SQLite `app_config` helpers used across mesh sync, retention, and folder replication.

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};

use crate::sqlite::SqliteError;

pub fn get_app_config_in_txn(conn: &Connection, key: &str) -> Result<Option<String>, SqliteError> {
    conn.query_row(
        "SELECT value FROM app_config WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| SqliteError::Other(format!("App config query error: {error}")))
}

pub fn set_app_config_in_txn(conn: &Connection, key: &str, value: &str) -> Result<(), SqliteError> {
    let key = key.trim();
    let value = value.trim();
    if key.is_empty() {
        return Err(SqliteError::InvalidArgument(
            "app_config key is required".into(),
        ));
    }
    if value.is_empty() {
        return Err(SqliteError::InvalidArgument(
            "app_config value is required".into(),
        ));
    }
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO app_config (key, value, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE
         SET value = excluded.value,
             updated_at = excluded.updated_at",
        params![key, value, &now],
    )
    .map_err(|error| SqliteError::Other(format!("App config upsert error: {error}")))?;
    Ok(())
}

pub fn delete_app_config_in_txn(conn: &Connection, key: &str) -> Result<(), SqliteError> {
    let key = key.trim();
    if key.is_empty() {
        return Err(SqliteError::InvalidArgument(
            "app_config key is required".into(),
        ));
    }
    conn.execute("DELETE FROM app_config WHERE key = ?1", params![key])
        .map_err(|error| SqliteError::Other(format!("App config delete error: {error}")))?;
    Ok(())
}

pub fn delete_app_config_range_in_txn(
    conn: &Connection,
    lower: &str,
    upper: &str,
) -> Result<(), SqliteError> {
    conn.execute(
        "DELETE FROM app_config WHERE key >= ?1 AND key < ?2",
        params![lower, upper],
    )
    .map_err(|error| SqliteError::Other(format!("App config range delete error: {error}")))?;
    Ok(())
}
