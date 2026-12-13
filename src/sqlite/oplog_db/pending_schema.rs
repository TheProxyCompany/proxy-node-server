use super::{Connection, SqliteError};

pub(super) fn upgrade(conn: &Connection) -> Result<(), SqliteError> {
    if !conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_list('external_row_pending_ops', 'oplog_db') WHERE \"table\" = 'oplog')", [], |row| row.get::<_, bool>(0))? {
        return Ok(());
    }
    conn.execute_batch("SAVEPOINT upgrade_pending_rows")?;
    let result = conn.execute_batch(
        "CREATE TEMP TABLE previous_pending AS SELECT op_id, queued_at FROM oplog_db.external_row_pending_ops;
         CREATE TEMP TABLE previous_dependencies AS SELECT * FROM oplog_db.external_row_pending_dependencies;
         DROP TABLE oplog_db.external_row_pending_dependencies;
         DROP TABLE oplog_db.external_row_pending_ops;
         CREATE TABLE oplog_db.external_row_pending_ops (
            op_id BLOB PRIMARY KEY, envelope BLOB, origin INTEGER NOT NULL DEFAULT 0,
            verified_digest BLOB, replay_floor INTEGER, queued_at TEXT NOT NULL);
         INSERT INTO oplog_db.external_row_pending_ops (op_id, queued_at) SELECT * FROM previous_pending;
         CREATE TABLE oplog_db.external_row_pending_dependencies (
            op_id BLOB NOT NULL REFERENCES external_row_pending_ops(op_id) ON DELETE CASCADE,
            table_name TEXT NOT NULL, row_id TEXT NOT NULL, PRIMARY KEY (op_id, table_name, row_id));
         INSERT INTO oplog_db.external_row_pending_dependencies SELECT * FROM previous_dependencies;
         CREATE INDEX oplog_db.idx_external_row_pending_dependency ON external_row_pending_dependencies(table_name, row_id, op_id);
         DROP TABLE temp.previous_dependencies;
         DROP TABLE temp.previous_pending;",
    );
    if result.is_err() {
        conn.execute_batch("ROLLBACK TO upgrade_pending_rows")?;
    }
    conn.execute_batch("RELEASE upgrade_pending_rows")?;
    Ok(result?)
}
