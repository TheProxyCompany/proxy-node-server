use super::{Connection, SqliteError};

pub(super) fn upgrade(conn: &Connection) -> Result<(), SqliteError> {
    let has_oplog_fk: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pragma_foreign_key_list('external_row_pending_ops', 'oplog_db')
            WHERE \"table\" = 'oplog'
         )",
        [],
        |row| row.get(0),
    )?;
    let has_legacy_logged_pending: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM oplog_db.external_row_pending_ops AS pending
            JOIN oplog_db.oplog AS oplog ON oplog.op_id = pending.op_id
            WHERE oplog.applied = 0
         )",
        [],
        |row| row.get(0),
    )?;
    if !has_oplog_fk && !has_legacy_logged_pending {
        return Ok(());
    }
    conn.execute_batch("SAVEPOINT upgrade_pending_rows")?;
    let result = (|| -> rusqlite::Result<()> {
        if has_oplog_fk {
            conn.execute_batch(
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
            )?;
        }
        if has_legacy_logged_pending {
            conn.execute_batch(
                "UPDATE oplog_db.external_row_pending_ops
                 SET envelope = COALESCE(envelope, (
                         SELECT o.envelope FROM oplog_db.oplog AS o
                         WHERE o.op_id = external_row_pending_ops.op_id AND o.applied = 0
                     )),
                     origin = COALESCE((
                         SELECT o.origin FROM oplog_db.oplog AS o
                         WHERE o.op_id = external_row_pending_ops.op_id AND o.applied = 0
                     ), origin),
                     verified_digest = COALESCE(verified_digest, (
                         SELECT v.envelope_sha256 FROM oplog_db.mesh_verified_ops AS v
                         WHERE v.op_id = external_row_pending_ops.op_id
                     )),
                     replay_floor = COALESCE(replay_floor, CASE
                         WHEN EXISTS (
                             SELECT 1 FROM oplog_db.proxydb_projection_queue AS q
                             WHERE q.op_id = external_row_pending_ops.op_id
                         ) THEN 1
                         ELSE NULL
                     END)
                 WHERE EXISTS (
                     SELECT 1 FROM oplog_db.oplog AS o
                     WHERE o.op_id = external_row_pending_ops.op_id AND o.applied = 0
                 );
                 DELETE FROM oplog_db.oplog_arrivals
                 WHERE op_id IN (
                     SELECT p.op_id FROM oplog_db.external_row_pending_ops AS p
                     JOIN oplog_db.oplog AS o ON o.op_id = p.op_id
                     WHERE p.envelope IS NOT NULL AND o.applied = 0
                 );
                 DELETE FROM oplog_db.proxydb_projection_queue
                 WHERE op_id IN (
                     SELECT p.op_id FROM oplog_db.external_row_pending_ops AS p
                     JOIN oplog_db.oplog AS o ON o.op_id = p.op_id
                     WHERE p.envelope IS NOT NULL AND o.applied = 0
                 );
                 DELETE FROM oplog_db.mesh_verified_ops
                 WHERE op_id IN (
                     SELECT p.op_id FROM oplog_db.external_row_pending_ops AS p
                     JOIN oplog_db.oplog AS o ON o.op_id = p.op_id
                     WHERE p.envelope IS NOT NULL AND o.applied = 0
                 );
                 DELETE FROM oplog_db.oplog
                 WHERE applied = 0
                   AND op_id IN (
                       SELECT op_id FROM oplog_db.external_row_pending_ops
                       WHERE envelope IS NOT NULL
                   );
                 UPDATE oplog_db.mesh_relay_state
                 SET stream_epoch = randomblob(32), compacted_through_seq = 0
                 WHERE singleton = 1
                   AND compacted_through_seq > COALESCE((
                       SELECT arrivals.relay_seq
                       FROM oplog_db.oplog_arrivals AS arrivals
                       CROSS JOIN oplog_db.oplog AS o ON o.op_id = arrivals.op_id
                       WHERE o.applied = 1
                       ORDER BY arrivals.relay_seq DESC
                       LIMIT 1
                   ), 0);",
            )?;
        }
        Ok(())
    })();
    if result.is_err() {
        conn.execute_batch("ROLLBACK TO upgrade_pending_rows")?;
    }
    conn.execute_batch("RELEASE upgrade_pending_rows")?;
    Ok(result?)
}
