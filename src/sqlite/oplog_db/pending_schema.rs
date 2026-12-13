use super::{Connection, SqliteError};
use crate::OpId;

pub(super) fn upgrade(conn: &Connection) -> Result<(), SqliteError> {
    if pending_migration(conn)?.is_none() {
        let invalid_floor: bool = conn.query_row(
            "SELECT compacted_through_seq, (SELECT relay_seq FROM oplog_db.oplog_arrivals
             ORDER BY relay_seq DESC LIMIT 1) FROM oplog_db.mesh_relay_state WHERE singleton = 1",
            [],
            |row| Ok(row.get::<_, i64>(0)? > row.get::<_, Option<i64>>(1)?.unwrap_or(0)),
        )?;
        if !invalid_floor {
            return Ok(());
        }
    }
    conn.execute_batch("SAVEPOINT upgrade_pending_rows")?;
    let result = (|| {
        if let Some((has_oplog_fk, version)) = pending_migration(conn)? {
            migrate(conn, has_oplog_fk, version)?;
        }
        repair_relay_floor(conn)
    })();
    if result.is_err() {
        conn.execute_batch("ROLLBACK TO upgrade_pending_rows")?;
    }
    conn.execute_batch("RELEASE upgrade_pending_rows")?;
    result
}

fn pending_migration(conn: &Connection) -> Result<Option<(bool, i64)>, SqliteError> {
    let has_oplog_fk: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_list('external_row_pending_ops', 'oplog_db') WHERE \"table\" = 'oplog')",
        [],
        |row| row.get(0),
    )?;
    let version: i64 =
        conn.pragma_query_value(Some("oplog_db"), "user_version", |row| row.get(0))?;
    let has_legacy_logged_pending: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM oplog_db.external_row_pending_ops AS pending
         CROSS JOIN oplog_db.oplog AS oplog ON oplog.op_id = pending.op_id)",
        [],
        |row| row.get(0),
    )?;
    Ok((has_oplog_fk || version < 1 || has_legacy_logged_pending)
        .then_some((has_oplog_fk, version)))
}

fn migrate(conn: &Connection, has_oplog_fk: bool, version: i64) -> Result<(), SqliteError> {
    if has_oplog_fk {
        conn.execute_batch(
            "CREATE TEMP TABLE previous_pending AS SELECT op_id, queued_at FROM oplog_db.external_row_pending_ops;
             CREATE TEMP TABLE previous_dependencies AS SELECT * FROM oplog_db.external_row_pending_dependencies;
             DROP TABLE oplog_db.external_row_pending_dependencies;
             DROP TABLE oplog_db.external_row_pending_ops;
             CREATE TABLE oplog_db.external_row_pending_ops (
                op_id BLOB PRIMARY KEY, envelope BLOB, origin INTEGER NOT NULL DEFAULT 0,
                verified_digest BLOB, replay_floor INTEGER, queued_at TEXT NOT NULL);
             INSERT INTO oplog_db.external_row_pending_ops (op_id, queued_at) SELECT * FROM temp.previous_pending;
             CREATE TABLE oplog_db.external_row_pending_dependencies (
                op_id BLOB NOT NULL REFERENCES external_row_pending_ops(op_id) ON DELETE CASCADE,
                table_name TEXT NOT NULL, row_id TEXT NOT NULL, PRIMARY KEY (op_id, table_name, row_id));
             INSERT INTO oplog_db.external_row_pending_dependencies SELECT * FROM temp.previous_dependencies;
             CREATE INDEX oplog_db.idx_external_row_pending_dependency ON external_row_pending_dependencies(table_name, row_id, op_id);
             DROP TABLE temp.previous_dependencies;
             DROP TABLE temp.previous_pending;",
        )?;
    }
    conn.execute(
        "CREATE TEMP TABLE retracting_ops AS
         SELECT pending.op_id FROM oplog_db.external_row_pending_ops AS pending
         CROSS JOIN oplog_db.oplog AS oplog ON oplog.op_id = pending.op_id
         UNION SELECT op_id FROM oplog_db.oplog WHERE ?1 AND applied = 0",
        [has_oplog_fk || version < 1],
    )?;
    {
        let mut ids = conn.prepare("SELECT op_id FROM temp.retracting_ops")?;
        for id in ids.query_map([], |row| row.get::<_, [u8; 32]>(0))? {
            remove_logged_op(conn, &OpId::from_bytes(id?))?;
        }
    }
    conn.execute_batch("DROP TABLE temp.retracting_ops")?;
    if version < 1 {
        conn.pragma_update(Some("oplog_db"), "user_version", 1)?;
    }
    Ok(())
}

pub(crate) fn retract_logged_op(conn: &Connection, id: &OpId) -> Result<(), SqliteError> {
    remove_logged_op(conn, id)?;
    repair_relay_floor(conn)
}

fn remove_logged_op(conn: &Connection, id: &OpId) -> Result<(), SqliteError> {
    let key = [id.as_bytes().as_slice()];
    conn.prepare_cached(
        "UPDATE oplog_db.external_row_pending_ops AS pending
         SET envelope = logged.envelope, origin = logged.origin,
             verified_digest = COALESCE((SELECT envelope_sha256 FROM oplog_db.mesh_verified_ops WHERE op_id = ?1),
                 CASE WHEN pending.envelope = logged.envelope THEN pending.verified_digest END),
             replay_floor = COALESCE(pending.replay_floor,
                 (SELECT 1 FROM oplog_db.proxydb_projection_queue WHERE op_id = ?1))
         FROM oplog_db.oplog AS logged WHERE logged.op_id = ?1 AND pending.op_id = ?1",
    )?.execute(key)?;
    conn.prepare_cached("UPDATE oplog_db.oplog SET applied = 0 WHERE op_id = ?1")?
        .execute(key)?;
    crate::sqlite::oplog_heads::demote_head(conn, id)?;
    for sql in [
        "DELETE FROM oplog_db.oplog_arrivals WHERE op_id = ?1",
        "DELETE FROM oplog_db.proxydb_projection_queue WHERE op_id = ?1",
        "DELETE FROM oplog_db.mesh_verified_ops WHERE op_id = ?1",
        "DELETE FROM oplog_db.oplog WHERE op_id = ?1",
    ] {
        conn.prepare_cached(sql)?.execute(key)?;
    }
    Ok(())
}

fn repair_relay_floor(conn: &Connection) -> Result<(), SqliteError> {
    conn.prepare_cached(
        "UPDATE oplog_db.mesh_relay_state SET compacted_through_seq = head,
             stream_epoch = (WITH candidate(epoch) AS MATERIALIZED (SELECT randomblob(32))
                 SELECT CASE WHEN epoch = zeroblob(32) THEN CAST(x'01' || substr(epoch, 2) AS BLOB) ELSE epoch END FROM candidate)
         FROM (SELECT COALESCE(MAX(relay_seq), 0) AS head FROM oplog_db.oplog_arrivals)
         WHERE singleton = 1 AND compacted_through_seq > head",
    )?.execute([])?;
    Ok(())
}
