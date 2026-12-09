use super::*;

fn replay_conn() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "ATTACH DATABASE ':memory:' AS oplog_db;
         CREATE TABLE external_row_replay_queue (
             replay_id INTEGER PRIMARY KEY,
             op_id BLOB NOT NULL,
             envelope BLOB NOT NULL,
             attempts INTEGER NOT NULL,
             state TEXT NOT NULL,
             retry_at INTEGER NOT NULL,
             last_error TEXT,
             updated_at TEXT NOT NULL
         );
         CREATE INDEX idx_external_row_replay_pending
             ON external_row_replay_queue(retry_at, replay_id);
         CREATE TABLE oplog_db.oplog (
             op_id BLOB PRIMARY KEY,
             envelope BLOB NOT NULL,
             applied INTEGER NOT NULL
         );",
    )
    .unwrap();
    conn
}

#[test]
fn expired_replay_owner_cannot_mutate_or_retire_a_reclaimed_row() {
    let conn = replay_conn();
    let op_id = vec![0xA5; 32];
    let envelope = vec![0x5A; 16];
    conn.execute(
        "INSERT INTO external_row_replay_queue (
             replay_id, op_id, envelope, attempts, state, retry_at, updated_at
         ) VALUES (1, ?1, ?2, 2, 'pending', 200, datetime('now'))",
        params![&op_id, &envelope],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO oplog_db.oplog (op_id, envelope, applied) VALUES (?1, ?2, 1)",
        params![&op_id, &envelope],
    )
    .unwrap();

    let expired = ReplayJob {
        id: 1,
        op_id: op_id.clone(),
        attempts: 1,
        envelope: envelope.clone(),
        origin: ORIGIN_REMOTE,
    };
    assert!(!replay_job_claim_is_current(&conn, &expired, 100).unwrap());
    assert!(!quarantine_replay_job(&conn, &expired, 100, "stale").unwrap());
    assert!(
        !defer_replay_job(
            &conn,
            &expired,
            100,
            std::time::Duration::from_secs(1),
            "stale"
        )
        .unwrap()
    );
    retire_replayed_jobs(
        &conn,
        &[ReplayRetirement {
            replay_id: 1,
            op_id: op_id.clone(),
            envelope: envelope.clone(),
            attempts: 1,
            claimed_until: 100,
            suppressed: false,
        }],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT attempts, retry_at, state FROM external_row_replay_queue",
            [],
            |row| Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?
            ))
        )
        .unwrap(),
        (2, 200, "pending".to_string())
    );

    let owner = ReplayJob {
        attempts: 2,
        ..expired
    };
    assert!(replay_job_claim_is_current(&conn, &owner, 200).unwrap());
    retire_replayed_jobs(
        &conn,
        &[ReplayRetirement {
            replay_id: 1,
            op_id,
            envelope,
            attempts: 2,
            claimed_until: 200,
            suppressed: false,
        }],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM external_row_replay_queue",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}
