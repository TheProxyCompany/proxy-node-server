#![allow(unused_imports)]
use super::classify::{delete_pending_op, queue_pending_op};
use super::projection::{
    byte_bounded_id_page, enqueue_pending_wakes, maintenance_deadline_for_page,
};
use super::replay::*;
use super::row::{
    FkSuspendGuard, stats_refresh_conversation_id, thread_conversation_id, write_row_if_newer,
};
use super::{
    ByteBoundedIdPage, Mutation, NodeRowStore, ORIGIN_REMOTE, PendingWakeBatch, ProxyDbOp,
    REPLAY_CLAIM_TTL, REPLAY_COMPLETION_CLAIM_TTL, REPLAY_MAX_COMMIT_RESERVE,
    REPLAY_MIN_COMMIT_RESERVE, REPLAY_RELEASE_BUDGET, REPLAY_RETIREMENT_YIELD,
    REPLAY_TRANSACTION_MAX_ROWS, ReplayClaim, ReplayJob, ReplayMutationKind, ReplayProjection,
    ReplayRetirement, RowSyncHost, SLOW_REPLAY_RELEASE_DELAY, SqliteError, external_row_ids, oplog,
    remaining_maintenance_time, unix_millis,
};
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use crate::{OrderKey, SignedOp};
use rusqlite::{OptionalExtension, params, params_from_iter, types::Value as SqlValue};

pub(super) fn claim_replay_jobs(
    conn: &rusqlite::Connection,
    replay_ids: &[i64],
    claim_ttl: std::time::Duration,
    deadline: std::time::Instant,
) -> Result<ReplayClaim, SqliteError> {
    remaining_maintenance_time(deadline)?;
    if replay_ids.is_empty() {
        return Ok(ReplayClaim {
            jobs: Vec::new(),
            claimed_until: 0,
        });
    }
    let eligible_at = unix_millis();
    let claimed_until =
        eligible_at.saturating_add(claim_ttl.as_millis().min(i64::MAX as u128) as i64);
    let placeholders = std::iter::repeat_n("?", replay_ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let claim = format!(
        "UPDATE external_row_replay_queue
         SET attempts = attempts + 1, retry_at = ?1, updated_at = datetime('now')
         WHERE state = 'pending' AND retry_at <= ?2
           AND replay_id IN ({placeholders})"
    );
    let mut values = Vec::with_capacity(replay_ids.len() + 2);
    values.push(SqlValue::Integer(claimed_until));
    values.push(SqlValue::Integer(eligible_at));
    values.extend(replay_ids.iter().copied().map(SqlValue::Integer));
    let claimed = conn
        .execute(&claim, params_from_iter(values))
        .map_err(|error| SqliteError::Other(format!("claim external-row replay page: {error}")))?;
    if claimed == 0 {
        return Ok(ReplayClaim {
            jobs: Vec::new(),
            claimed_until,
        });
    }
    let read = format!(
        "SELECT replay_id, op_id, attempts, envelope, origin
         FROM external_row_replay_queue
         WHERE state = 'pending' AND retry_at = ?1
           AND replay_id IN ({placeholders})
         ORDER BY replay_id"
    );
    let mut values = Vec::with_capacity(replay_ids.len() + 1);
    values.push(SqlValue::Integer(claimed_until));
    values.extend(replay_ids.iter().copied().map(SqlValue::Integer));
    let jobs = conn
        .prepare_cached(&read)
        .and_then(|mut stmt| {
            stmt.query_map(params_from_iter(values), |row| {
                Ok(ReplayJob {
                    id: row.get(0)?,
                    op_id: row.get(1)?,
                    attempts: row.get(2)?,
                    envelope: row.get(3)?,
                    origin: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|error| {
            SqliteError::Other(format!("load claimed external-row replay page: {error}"))
        })?;
    if jobs.len() != claimed {
        return Err(SqliteError::Other(format!(
            "loaded {} of {claimed} claimed external-row replay jobs",
            jobs.len()
        )));
    }
    remaining_maintenance_time(deadline)?;
    Ok(ReplayClaim {
        jobs,
        claimed_until,
    })
}

pub(super) fn release_claimed_replay_jobs(
    conn: &rusqlite::Connection,
    replay_ids: &[i64],
    claimed_until: i64,
    preserve_completion_attempt: bool,
) -> Result<usize, SqliteError> {
    if replay_ids.is_empty() {
        return Ok(0);
    }
    let placeholders = std::iter::repeat_n("?", replay_ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let slow_retry_at = unix_millis()
        .saturating_add(SLOW_REPLAY_RELEASE_DELAY.as_millis().min(i64::MAX as u128) as i64);
    let release = format!(
        "UPDATE external_row_replay_queue
         SET attempts = CASE
                 WHEN ?3 AND attempts = 1 THEN 1
                 WHEN attempts > 0 THEN attempts - 1
                 ELSE 0
             END,
             retry_at = CASE WHEN ?3 OR attempts > 1 THEN ?2 ELSE 0 END,
             updated_at = datetime('now')
         WHERE state = 'pending' AND retry_at = ?1
           AND replay_id IN ({placeholders})"
    );
    let mut values = Vec::with_capacity(replay_ids.len() + 3);
    values.push(SqlValue::Integer(claimed_until));
    values.push(SqlValue::Integer(slow_retry_at));
    values.push(SqlValue::Integer(i64::from(preserve_completion_attempt)));
    values.extend(replay_ids.iter().copied().map(SqlValue::Integer));
    conn.execute(&release, params_from_iter(values))
        .map_err(|error| SqliteError::Other(format!("release external-row replay claims: {error}")))
}

pub(super) fn claimed_replay_jobs_remain(
    conn: &rusqlite::Connection,
    replay_ids: &[i64],
    claimed_until: i64,
) -> Result<bool, SqliteError> {
    if replay_ids.is_empty() {
        return Ok(false);
    }
    let placeholders = std::iter::repeat_n("?", replay_ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let query = format!(
        "SELECT EXISTS (
             SELECT 1 FROM external_row_replay_queue
             WHERE state = 'pending' AND retry_at = ?1
               AND replay_id IN ({placeholders})
         )"
    );
    let mut values = Vec::with_capacity(replay_ids.len() + 1);
    values.push(SqlValue::Integer(claimed_until));
    values.extend(replay_ids.iter().copied().map(SqlValue::Integer));
    conn.prepare_cached(&query)
        .and_then(|mut stmt| stmt.query_row(params_from_iter(values), |row| row.get(0)))
        .map_err(|error| SqliteError::Other(format!("check external-row replay claims: {error}")))
}

pub(super) fn replay_job_claim_is_current(
    conn: &rusqlite::Connection,
    job: &ReplayJob,
    claimed_until: i64,
) -> Result<bool, SqliteError> {
    conn.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM external_row_replay_queue
             WHERE replay_id = ?1 AND state = 'pending'
               AND retry_at = ?2 AND attempts = ?3
         )",
        params![job.id, claimed_until, job.attempts],
        |row| row.get(0),
    )
    .map_err(|error| SqliteError::Other(format!("verify external-row replay claim: {error}")))
}

pub(super) fn mark_replay_projection_for_retirement(
    conn: &rusqlite::Connection,
    job: &ReplayJob,
    claimed_until: i64,
) -> Result<i64, SqliteError> {
    let retirement_attempts = job.attempts.checked_add(1).ok_or_else(|| {
        SqliteError::Other(format!(
            "external-row replay {} exhausted its attempt counter",
            job.id
        ))
    })?;
    let updated = conn
        .prepare_cached(
            "UPDATE external_row_replay_queue
             SET attempts = ?4, updated_at = datetime('now')
             WHERE replay_id = ?1 AND state = 'pending'
               AND retry_at = ?2 AND attempts = ?3",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                job.id,
                claimed_until,
                job.attempts,
                retirement_attempts
            ])
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "mark external-row replay projection for retirement: {error}"
            ))
        })?;
    if updated != 1 {
        return Err(SqliteError::Other(format!(
            "external-row replay {} lost its claim before retirement marking",
            job.id
        )));
    }
    Ok(retirement_attempts)
}

pub(super) fn retire_replayed_jobs(
    conn: &rusqlite::Connection,
    jobs: &[ReplayRetirement],
) -> Result<(), SqliteError> {
    let mut retire = conn
        .prepare_cached(
            "DELETE FROM external_row_replay_queue
             WHERE replay_id = ?1
               AND op_id = ?2
               AND envelope = ?3
               AND state = 'pending'
               AND retry_at = ?4
               AND attempts = ?5
               AND EXISTS (
                   SELECT 1
                   FROM oplog_db.oplog AS oplog
                   WHERE oplog.op_id = ?2
                     AND oplog.envelope = ?3
                     AND oplog.applied = ?6
               )",
        )
        .map_err(|error| SqliteError::Other(format!("prepare replay retirement: {error}")))?;
    for job in jobs {
        let expected_applied = if job.suppressed { 0_i64 } else { 1_i64 };
        let deleted = retire
            .execute(params![
                job.replay_id,
                &job.op_id,
                &job.envelope,
                job.claimed_until,
                job.attempts,
                expected_applied
            ])
            .map_err(|error| SqliteError::Other(format!("retire external-row replay: {error}")))?;
        if deleted == 0 {
            tracing::debug!(
                replay_id = job.replay_id,
                op_id = %hex::encode(&job.op_id),
                "Replay retirement lost its claim fence; current owner will finish it"
            );
        }
    }
    Ok(())
}

pub(super) fn defer_replay_job(
    conn: &rusqlite::Connection,
    job: &ReplayJob,
    claimed_until: i64,
    delay: std::time::Duration,
    reason: &str,
) -> Result<bool, SqliteError> {
    let retry_at = unix_millis().saturating_add(delay.as_millis().min(i64::MAX as u128) as i64);
    conn.prepare_cached(
        "UPDATE external_row_replay_queue
         SET retry_at = ?2, last_error = ?3, updated_at = datetime('now')
         WHERE replay_id = ?1 AND state = 'pending'
           AND retry_at = ?4 AND attempts = ?5",
    )
    .and_then(|mut stmt| {
        stmt.execute(params![
            job.id,
            retry_at,
            reason,
            claimed_until,
            job.attempts
        ])
    })
    .map(|updated| updated == 1)
    .map_err(|error| SqliteError::Other(format!("defer external-row replay: {error}")))
}

pub(super) fn quarantine_replay_job(
    conn: &rusqlite::Connection,
    job: &ReplayJob,
    claimed_until: i64,
    error: &str,
) -> Result<bool, SqliteError> {
    let updated = conn
        .prepare_cached(
            "UPDATE external_row_replay_queue
         SET state = 'failed', retry_at = 0, last_error = ?2, updated_at = datetime('now')
         WHERE replay_id = ?1 AND state = 'pending'
           AND retry_at = ?3 AND attempts = ?4",
        )
        .and_then(|mut stmt| stmt.execute(params![job.id, error, claimed_until, job.attempts]))
        .map_err(|db_error| {
            SqliteError::Other(format!("quarantine external-row replay: {db_error}"))
        })?;
    if updated == 1 {
        tracing::error!(
            op_id = %hex::encode(&job.op_id),
            attempts = job.attempts,
            error,
            "Quarantining invalid external-row replay without blocking later work"
        );
    }
    Ok(updated == 1)
}

pub(super) fn replay_projection_in_txn(
    db: &impl RowSyncHost,
    signed: &SignedOp,
    signed_decoded: &ProxyDbOp,
    order_key: OrderKey,
    origin: i64,
) -> Result<ReplayProjection, SqliteError> {
    let conn = db.sqlite_conn();
    let durable_envelope: Option<Vec<u8>> = conn
        .prepare_cached("SELECT envelope FROM oplog_db.oplog WHERE op_id = ?1")
        .and_then(|mut stmt| {
            stmt.query_row(params![signed.id.as_bytes().as_slice()], |row| row.get(0))
                .optional()
        })
        .map_err(|error| SqliteError::Other(format!("read replay envelope: {error}")))?;
    let candidate = signed
        .to_bytes()
        .map_err(|error| SqliteError::Other(format!("encode replay envelope: {error}")))?;
    match durable_envelope.as_deref() {
        Some(durable) if durable != candidate.as_slice() => {
            return Err(SqliteError::Other(
                "queued replay does not match its durable oplog envelope".to_string(),
            ));
        }
        Some(_) => {}
        None => {
            oplog::append(
                conn,
                signed,
                &signed_decoded.table,
                &signed_decoded.row_pk(),
                origin,
            )?;
        }
    }

    let materialized = external_row_ids::canonicalize_remote_op(conn, signed_decoded)?
        .map(|decoded| super::row::resolve_row(conn, decoded))
        .transpose()?;
    let Some(materialized) = materialized else {
        queue_pending_op(conn, &signed.id, signed_decoded)?;
        return Ok(ReplayProjection::Waiting);
    };
    let stats_conversation = stats_refresh_conversation_id(conn, &materialized)?;
    let suppressed = super::row::incoming_cdn_suppressed(conn, &materialized)?;
    let applied = if suppressed {
        super::classify::mark_unapplied(conn, &signed.id)?;
        false
    } else {
        conn.prepare_cached(
            "UPDATE oplog_db.oplog
         SET table_name = ?1, row_pk = ?2, applied = 1
         WHERE op_id = ?3",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                &materialized.table,
                materialized.row_pk(),
                signed.id.as_bytes().as_slice()
            ])
        })
        .map_err(|error| SqliteError::Other(format!("restore replay oplog projection: {error}")))?;
        oplog::upsert_head(conn, signed, &materialized.table, &materialized.row_pk())?;
        write_row_if_newer(db, conn, &materialized, order_key)?
    };
    delete_pending_op(conn, &signed.id)?;
    let mut identities = vec![
        (signed_decoded.table.clone(), signed_decoded.row_pk()),
        (materialized.table.clone(), materialized.row_pk()),
    ];
    identities.sort();
    identities.dedup();
    enqueue_pending_wakes(conn, &identities)?;
    if applied {
        db.on_row_written_in_txn(&materialized, stats_conversation.as_deref())?;
    }
    Ok(ReplayProjection::Projected {
        applied,
        suppressed,
        materialized,
    })
}

#[cfg(test)]
mod replay_claim_fence_tests {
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
}
