//! CRDT precedence for `address_connections` and ask-phase seat departures.
//!
//! A pre-bind ask-phase failure (`issued_at IS NULL AND revoked_at IS NOT NULL`,
//! paired with `party_join.status = "gone"`) can race with the originating Mac
//! redeeming the OAuth code (`token IS NOT NULL AND issued_at IS NOT NULL AND
//! revoked_at IS NULL`). A live bound connection always dominates a pre-bind
//! ask failure regardless of HLC ordering, while explicit post-bind revocations
//! (`issued_at IS NOT NULL AND revoked_at IS NOT NULL`) replicate normally.

use rusqlite::{OptionalExtension, params};

use super::{Mutation, ProxyDbOp, Scalar, SqliteError};
use crate::mesh_sync::reconcile_rows::remote_writable_tables;
use crate::sqlite::rows::RowWrite;

fn col<'a>(op: &'a ProxyDbOp, name: &str) -> Option<&'a Scalar> {
    let Mutation::Upsert { columns } = &op.mutation else {
        return None;
    };
    columns
        .iter()
        .find(|column| column.name == name)
        .map(|column| &column.value)
}

fn non_empty_text(value: Option<&Scalar>) -> Option<&str> {
    match value {
        Some(Scalar::Text(text)) if !text.is_empty() => Some(text.as_str()),
        _ => None,
    }
}

fn integer(value: Option<&Scalar>) -> Option<i64> {
    match value {
        Some(Scalar::Int(number)) => Some(*number),
        _ => None,
    }
}

fn is_ask_phase_gone_config(config_overrides: Option<&str>) -> bool {
    let Some(raw) = config_overrides else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|value| {
            value
                .get("party_join")
                .and_then(|join| join.get("status"))
                .and_then(serde_json::Value::as_str)
                .map(|status| status == "gone")
        })
        .unwrap_or(false)
}

fn heal_ask_gone_participant(
    conn: &rusqlite::Connection,
    participant_id: &str,
) -> Result<(), SqliteError> {
    let row: Option<(Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT left_at, config_overrides FROM conversation_participants WHERE id = ?1",
            params![participant_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((Some(_left_at), config_overrides)) = row else {
        return Ok(());
    };
    if !is_ask_phase_gone_config(config_overrides.as_deref()) {
        return Ok(());
    }
    let updated_config = config_overrides.as_deref().and_then(|raw| {
        let mut parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
        if let Some(join) = parsed
            .get_mut("party_join")
            .and_then(serde_json::Value::as_object_mut)
        {
            join.insert("status".to_string(), serde_json::json!("bound"));
            join.remove("reason");
            join.remove("gone_at");
            join.remove("unreachable_since");
        }
        serde_json::to_string(&parsed).ok()
    });
    conn.execute(
        "UPDATE conversation_participants
         SET left_at = NULL, config_overrides = COALESCE(?2, config_overrides)
         WHERE id = ?1",
        params![participant_id, updated_config],
    )?;
    Ok(())
}

pub(super) fn intercept_row_write(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
) -> Result<Option<RowWrite>, SqliteError> {
    match op.table.as_str() {
        "address_connections" => intercept_address_connection(conn, op),
        "conversation_participants" => intercept_participant_departure(conn, op),
        _ => Ok(None),
    }
}

fn intercept_address_connection(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
) -> Result<Option<RowWrite>, SqliteError> {
    if !matches!(op.mutation, Mutation::Upsert { .. }) {
        return Ok(None);
    }
    let incoming_token = non_empty_text(col(op, "token"));
    let incoming_issued_at = integer(col(op, "issued_at"));
    let incoming_revoked_at = integer(col(op, "revoked_at"));
    let incoming_participant_id = non_empty_text(col(op, "participant_id"));

    let local: Option<(Option<String>, Option<i64>, Option<i64>)> = conn
        .query_row(
            "SELECT token, issued_at, revoked_at FROM address_connections WHERE id = ?1",
            params![op.row_pk()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    if let Some((ref _local_token, local_issued_at, local_revoked_at)) = local {
        // Pre-bind ask-phase failure must never overwrite an already-bound connection.
        if incoming_issued_at.is_none()
            && incoming_revoked_at.is_some()
            && local_issued_at.is_some()
        {
            return Ok(Some(RowWrite::Unchanged));
        }
        // A live bound connection overrides a stale pre-bind ask-phase failure
        // regardless of HLC ordering, and heals any ask-phase "gone" seat that
        // arrived ahead of it.
        if incoming_token.is_some()
            && incoming_issued_at.is_some()
            && incoming_revoked_at.is_none()
            && local_issued_at.is_none()
            && local_revoked_at.is_some()
        {
            let write = crate::sqlite::rows::project_row(conn, op, remote_writable_tables())?;
            if let Some(participant_id) = incoming_participant_id {
                heal_ask_gone_participant(conn, participant_id)?;
            }
            return Ok(Some(write));
        }
    }
    let local_explicitly_revoked_post_bind = matches!(local, Some((_, Some(_), Some(_))));
    if !local_explicitly_revoked_post_bind
        && incoming_token.is_some()
        && incoming_issued_at.is_some()
        && incoming_revoked_at.is_none()
        && let Some(participant_id) = incoming_participant_id
    {
        heal_ask_gone_participant(conn, participant_id)?;
    }
    Ok(None)
}

fn intercept_participant_departure(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
) -> Result<Option<RowWrite>, SqliteError> {
    if !matches!(op.mutation, Mutation::Upsert { .. }) {
        return Ok(None);
    }
    if non_empty_text(col(op, "left_at")).is_none() {
        return Ok(None);
    }
    if !is_ask_phase_gone_config(non_empty_text(col(op, "config_overrides"))) {
        return Ok(None);
    }
    let has_live_bound: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM address_connections
            WHERE participant_id = ?1
              AND token IS NOT NULL
              AND issued_at IS NOT NULL
              AND revoked_at IS NULL
        )",
        params![op.row_pk()],
        |row| row.get(0),
    )?;
    if has_live_bound {
        return Ok(Some(RowWrite::Unchanged));
    }
    Ok(None)
}
