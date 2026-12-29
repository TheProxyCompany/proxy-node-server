use rusqlite::{OptionalExtension, params};

use super::{Mutation, ProxyDbOp, Scalar, SqliteError};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AgentDeviceIdPolicy {
    Allow,
    StripDeviceId,
    Refuse,
}

/// Enforce signer self-binding on `agents.device_id`:
/// - Peers may only introduce their own signing `device_id`, never a foreign id.
/// - Deleting a row bound to another device, or sending a `device_id`-only op
///   that mutates another device's binding, is refused.
/// - A full-row upsert from another peer that self-rebinds or clears `device_id`
///   alongside other columns strips `device_id` so the local binding is preserved
///   while metadata edits still converge across paired Macs.
pub(super) fn agent_device_id_policy(
    conn: &rusqlite::Connection,
    op: &ProxyDbOp,
    signer: &crate::DeviceId,
) -> Result<AgentDeviceIdPolicy, SqliteError> {
    if op.table != "agents" {
        return Ok(AgentDeviceIdPolicy::Allow);
    }
    let signer_hex = signer.to_hex();
    let existing: Option<String> = conn
        .query_row(
            "SELECT device_id FROM agents WHERE id = ?1",
            params![op.row_pk()],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("agents device_id lookup: {error}")))?
        .flatten()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let foreign_owner = existing
        .as_deref()
        .filter(|bound| !bound.eq_ignore_ascii_case(&signer_hex));

    let (incoming, has_other_columns) = match &op.mutation {
        Mutation::Delete => {
            return Ok(if foreign_owner.is_none() {
                AgentDeviceIdPolicy::Allow
            } else {
                AgentDeviceIdPolicy::Refuse
            });
        }
        Mutation::Upsert { columns } => {
            let Some(column) = columns
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case("device_id"))
            else {
                return Ok(AgentDeviceIdPolicy::Allow);
            };
            let parsed = match &column.value {
                Scalar::Null => None,
                Scalar::Text(v) => Some(v.trim()).filter(|v| !v.is_empty()),
                _ => return Ok(AgentDeviceIdPolicy::Refuse),
            };
            let other = columns.iter().any(|c| {
                !c.name.eq_ignore_ascii_case("device_id")
                    && !op.key.iter().any(|k| k.col.eq_ignore_ascii_case(&c.name))
            });
            (parsed, other)
        }
    };
    let decision = match foreign_owner {
        Some(owner) if incoming.is_some_and(|val| val.eq_ignore_ascii_case(owner)) => {
            AgentDeviceIdPolicy::Allow
        }
        Some(_) if incoming.is_none_or(|val| val.eq_ignore_ascii_case(&signer_hex)) => {
            if has_other_columns {
                AgentDeviceIdPolicy::StripDeviceId
            } else {
                AgentDeviceIdPolicy::Refuse
            }
        }
        Some(_) => AgentDeviceIdPolicy::Refuse,
        None if incoming.is_none_or(|val| val.eq_ignore_ascii_case(&signer_hex)) => {
            AgentDeviceIdPolicy::Allow
        }
        None => AgentDeviceIdPolicy::Refuse,
    };
    if decision == AgentDeviceIdPolicy::Refuse {
        tracing::warn!(
            signer = %signer_hex.chars().take(8).collect::<String>(),
            agent_id = %op.row_pk(),
            "Refusing remote agents op violating device_id signer self-binding"
        );
    }
    Ok(decision)
}
