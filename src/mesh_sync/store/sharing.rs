use crate::{SignedOp, row_op::ProxyDbOp, sqlite::SqliteError};
use rusqlite::{Connection, OptionalExtension};

const TABLES: [&str; 6] = [
    "lifemap_receive_cursors",
    "lifemap_channels",
    "life_map_audience",
    "lifemap_heads",
    "lifemap_served",
    "lifemap_channel_drive",
];

pub(crate) fn protected(table: &str) -> bool {
    const ARCHIVE: &str = "archived_pre_consent_";
    let table = table
        .split_at_checked(ARCHIVE.len())
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case(ARCHIVE))
        .map_or(table, |(_, name)| name);
    TABLES.iter().any(|name| name.eq_ignore_ascii_case(table))
}

pub fn is_channel_decision(row: &ProxyDbOp) -> bool {
    use crate::row_op::{KeyField, Mutation, Scalar};
    let [
        KeyField {
            col,
            val: Scalar::Text(id),
        },
    ] = row.key.as_slice()
    else {
        return false;
    };
    if row.table != "lifemap_channels"
        || col != "id"
        || !crate::oauth::life_map::valid_channel_id(id)
    {
        return false;
    }
    let Mutation::Upsert { columns } = &row.mutation else {
        return true;
    };
    let value = |name: &str| {
        columns
            .iter()
            .find(|col| col.name == name)
            .map(|col| &col.value)
    };
    columns.len() == 7
        && matches!(value("id"), Some(Scalar::Text(signed_id)) if id == signed_id)
        && matches!(value("approval_hash"), Some(Scalar::Text(hash)) if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        && matches!(value("peer_address"), Some(Scalar::Text(host)) if crate::address::AgentAddress::parse(host).is_ok_and(|address| address.agent.is_none() && address.host() == *host))
        && matches!(value("client_id"), Some(Scalar::Text(client)) if !client.is_empty())
        && matches!(value("roots"), Some(Scalar::Text(roots)) if valid_roots(roots))
        && matches!(value("radius"), Some(Scalar::Int(0..=3)))
        && matches!(value("withdrawn"), Some(Scalar::Int(0..=1)))
}

fn valid_roots(encoded: &str) -> bool {
    encoded.len() <= 256 * 1024
        && serde_json::from_str::<Vec<String>>(encoded).is_ok_and(|ids| {
            ids.len() <= crate::life_map_wire::MAX_NODES
                && ids.windows(2).all(|pair| pair[0] < pair[1])
                && ids.iter().all(|id| id == "me" || valid_subject(id, "*"))
        })
}

pub fn valid_audience(value: &str) -> bool {
    matches!(value, "private" | "public" | "team")
        || value
            .strip_prefix("channel:")
            .is_some_and(crate::oauth::life_map::valid_channel_id)
}

pub fn valid_subject(id: &str, field: &str) -> bool {
    !id.is_empty()
        && id.len() <= 512
        && !id.chars().any(char::is_control)
        && if id == "me" {
            matches!(field, "identity" | "working_on")
        } else {
            field == "*"
        }
}

pub fn audience_subject(row: &ProxyDbOp) -> Option<(&str, &str)> {
    use crate::row_op::{KeyField, Mutation, Scalar};
    let [
        KeyField {
            col: item,
            val: Scalar::Text(id),
        },
        KeyField {
            col: part,
            val: Scalar::Text(field),
        },
    ] = row.key.as_slice()
    else {
        return None;
    };
    if row.table != "life_map_audience"
        || item != "element_id"
        || part != "field"
        || !valid_subject(id, field)
    {
        return None;
    }
    if let Mutation::Upsert { columns } = &row.mutation {
        if columns.len() != 3
            || ![("element_id", id), ("field", field)]
                .iter()
                .all(|(name, value)| {
                    columns.iter().any(|col| {
                        col.name == *name
                            && matches!(&col.value, Scalar::Text(actual) if actual == *value)
                    })
                })
            || !columns.iter().any(|col| {
                col.name == "audience"
                    && matches!(&col.value, Scalar::Text(value) if valid_audience(value))
            })
        {
            return None;
        }
    }
    Some((id, field))
}

pub fn is_received_head(row: &ProxyDbOp) -> bool {
    use crate::row_op::{KeyField, Mutation, Scalar};
    let [
        KeyField {
            col: element,
            val: Scalar::Text(id),
        },
        KeyField {
            col: channel,
            val: Scalar::Text(connection),
        },
    ] = row.key.as_slice()
    else {
        return false;
    };
    if row.table != "lifemap_heads"
        || element != "element_id"
        || channel != "channel_id"
        || !valid_subject(id, "*")
        || !crate::oauth::life_map::valid_channel_id(connection)
    {
        return false;
    }
    let Mutation::Upsert { columns } = &row.mutation else {
        return true;
    };
    let value = |name: &str| {
        columns
            .iter()
            .find(|column| column.name == name)
            .map(|column| &column.value)
    };
    columns.len() == 8
        && value("element_id") == Some(&row.key[0].val)
        && value("channel_id") == Some(&row.key[1].val)
        && matches!(value("owner_address"),Some(Scalar::Text(host)) if crate::address::AgentAddress::parse(host).is_ok_and(|address|address.agent.is_none() && address.host()==*host))
        && matches!(value("origin_hlc"), Some(Scalar::Int(_)))
        && ["origin_device", "origin_op_id"]
            .iter()
            .all(|name| matches!(value(name),Some(Scalar::Blob(bytes)) if bytes.len()==32))
        && matches!(value("audience"),Some(Scalar::Text(audience)) if audience=="shared")
        && matches!(value("material"),Some(Scalar::Text(material)) if material.len() <= 8192)
}

pub fn verify_account_decision(
    conn: &Connection,
    mesh: &crate::mesh_sync::MeshContext,
    op: &SignedOp,
) -> Result<Vec<u8>, SqliteError> {
    let denied = || {
        SqliteError::InvalidArgument("Sharing decisions require a trusted account device".into())
    };
    let key = if op.body.device == mesh.identity.device_id() {
        mesh.identity.public_key_sec1().to_vec()
    } else {
        conn.prepare_cached(
            "SELECT public_key FROM devices WHERE device_id = ?1 AND trusted = 1 AND mesh_scope = 'full'
             AND NOT EXISTS (SELECT 1 FROM device_retirements WHERE device_id = ?1)"
        )?.query_row([op.body.device.to_hex()], |row| row.get(0)).optional()?.ok_or_else(denied)?
    };
    op.verify_with_sec1(&key)
        .map_err(|_| SqliteError::InvalidArgument("Invalid sharing signature".into()))?;
    Ok(key)
}

pub fn admit_account_decision(
    conn: &Connection,
    mesh: &crate::mesh_sync::MeshContext,
    op: &SignedOp,
) -> Result<(), SqliteError> {
    let key = verify_account_decision(conn, mesh, op)?;
    if op.body.device == mesh.identity.device_id() {
        return Ok(());
    }
    let roster = mesh
        .candidates
        .try_lock()
        .map_err(|_| SqliteError::Busy("Account device list is unavailable".into()))?;
    let hex_key = hex::encode(key);
    if roster.iter().any(|candidate| {
        candidate.account_authenticated
            && candidate.mesh_public_key_hex.as_deref() == Some(&hex_key)
    }) {
        Ok(())
    } else {
        Err(SqliteError::InvalidArgument(
            "Sharing decisions require a trusted account device".into(),
        ))
    }
}

pub(super) fn admit(
    db: &impl super::RowSyncHost,
    op: &SignedOp,
    row: &ProxyDbOp,
) -> Result<(), SqliteError> {
    if !protected(&row.table) {
        return Ok(());
    }
    if (!is_channel_decision(row) && audience_subject(row).is_none() && !is_received_head(row))
        || op.body.store.as_str() != crate::row_op::STORE_ID
        || op.body.v != crate::ENVELOPE_VERSION
    {
        return Err(SqliteError::InvalidArgument(
            "Invalid sharing decision".into(),
        ));
    }
    db.admit_sharing_decision(op, row)
}
