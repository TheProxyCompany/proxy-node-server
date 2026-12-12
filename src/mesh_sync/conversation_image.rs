use super::store::DEVICE_LOCAL_TABLES;
use super::{Column, KeyField, Mutation, ProxyDbOp, ProxyDbOpExt, STORE_ID, Scalar};
use crate::OrderKey;
use crate::sqlite::{SqliteError, oplog, rows};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

type Stamp = (u64, [u8; 32], [u8; 32]);
type Register<T> = Option<(Stamp, T)>;
const CONFIG_KEYS: [&str; 4] = [
    "party_dispatch",
    "party_format",
    "party_id",
    "party_definition_id",
];

fn assign<T>(slot: &mut Register<T>, stamp: Stamp, value: impl FnOnce() -> T) {
    if slot.as_ref().is_none_or(|(current, _)| stamp > *current) {
        *slot = Some((stamp, value()));
    }
}

#[derive(Clone, PartialEq, Default, Serialize, Deserialize)]
struct Images {
    party: Register<Vec<Column>>,
    direct: Register<Vec<Column>>,
    boundary: Register<Mutation>,
    config: [Register<String>; 4],
}

fn text<'a>(columns: &'a [Column], name: &str) -> Option<&'a str> {
    columns.iter().find_map(|column| match &column.value {
        Scalar::Text(value) if column.name == name => Some(value.as_str()),
        _ => None,
    })
}

fn metadata(columns: &[Column]) -> Map<String, Value> {
    text(columns, "metadata")
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default()
}

impl Images {
    fn include(&mut self, order: OrderKey, mutation: &Mutation) {
        let stamp = (
            order.hlc.0,
            *order.device.as_bytes(),
            *order.op_id.as_bytes(),
        );
        if self.boundary.as_ref().is_some_and(|(cut, _)| stamp <= *cut) {
            return;
        }
        match mutation {
            Mutation::Upsert { columns } if text(columns, "kind") == Some("party") => {
                assign(&mut self.party, stamp, || columns.clone());
                let fields = metadata(columns);
                for (slot, key) in self.config.iter_mut().zip(CONFIG_KEYS) {
                    if let Some(value) = fields.get(key).filter(|v| !v.is_null()) {
                        assign(slot, stamp, || value.to_string());
                    }
                }
            }
            Mutation::Upsert { columns } if text(columns, "kind") != Some("private_thread") => {
                assign(&mut self.direct, stamp, || columns.clone());
            }
            _ => {
                assign(&mut self.boundary, stamp, || mutation.clone());
                if self
                    .party
                    .as_ref()
                    .is_some_and(|(order, _)| *order <= stamp)
                {
                    self.party = None;
                }
                if self
                    .direct
                    .as_ref()
                    .is_some_and(|(order, _)| *order <= stamp)
                {
                    self.direct = None;
                }
                for slot in &mut self.config {
                    if slot.as_ref().is_some_and(|(order, _)| *order <= stamp) {
                        *slot = None;
                    }
                }
            }
        }
    }

    fn materialized(&self) -> Option<Mutation> {
        if let Some((_, columns)) = &self.party {
            let mut fields = metadata(columns);
            let mut changed = false;
            for (slot, key) in self.config.iter().zip(CONFIG_KEYS) {
                if fields.get(key).is_some_and(|value| !value.is_null()) {
                    continue;
                }
                let Some(value) = slot
                    .as_ref()
                    .and_then(|(_, json)| serde_json::from_str::<Value>(json).ok())
                else {
                    continue;
                };
                if key == "party_format"
                    && let (Some(config), Some(embedded)) = (
                        fields
                            .get("party_dispatch")
                            .and_then(|d| d["format_config_id"].as_str()),
                        value["id"].as_str(),
                    )
                    && config != embedded
                {
                    continue;
                }
                fields.insert(key.into(), value);
                changed = true;
            }
            let mut columns = columns.clone();
            if changed {
                let value = Scalar::Text(Value::Object(fields).to_string());
                if let Some(col) = columns.iter_mut().find(|c| c.name == "metadata") {
                    col.value = value;
                } else {
                    columns.push(Column {
                        name: "metadata".into(),
                        value,
                    });
                }
            }
            return Some(Mutation::Upsert { columns });
        }
        self.direct
            .as_ref()
            .map(|(_, columns)| Mutation::Upsert {
                columns: columns.clone(),
            })
            .or_else(|| self.boundary.as_ref().map(|(_, mutation)| mutation.clone()))
    }
}

fn codec(error: postcard::Error) -> SqliteError {
    SqliteError::Other(format!("conversation projection: {error}"))
}

fn load(conn: &Connection, id: &str) -> Result<Option<Images>, SqliteError> {
    let bytes: Option<Vec<u8>> = conn
        .prepare_cached("SELECT registers FROM oplog_db.conversation_images WHERE row_id=?")?
        .query_row([id], |row| row.get(0))
        .optional()?;
    bytes
        .map(|v| postcard::from_bytes(&v).map_err(codec))
        .transpose()
}

fn save(conn: &Connection, id: &str, state: &Images) -> Result<(), SqliteError> {
    conn.prepare_cached(
        "INSERT INTO oplog_db.conversation_images(row_id, registers) VALUES (?,?)
         ON CONFLICT(row_id) DO UPDATE SET registers=excluded.registers",
    )?
    .execute(params![id, postcard::to_allocvec(state).map_err(codec)?])?;
    Ok(())
}

fn initial_images(
    conn: &Connection,
    id: &str,
    head: Option<(OrderKey, Vec<u8>)>,
    exclude: &crate::OpId,
) -> Result<Images, SqliteError> {
    let checkpoint = conn
        .prepare_cached("SELECT registers FROM oplog_db.conversation_checkpoints WHERE row_id=?")?
        .query_row([id], |row| row.get::<_, Vec<u8>>(0))
        .optional()?;
    let mut state: Images = checkpoint
        .as_deref()
        .map(postcard::from_bytes)
        .transpose()
        .map_err(codec)?
        .unwrap_or_default();
    if checkpoint.is_none()
        && let Some(columns) = rows::read_row_image(conn, "conversations", "id", id)?
    {
        state.include(OrderKey::MIN, &Mutation::Upsert { columns });
    }
    let mut history = conn.prepare_cached("SELECT envelope, origin FROM oplog_db.oplog WHERE store_id='proxydb' AND table_name='conversations' AND row_pk=? AND applied=1 AND op_id!=?")?;
    let mut entries = history.query(params![id, exclude.as_bytes().as_slice()])?;
    while let Some(entry) = entries.next()? {
        let signed = crate::SignedOp::from_bytes(&entry.get::<_, Vec<u8>>(0)?)?;
        let decoded = ProxyDbOp::decode(&signed.body.payload)?;
        let resolved = if entry.get::<_, i64>(1)? == super::ORIGIN_REMOTE
            && matches!(decoded.mutation, Mutation::Upsert { .. })
        {
            crate::sqlite::external_row_ids::canonicalize_remote_op(conn, &decoded)?
        } else {
            None
        };
        state.include(
            signed.order_key(),
            &resolved.as_ref().unwrap_or(&decoded).mutation,
        );
    }
    if let Some((stamp, payload)) = head {
        state.include(stamp, &ProxyDbOp::decode(&payload)?.mutation);
    }
    Ok(state)
}

pub(crate) fn seed(conn: &Connection, id: &str) -> Result<(), SqliteError> {
    let old = conn
        .prepare_cached(
            "SELECT hlc,device_id,op_id,payload FROM oplog_db.oplog_heads
         WHERE store_id='proxydb' AND table_name='conversations' AND row_pk=?1
           AND NOT EXISTS(SELECT 1 FROM oplog_db.conversation_images WHERE row_id=?1)",
        )?
        .query_row([id], |row| {
            Ok((oplog::order_key_from_row(row)?, row.get(3)?))
        })
        .optional()?;
    if old.is_some() {
        save(
            conn,
            id,
            &initial_images(conn, id, old, &super::EXCLUDE_NONE)?,
        )?;
    }
    Ok(())
}

fn current(conn: &Connection, op: &ProxyDbOp, order: OrderKey) -> Result<Images, SqliteError> {
    let [
        KeyField {
            col,
            val: Scalar::Text(id),
        },
    ] = op.key.as_slice()
    else {
        return Err(SqliteError::InvalidArgument(
            "Invalid conversation key".into(),
        ));
    };
    if col != "id"
        || matches!(&op.mutation, Mutation::Upsert { columns } if text(columns,"id").is_some_and(|value| value != id))
    {
        return Err(SqliteError::InvalidArgument(
            "Conversation identity mismatch".into(),
        ));
    }
    match load(conn, id)? {
        Some(state) => Ok(state),
        None => initial_images(
            conn,
            id,
            oplog::newest_op_in_store(conn, STORE_ID, "conversations", id, &order.op_id)?,
            &order.op_id,
        ),
    }
}

pub(super) struct Prepared {
    state: Images,
    mutation: Mutation,
}

pub(super) fn prepare(
    conn: &Connection,
    op: &ProxyDbOp,
    order: OrderKey,
) -> Result<Prepared, SqliteError> {
    let mut state = current(conn, op, order)?;
    state.include(order, &op.mutation);
    let image = state
        .materialized()
        .ok_or_else(|| SqliteError::Other("Empty conversation projection".into()))?;
    Ok(Prepared {
        state,
        mutation: complete_image(conn, &op.row_pk(), image)?,
    })
}

pub(super) fn record_local(
    conn: &Connection,
    op: &ProxyDbOp,
    order: OrderKey,
) -> Result<(), SqliteError> {
    let Prepared {
        state,
        mutation: image,
    } = prepare(conn, op, order)?;
    save(conn, &op.row_pk(), &state)?;
    if image != op.mutation {
        rows::write_row(
            conn,
            &ProxyDbOp {
                mutation: image,
                ..op.clone()
            },
            DEVICE_LOCAL_TABLES,
        )?;
    }
    Ok(())
}

pub(super) fn write(
    conn: &Connection,
    op: &mut ProxyDbOp,
    order: OrderKey,
) -> Result<bool, SqliteError> {
    prepare(conn, op, order)?.write(conn, op)
}

impl Prepared {
    pub(super) fn write(self, conn: &Connection, op: &mut ProxyDbOp) -> Result<bool, SqliteError> {
        save(conn, &op.row_pk(), &self.state)?;
        op.mutation = self.mutation;
        rows::write_row(conn, op, DEVICE_LOCAL_TABLES)
    }
}

pub(super) fn would_close(
    conn: &Connection,
    op: &ProxyDbOp,
    order: OrderKey,
) -> Result<bool, SqliteError> {
    let mut state = current(conn, op, order)?;
    let previous = state.materialized();
    state.include(order, &op.mutation);
    let Some(image) = state.materialized() else {
        return Ok(false);
    };
    if Some(&image) == previous.as_ref() {
        return Ok(false);
    }
    Ok(match image {
        Mutation::Delete => true,
        Mutation::Upsert { columns } => columns
            .iter()
            .any(|c| c.name == "archived" && matches!(c.value,Scalar::Int(v) if v != 0)),
    })
}

pub(super) fn covered(
    conn: &Connection,
    op: &ProxyDbOp,
    order: OrderKey,
) -> Result<bool, SqliteError> {
    if !super::oplog::is_covered_by_pruned_head(conn, STORE_ID, &op.table, &op.row_pk(), order)? {
        return Ok(false);
    }
    if op.table != "conversations" {
        return Ok(true);
    }
    let mut state = current(conn, op, order)?;
    let previous = state.clone();
    state.include(order, &op.mutation);
    Ok(state == previous)
}

pub(super) fn projected_mutation(
    conn: &Connection,
    id: &str,
) -> Result<Option<Mutation>, SqliteError> {
    let state = match load(conn, id)? {
        Some(state) => state,
        None => {
            let head = oplog::newest_op_in_store(
                conn,
                STORE_ID,
                "conversations",
                id,
                &super::EXCLUDE_NONE,
            )?;
            if head.is_none() {
                return Ok(None);
            }
            initial_images(conn, id, head, &super::EXCLUDE_NONE)?
        }
    };
    state
        .materialized()
        .map(|image| complete_image(conn, id, image))
        .transpose()
}

fn complete_image(
    conn: &Connection,
    id: &str,
    mut image: Mutation,
) -> Result<Mutation, SqliteError> {
    use rows::ScalarSqlExt;
    if let Mutation::Upsert { columns } = &mut image {
        let mut schema = conn.prepare_cached("PRAGMA main.table_info(conversations)")?;
        let mut fields = schema.query([])?;
        while let Some(field) = fields.next()? {
            let name: String = field.get(1)?;
            if columns.iter().any(|column| column.name == name) {
                continue;
            }
            if name == "id" {
                columns.push(Column {
                    name,
                    value: Scalar::Text(id.into()),
                });
                continue;
            }
            let value = match field.get::<_, Option<String>>(4)? {
                Some(default) => conn.query_row(&format!("SELECT {default}"), [], |row| {
                    Ok(Scalar::from_sql(row.get_ref(0)?))
                })?,
                None => Scalar::Null,
            };
            columns.push(Column { name, value });
        }
    }
    Ok(image)
}

pub(super) fn projected_head(
    conn: &Connection,
    id: &str,
    raw: &[u8],
) -> Result<Option<Vec<u8>>, SqliteError> {
    let Some(image) = projected_mutation(conn, id)? else {
        return Ok(None);
    };
    let mut op = ProxyDbOp::decode(raw)?;
    if op.mutation == image {
        return Ok(None);
    }
    op.mutation = image;
    Ok(Some(op.encode()?))
}

pub(super) fn fk_guard<'a>(
    conn: &'a Connection,
    op: &ProxyDbOp,
    order: OrderKey,
) -> Result<Option<rows::FkSuspendGuard<'a>>, SqliteError> {
    let effective = if op.table == "conversations" && matches!(op.mutation, Mutation::Delete) {
        Some(prepare(conn, op, order)?.mutation)
    } else {
        None
    };
    rows::FkSuspendGuard::for_mutation(conn, effective.as_ref().unwrap_or(&op.mutation))
}

pub(super) fn preserve_party(live: &[Column], signed: &[Column]) -> Option<Vec<Column>> {
    if text(signed, "kind") != Some("party") {
        return None;
    }
    let mut state = Images::default();
    state.include(
        OrderKey::MIN,
        &Mutation::Upsert {
            columns: signed.to_vec(),
        },
    );
    let mut after = OrderKey::MIN;
    after.hlc.0 += 1;
    state.include(
        after,
        &Mutation::Upsert {
            columns: live.to_vec(),
        },
    );
    match state.materialized()? {
        Mutation::Upsert { columns } if columns != live => Some(columns),
        _ => None,
    }
}
