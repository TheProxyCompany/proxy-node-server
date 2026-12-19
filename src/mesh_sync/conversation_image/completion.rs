use super::{
    Column, Connection, Deserialize, Images, Mutation, Register, Scalar, Serialize, SqliteError,
    Stamp, assign, codec,
};
use crate::sqlite::rows::ScalarSqlExt;

const NAMES: [&str; 2] = ["created_at", "updated_at"];

#[derive(Clone, PartialEq, Default, Serialize, Deserialize)]
pub(super) struct Timestamps {
    values: [Register<Scalar>; 2],
    deleted: Option<Stamp>,
}

impl Timestamps {
    pub(super) fn include(&mut self, stamp: Stamp, mutation: &Mutation) {
        if self.deleted.is_some_and(|cut| stamp <= cut) {
            return;
        }
        if matches!(mutation, Mutation::Delete) {
            self.deleted = Some(stamp);
            for slot in &mut self.values {
                if slot.as_ref().is_some_and(|(order, _)| *order <= stamp) {
                    *slot = None;
                }
            }
        }
        if let Mutation::Upsert { columns } = mutation {
            self.include_columns(stamp, columns);
        }
    }

    fn include_columns(&mut self, stamp: Stamp, columns: &[Column]) {
        for (name, slot) in NAMES.into_iter().zip(&mut self.values) {
            if let Some(column) = columns.iter().find(|column| column.name == name) {
                assign(slot, stamp, || column.value.clone());
            }
        }
    }

    pub(super) fn complete(
        &self,
        conn: &Connection,
        id: &str,
        mut image: Mutation,
    ) -> Result<(Mutation, bool), SqliteError> {
        let mut ready = true;
        if let Mutation::Upsert { columns } = &mut image {
            let mut schema = conn.prepare_cached("PRAGMA main.table_info(conversations)")?;
            let mut fields = schema.query([])?;
            while let Some(field) = fields.next()? {
                let name: String = field.get(1)?;
                if columns.iter().any(|column| column.name == name) {
                    continue;
                }
                let notnull = field.get::<_, i64>(3)? != 0;
                let value = match field.get::<_, Option<String>>(4)? {
                    _ if name == "id" => Scalar::Text(id.into()),
                    Some(default) => conn.query_row(&format!("SELECT {default}"), [], |row| {
                        Ok(Scalar::from_sql(row.get_ref(0)?))
                    })?,
                    None if notnull => {
                        let Some((_, value)) = NAMES
                            .iter()
                            .position(|key| *key == name)
                            .and_then(|index| self.values[index].as_ref())
                        else {
                            ready = false;
                            continue;
                        };
                        value.clone()
                    }
                    None => Scalar::Null,
                };
                columns.push(Column { name, value });
            }
        }
        if !ready && self.deleted.is_some() {
            return Ok((Mutation::Delete, true));
        }
        Ok((image, ready))
    }
}

pub(super) fn decode(bytes: &[u8]) -> Result<Images, SqliteError> {
    let (mut state, trailer): (Images, _) = postcard::take_from_bytes(bytes).map_err(codec)?;
    if trailer.is_empty() {
        if let Some((stamp, mutation)) = &state.boundary {
            state.timestamps.include(*stamp, mutation);
        }
        for (stamp, columns) in [&state.party, &state.direct].into_iter().flatten() {
            state.timestamps.include_columns(*stamp, columns);
        }
    } else {
        let (values, tail) = postcard::take_from_bytes(trailer).map_err(codec)?;
        state.timestamps.values = values;
        state.timestamps.deleted = if tail.is_empty() {
            state.boundary.as_ref().and_then(|(stamp, mutation)| {
                matches!(mutation, Mutation::Delete).then_some(*stamp)
            })
        } else {
            postcard::from_bytes(tail).map_err(codec)?
        };
    }
    Ok(state)
}
