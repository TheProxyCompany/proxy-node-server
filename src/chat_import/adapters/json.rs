use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, value::RawValue};

pub(super) fn array_contains(bytes: &[u8], matches: impl Fn(&RawValue) -> bool) -> bool {
    struct Elements<Predicate>(Predicate);

    impl<'de, Predicate: Fn(&RawValue) -> bool> Visitor<'de> for Elements<Predicate> {
        type Value = bool;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an array of export records")
        }

        fn visit_seq<Sequence: SeqAccess<'de>>(
            self,
            mut items: Sequence,
        ) -> Result<bool, Sequence::Error> {
            let mut found = false;
            while let Some(item) = items.next_element::<&RawValue>()? {
                found = found || self.0(item);
            }
            Ok(found)
        }
    }

    let mut source = serde_json::Deserializer::from_slice(bytes);
    source.deserialize_seq(Elements(matches)).unwrap_or(false) && source.end().is_ok()
}

pub(super) fn parse(bytes: &[u8]) -> serde_json::Result<Value> {
    let mut source = serde_json::Deserializer::from_slice(bytes);
    let document = ExportValue {
        remaining_depth: 128,
    }
    .deserialize(&mut source)?;
    source.end()?;
    Ok(document)
}

#[derive(Clone, Copy)]
struct ExportValue {
    remaining_depth: u8,
}

impl ExportValue {
    fn child<E: Error>(self) -> Result<Self, E> {
        match self.remaining_depth {
            0 | 1 => Err(E::custom("recursion limit exceeded")),
            depth => Ok(Self {
                remaining_depth: depth - 1,
            }),
        }
    }
}

impl<'de> DeserializeSeed<'de> for ExportValue {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, source: D) -> Result<Value, D::Error> {
        source.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ExportValue {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON export value")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut object: M) -> Result<Value, M::Error> {
        let child = self.child()?;
        let mut fields = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            let value = match key.as_str() {
                "at" | "timestamp" | "created_at" | "updated_at" | "create_time"
                | "update_time" => {
                    let raw = object.next_value::<&RawValue>()?.get();
                    if matches!(raw.as_bytes()[0], b'0'..=b'9' | b'-') {
                        Value::String(raw.to_owned())
                    } else {
                        child
                            .deserialize(&mut serde_json::Deserializer::from_str(raw))
                            .map_err(Error::custom)?
                    }
                }
                _ => object.next_value_seed(child)?,
            };
            fields.insert(key, value);
        }
        Ok(Value::Object(fields))
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut sequence: S) -> Result<Value, S::Error> {
        let child = self.child()?;
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element_seed(child)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}
