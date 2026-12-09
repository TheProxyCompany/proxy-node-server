//! Row-shaped replication ops with `rusqlite` scalar conversions and codec helpers.

use rusqlite::types::Value as SqlValue;

pub use crate::row_op::{
    Column, KeyField, Mutation, ORIGIN_LOCAL, ORIGIN_REMOTE, ProxyDbOp, RowOp, STORE_ID, Scalar,
    is_valid_ident, row_pk_of, store_id,
};
use crate::sqlite::SqliteError;

pub trait ScalarSqlExt {
    fn from_sql(value: rusqlite::types::ValueRef<'_>) -> Scalar;
    fn into_sql(self) -> SqlValue;
}

impl ScalarSqlExt for Scalar {
    fn from_sql(value: rusqlite::types::ValueRef<'_>) -> Scalar {
        use rusqlite::types::ValueRef;
        match value {
            ValueRef::Null => Scalar::Null,
            ValueRef::Integer(v) => Scalar::Int(v),
            ValueRef::Real(v) => Scalar::Real(v),
            ValueRef::Text(v) => Scalar::Text(String::from_utf8_lossy(v).into_owned()),
            ValueRef::Blob(v) => Scalar::Blob(v.to_vec()),
        }
    }

    fn into_sql(self) -> SqlValue {
        match self {
            Scalar::Null => SqlValue::Null,
            Scalar::Int(v) => SqlValue::Integer(v),
            Scalar::Real(v) => SqlValue::Real(v),
            Scalar::Text(v) => SqlValue::Text(v),
            Scalar::Blob(v) => SqlValue::Blob(v),
        }
    }
}

pub trait ProxyDbOpExt: Sized {
    fn encode(&self) -> Result<Vec<u8>, SqliteError>;
    fn decode(payload: &[u8]) -> Result<Self, SqliteError>;
}

impl ProxyDbOpExt for ProxyDbOp {
    fn encode(&self) -> Result<Vec<u8>, SqliteError> {
        self.encode_bytes()
            .map_err(|e| SqliteError::Other(format!("encode proxydb op: {e}")))
    }

    fn decode(payload: &[u8]) -> Result<Self, SqliteError> {
        Self::decode_bytes(payload)
            .map_err(|e| SqliteError::Other(format!("decode proxydb op: {e}")))
    }
}
