//! Per-peer replication scope (`Full` or `Restricted { stores, tables }`).

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::op::SignedOp;
use crate::row_op::{ProxyDbOp, STORE_ID as PROXYDB_STORE_ID, is_valid_ident};

pub const SCOPE_FULL: &str = "full";
pub const TRELLIS_STORE_ID: &str = "trellis";
pub const APP_STORE_PREFIX: &str = "app.";
pub const MAX_APP_NAMESPACE_LEN: usize = 48;

/// Validate an app sync namespace (`[a-z0-9][a-z0-9_-]{0,47}`).
pub fn is_valid_app_namespace(namespace: &str) -> bool {
    let bytes = namespace.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_APP_NAMESPACE_LEN {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

/// Whether `store` is a valid app sync store (`app.<namespace>`).
pub fn is_app_store(store: &str) -> bool {
    store
        .strip_prefix(APP_STORE_PREFIX)
        .is_some_and(is_valid_app_namespace)
}

/// Format an app namespace into its canonical oplog store id (`app.<namespace>`).
pub fn app_store_id(namespace: &str) -> Result<String, String> {
    if !is_valid_app_namespace(namespace) {
        return Err(format!("invalid app namespace '{namespace}'"));
    }
    Ok(format!("{APP_STORE_PREFIX}{namespace}"))
}

#[derive(Clone, Debug, PartialEq)]
pub enum MeshScope {
    Full,
    Restricted {
        stores: BTreeSet<String>,
        tables: Option<BTreeSet<String>>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestrictedShape {
    stores: BTreeSet<String>,
    tables: Option<BTreeSet<String>>,
}

impl MeshScope {
    pub fn parse_raw(raw: &str) -> Result<Self, String> {
        if raw == SCOPE_FULL {
            return Ok(Self::Full);
        }
        let shape: RestrictedShape =
            serde_json::from_str(raw).map_err(|e| format!("mesh scope: {e}"))?;
        if shape.stores.is_empty() {
            return Err("mesh scope: stores must be non-empty".to_string());
        }
        for store in &shape.stores {
            if store != PROXYDB_STORE_ID && store != TRELLIS_STORE_ID && !is_app_store(store) {
                return Err(format!("mesh scope: unknown store '{store}'"));
            }
        }
        if let Some(tables) = &shape.tables {
            if tables.is_empty() {
                return Err("mesh scope: tables must be non-empty when present".to_string());
            }
            if !shape.stores.contains(PROXYDB_STORE_ID) {
                return Err(format!(
                    "mesh scope: tables only restrict the '{PROXYDB_STORE_ID}' store"
                ));
            }
            for table in tables {
                if !is_valid_ident(table) {
                    return Err(format!("mesh scope: invalid table name '{table}'"));
                }
            }
        }
        Ok(Self::Restricted {
            stores: shape.stores,
            tables: shape.tables,
        })
    }

    pub fn parse_lossy(raw: &str) -> Self {
        Self::parse_raw(raw).unwrap_or(Self::Full)
    }

    pub fn admits_op(&self, op: &SignedOp) -> Result<bool, String> {
        let Self::Restricted { stores, tables } = self else {
            return Ok(true);
        };
        let store = op.body.store.as_str();
        if !stores.contains(store) {
            return Ok(false);
        }
        match tables {
            Some(tables) if store == PROXYDB_STORE_ID => Ok(tables.contains(
                &ProxyDbOp::decode_bytes(&op.body.payload)
                    .map_err(|e| format!("decode proxydb op: {e}"))?
                    .table,
            )),
            _ => Ok(true),
        }
    }
}
