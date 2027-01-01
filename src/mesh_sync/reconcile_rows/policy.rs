use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use super::REPLICATED_TABLES;
use crate::row_op::{Mutation, ProxyDbOp, Scalar};

const EVENT_ONLY_WRITABLE_TABLES: &[&str] = &["app_config", "loadout_integrations"];
const DELETE_ONLY_REMOTE_TABLES: &[&str] = &[
    "model_catalog",
    "compute_providers",
    "compute_access_modes",
    "harness_transport_config",
];

pub(crate) fn remote_writable_tables() -> &'static [&'static str] {
    static TABLES: LazyLock<Vec<&str>> = LazyLock::new(|| {
        REPLICATED_TABLES
            .iter()
            .map(|(name, _)| *name)
            .chain(EVENT_ONLY_WRITABLE_TABLES.iter().copied())
            .chain(DELETE_ONLY_REMOTE_TABLES.iter().copied())
            .collect()
    });
    &TABLES
}

pub fn remote_write_allowed_kind(table: &str, is_delete: bool) -> bool {
    remote_writable_tables().contains(&table)
        && if is_delete {
            table != "app_config"
        } else {
            !DELETE_ONLY_REMOTE_TABLES.contains(&table)
        }
}

pub fn replicated_avatar_key(name: &str) -> bool {
    name == "user.avatar_ref" || name.starts_with("entity.avatar.")
}

pub fn replicated_avatar_value(value: &str) -> bool {
    value.starts_with("proxy://content/")
        && crate::content_store::parse_content_ref(value).is_some()
}

fn avatar_upsert_allowed(op: &ProxyDbOp, accepts_key: impl FnOnce(&str) -> bool) -> bool {
    let ([key], Mutation::Upsert { columns }) = (&op.key[..], &op.mutation) else {
        return false;
    };
    let Scalar::Text(name) = &key.val else {
        return false;
    };
    if key.col != "key" || !accepts_key(name) {
        return false;
    }
    columns
        .iter()
        .any(|column| column.name == "key" && column.value == key.val)
        && columns.iter().any(|column| {
            let Scalar::Text(value) = &column.value else {
                return false;
            };
            column.name == "value" && replicated_avatar_value(value)
        })
}

pub(crate) fn remote_op_allowed(op: &ProxyDbOp, accepts_key: impl FnOnce(&str) -> bool) -> bool {
    let is_delete = matches!(op.mutation, Mutation::Delete);
    let allowed = remote_write_allowed_kind(&op.table, is_delete)
        && (op.table != "app_config" || avatar_upsert_allowed(op, accepts_key));
    if !allowed {
        static WARNED: LazyLock<Mutex<HashSet<(String, bool)>>> = LazyLock::new(Mutex::default);
        if op.table.len() <= 64
            && let Ok(mut seen) = WARNED.lock()
            && seen.len() < 64
            && seen.insert((op.table.clone(), is_delete))
        {
            tracing::warn!(table = ?op.table, is_delete, "Ignoring ineligible mesh mutation");
        }
    }
    allowed
}
