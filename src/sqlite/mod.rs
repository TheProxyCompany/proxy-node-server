#![allow(clippy::collapsible_if, clippy::type_complexity)]
//! SQLite-backed op-log, materialized LWW heads (`oplog_heads`), per-origin
//! coverage (`mesh_origin_coverage`), pending-edge / callback outbox tables,
//! `oplog.db` attachment/schema management, FK orphan repair, and external row
//! natural-key canonicalization.

pub mod coverage;
pub mod device_book;
#[cfg(feature = "node-host")]
pub mod external_row_ids;
#[cfg(feature = "node-host")]
pub mod fk_repair;
pub mod log_source;
pub mod oplog;
#[cfg(feature = "node-host")]
pub mod oplog_db;
pub mod oplog_heads;
pub mod oplog_queries;
pub mod pending_edges;
#[cfg(feature = "pull-http")]
pub mod pull_socket;
pub mod quarantine;
pub mod retention;
pub mod retention_ops;
pub mod retention_orphan;
pub(crate) mod retention_pins;
#[cfg(test)]
mod retention_ttl_tests;
pub mod rows;

pub const TRUST_SUSPENDED: i64 = 2;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SqliteError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Busy(String),
    #[error("{0}")]
    Interrupted(String),
    #[error("{0}")]
    Other(String),
}

impl SqliteError {
    pub fn is_transaction_timeout(&self) -> bool {
        let message = self.to_string().to_ascii_lowercase();
        (message.contains("timed out waiting to begin") && message.contains("transaction"))
            || (message.contains("timed out during") && message.contains("transaction"))
    }

    pub fn is_transient_database_contention(&self) -> bool {
        matches!(self, Self::Busy(_)) || {
            let message = self.to_string().to_ascii_lowercase();
            message.contains("database is locked")
                || message.contains("database is busy")
                || message.contains("table is locked")
                || message.contains("timed out waiting for connection")
                || self.is_transaction_timeout()
        }
    }

    pub fn is_operation_interrupted(&self) -> bool {
        matches!(self, Self::Interrupted(_)) || {
            let message = self.to_string().to_ascii_lowercase();
            message == "interrupted"
                || message.ends_with(": interrupted")
                || message.contains("operation interrupted")
        }
    }
}

impl From<rusqlite::Error> for SqliteError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::Busy(format!("database is locked: {error}"))
            }
            Some(rusqlite::ErrorCode::OperationInterrupted) => {
                Self::Interrupted(format!("operation interrupted: {error}"))
            }
            _ => Self::Other(error.to_string()),
        }
    }
}

impl From<crate::OpError> for SqliteError {
    fn from(error: crate::OpError) -> Self {
        Self::Other(error.to_string())
    }
}

impl From<crate::IdentityError> for SqliteError {
    fn from(error: crate::IdentityError) -> Self {
        Self::Other(error.to_string())
    }
}

impl From<std::io::Error> for SqliteError {
    fn from(error: std::io::Error) -> Self {
        Self::Other(error.to_string())
    }
}

impl From<serde_json::Error> for SqliteError {
    fn from(error: serde_json::Error) -> Self {
        Self::Other(error.to_string())
    }
}

#[cfg(feature = "node-host")]
impl From<crate::content_store::ContentError> for SqliteError {
    fn from(error: crate::content_store::ContentError) -> Self {
        Self::Other(error.to_string())
    }
}
