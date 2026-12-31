use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use proxy_node_server::mcp_protocol::{
    ServerInfo, ToolCallRequest, ToolCallResult, ToolDefinition, ToolGrant,
};
use proxy_node_server::mcp_server::McpToolSurface;
use proxy_node_server::mesh_sync::host::DeviceAdmissionState;
use proxy_node_server::mesh_sync::{MeshContext, MeshDbHost, NodeRowStore, RowSyncHost};
use proxy_node_server::sqlite::{SqliteError, oplog_db};
use proxy_node_server::{
    Column, DeviceIdentity, ENVELOPE_VERSION, Hlc, KeyField, Mutation, OpBody, ProxyDbOp, Scalar,
    SignedOp, row_store_id,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::json;

pub(crate) struct Database {
    conn: Connection,
    root: PathBuf,
}

impl RowSyncHost for Database {
    type CloseGuard = ();
    fn admit_sharing_decision(&self, _: &SignedOp, _: &ProxyDbOp) -> Result<(), SqliteError> {
        Err(SqliteError::InvalidArgument(
            "Sharing decisions require a trusted account device".into(),
        ))
    }
    fn sqlite_conn(&self) -> &Connection {
        &self.conn
    }
    fn with_immediate_transaction<T>(
        &self,
        _: &'static str,
        write: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let result = write()?;
        tx.commit()?;
        Ok(result)
    }
    fn with_immediate_transaction_timeout<T>(
        &self,
        label: &'static str,
        timeout: Duration,
        write: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        self.conn.busy_timeout(timeout)?;
        RowSyncHost::with_immediate_transaction(self, label, write)
    }
    fn is_replicated_app_config_key(&self, _: &str) -> bool {
        false
    }
    fn on_row_written_in_txn(&self, _: &ProxyDbOp, _: Option<&str>) -> Result<(), SqliteError> {
        Ok(())
    }
    fn after_row_committed(&self, _: &ProxyDbOp) {}
    fn on_party_file_written_in_txn(
        &self,
        _: &Connection,
        _: &str,
        _: &str,
        _: bool,
    ) -> Result<(), SqliteError> {
        Ok(())
    }
    fn is_conversation_closing(&self, _: &str) -> bool {
        false
    }
    fn prepare_conversation_close(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn release_conversation_close(&self, _: &()) {}
    fn request_row_reconcile(&self) {}
    fn notify_thread_updated(&self, _: &str) {}
    fn get_app_config(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn set_app_config(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn delete_app_config(&self, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
}

impl MeshDbHost for Database {
    fn sqlite_conn(&self) -> &Connection {
        &self.conn
    }
    fn data_dir(&self) -> &Path {
        &self.root
    }
    fn mesh_context(&self) -> Option<Arc<MeshContext>> {
        None
    }
    fn with_immediate_transaction<T>(
        &self,
        label: &'static str,
        f: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        RowSyncHost::with_immediate_transaction(self, label, f)
    }
    fn emit_row_upsert_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> {
        Ok(())
    }
    fn emit_row_delete_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> {
        Ok(())
    }
    fn publish_mesh_head(&self) {}
    fn device_admission_state(&self, _: &str) -> Result<Option<DeviceAdmissionState>, SqliteError> {
        Ok(None)
    }
    fn device_key_is_trusted(&self, _: &str) -> Result<bool, SqliteError> {
        Ok(true)
    }
    fn device_is_retired(&self, _: &str) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn agent_id_for_device(&self, device_hex: &str) -> Result<Option<String>, SqliteError> {
        self.conn
            .query_row(
                "SELECT id FROM agents WHERE device_id = ?1 LIMIT 1",
                [device_hex],
                |r| r.get(0),
            )
            .optional()
            .map_err(SqliteError::from)
    }
    fn verifying_key_for(&self, _: &str) -> Result<Option<Vec<u8>>, SqliteError> {
        Ok(None)
    }
    fn mesh_scope_text(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn device_trust_source(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn mark_device_trust_source(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn trust_device_key(&self, _: &str, _: &[u8; 33]) -> Result<bool, SqliteError> {
        Ok(true)
    }
    fn set_mesh_scope(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn upsert_gossiped_device_key(
        &self,
        _: &str,
        _: &[u8; 33],
        _: &str,
    ) -> Result<bool, SqliteError> {
        Ok(true)
    }
    fn replace_vouched_device_keys(
        &self,
        _: &str,
        _: &[(String, [u8; 33])],
    ) -> Result<usize, SqliteError> {
        Ok(0)
    }
    fn delete_device_vouches(&self, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn device_ids_for_trust_source(&self, _: &str) -> Result<Vec<String>, SqliteError> {
        Ok(Vec::new())
    }
    fn set_always_on_devices(&self, _: &HashSet<String>) -> Result<(), SqliteError> {
        Ok(())
    }
    fn demote_device_trust_source_except(
        &self,
        _: &str,
        _: &HashSet<String>,
    ) -> Result<Vec<String>, SqliteError> {
        Ok(Vec::new())
    }
}

pub(crate) fn open_store(dir: &Path) -> NodeRowStore<Database> {
    let conn = Connection::open(dir.join("rows.db")).unwrap();
    oplog_db::attach_oplog_db(&conn, &dir.join("oplog.db")).unwrap();
    oplog_db::ensure_oplog_db_schema(&conn).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE devices (device_id TEXT PRIMARY KEY, is_local INTEGER NOT NULL DEFAULT 0, trusted INTEGER NOT NULL DEFAULT 1);
         CREATE TABLE party_files (
             party_id TEXT NOT NULL,
             rel_path TEXT NOT NULL,
             content TEXT NOT NULL,
             PRIMARY KEY (party_id, rel_path)
         );
         CREATE TABLE agents (
             id TEXT PRIMARY KEY,
             name TEXT NOT NULL,
             device_id TEXT
         );
         CREATE TABLE external_row_replay_queue (
             replay_id INTEGER PRIMARY KEY, op_id BLOB UNIQUE, envelope BLOB, origin INTEGER,
             attempts INTEGER, state TEXT, retry_at INTEGER, last_error TEXT, queued_at TEXT, updated_at TEXT
         );
         CREATE INDEX idx_external_row_replay_pending ON external_row_replay_queue(retry_at,replay_id) WHERE state='pending';
         CREATE INDEX idx_external_row_replay_state ON external_row_replay_queue(state,replay_id);
         CREATE TABLE external_row_pending_wakes (
             wake_id INTEGER PRIMARY KEY, table_name TEXT, row_id TEXT, after_op_id BLOB, queued_at TEXT,
             UNIQUE(table_name, row_id)
         );",
    )
    .unwrap();
    NodeRowStore::try_new(Database {
        conn,
        root: dir.to_path_buf(),
    })
    .unwrap()
}

pub(crate) fn make_op(
    table: &str,
    key: &[(&str, &str)],
    data: &[(&str, Option<&str>)],
) -> ProxyDbOp {
    let mut columns: Vec<Column> = key
        .iter()
        .map(|(k, v)| Column {
            name: (*k).into(),
            value: Scalar::Text((*v).into()),
        })
        .collect();
    for (k, v) in data {
        columns.push(Column {
            name: (*k).into(),
            value: match v {
                Some(s) => Scalar::Text((*s).into()),
                None => Scalar::Null,
            },
        });
    }
    ProxyDbOp {
        table: table.into(),
        key: key
            .iter()
            .map(|(k, v)| KeyField {
                col: (*k).into(),
                val: Scalar::Text((*v).into()),
            })
            .collect(),
        mutation: Mutation::Upsert { columns },
    }
}

pub(crate) fn seal(id: &DeviceIdentity, hlc: u64, op: &ProxyDbOp) -> SignedOp {
    SignedOp::seal(
        OpBody {
            v: ENVELOPE_VERSION,
            hlc: Hlc(hlc),
            device: id.device_id(),
            store: row_store_id(),
            payload: op.encode_bytes().unwrap(),
        },
        id,
    )
    .unwrap()
}

pub(crate) struct NarrowTestSurface;

#[async_trait]
impl McpToolSurface for NarrowTestSurface {
    fn name(&self) -> &'static str {
        "test-surface"
    }
    fn session_prefix(&self) -> &'static str {
        "test"
    }
    fn server_info(&self) -> ServerInfo {
        ServerInfo {
            name: "test".into(),
            version: "0.0.0".into(),
            description: None,
        }
    }
    fn all_tools(&self) -> Vec<ToolDefinition> {
        ["read_tool", "writer_tool", "owner_tool"]
            .into_iter()
            .map(|name| ToolDefinition {
                name: name.into(),
                title: None,
                description: name.into(),
                input_schema: json!({"type":"object"}),
                output_schema: None,
                annotations: json!({}),
            })
            .collect()
    }
    fn harness_seat_may_call(&self, tool_name: &str) -> bool {
        tool_name == "read_tool"
    }
    fn map_writer_may_call(&self, tool_name: &str) -> bool {
        matches!(tool_name, "read_tool" | "writer_tool")
    }
    fn participant_grant(&self, _: &str) -> ToolGrant {
        ToolGrant::Seat
    }
    fn allows_unattributed_owner(&self) -> bool {
        false
    }
    async fn handle_tool_call(
        &self,
        call: &ToolCallRequest,
        _: Option<String>,
        _: Option<String>,
    ) -> ToolCallResult {
        ToolCallResult::text(format!("called:{}", call.name))
    }
}
