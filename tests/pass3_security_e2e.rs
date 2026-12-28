use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use proxy_node_server::content_store::{self, storage};
use proxy_node_server::mcp_protocol::{
    ServerInfo, ToolCallRequest, ToolCallResult, ToolDefinition, ToolGrant,
};
use proxy_node_server::mcp_server::{
    McpToolSurface, NoopMcpAgentResolver, build_surface_state, surface_router,
};
use proxy_node_server::mesh_sync::host::DeviceAdmissionState;
use proxy_node_server::mesh_sync::party_files::PartyAuthorPolicy;
use proxy_node_server::mesh_sync::{MeshContext, MeshDbHost, NodeRowStore, RowSyncHost};
use proxy_node_server::pages::manifest::ManifestRow;
use proxy_node_server::sqlite::{SqliteError, oplog_db};
use proxy_node_server::{
    Column, DeviceIdentity, ENVELOPE_VERSION, Hlc, KeyField, Mutation, OpBody, ProxyDbOp, Scalar,
    SignedOp, row_store_id,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::json;
use tokio::sync::watch;
use tower::ServiceExt;

struct Database {
    conn: Connection,
    root: PathBuf,
}

impl RowSyncHost for Database {
    type CloseGuard = ();
    fn sqlite_conn(&self) -> &Connection { &self.conn }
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
    fn is_replicated_app_config_key(&self, _: &str) -> bool { false }
    fn on_row_written_in_txn(&self, _: &ProxyDbOp, _: Option<&str>) -> Result<(), SqliteError> { Ok(()) }
    fn after_row_committed(&self, _: &ProxyDbOp) {}
    fn on_party_file_written_in_txn(&self, _: &Connection, _: &str, _: &str, _: bool) -> Result<(), SqliteError> { Ok(()) }
    fn is_conversation_closing(&self, _: &str) -> bool { false }
    fn prepare_conversation_close(&self, _: &str) -> Result<(), String> { Ok(()) }
    fn release_conversation_close(&self, _: &()) {}
    fn request_row_reconcile(&self) {}
    fn notify_thread_updated(&self, _: &str) {}
    fn get_app_config(&self, _: &str) -> Result<Option<String>, SqliteError> { Ok(None) }
    fn set_app_config(&self, _: &str, _: &str) -> Result<(), SqliteError> { Ok(()) }
    fn delete_app_config(&self, _: &str) -> Result<(), SqliteError> { Ok(()) }
}

impl MeshDbHost for Database {
    fn sqlite_conn(&self) -> &Connection { &self.conn }
    fn data_dir(&self) -> &Path { &self.root }
    fn mesh_context(&self) -> Option<Arc<MeshContext>> { None }
    fn with_immediate_transaction<T>(
        &self,
        label: &'static str,
        f: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        RowSyncHost::with_immediate_transaction(self, label, f)
    }
    fn emit_row_upsert_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> { Ok(()) }
    fn emit_row_delete_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> { Ok(()) }
    fn publish_mesh_head(&self) {}
    fn device_admission_state(&self, _: &str) -> Result<Option<DeviceAdmissionState>, SqliteError> { Ok(None) }
    fn device_key_is_trusted(&self, _: &str) -> Result<bool, SqliteError> { Ok(true) }
    fn device_is_retired(&self, _: &str) -> Result<bool, SqliteError> { Ok(false) }
    fn agent_id_for_device(&self, device_hex: &str) -> Result<Option<String>, SqliteError> {
        self.conn
            .query_row("SELECT id FROM agents WHERE device_id = ?1 LIMIT 1", [device_hex], |r| r.get(0))
            .optional()
            .map_err(SqliteError::from)
    }
    fn verifying_key_for(&self, _: &str) -> Result<Option<Vec<u8>>, SqliteError> { Ok(None) }
    fn mesh_scope_text(&self, _: &str) -> Result<Option<String>, SqliteError> { Ok(None) }
    fn device_trust_source(&self, _: &str) -> Result<Option<String>, SqliteError> { Ok(None) }
    fn mark_device_trust_source(&self, _: &str, _: &str) -> Result<(), SqliteError> { Ok(()) }
    fn trust_device_key(&self, _: &str, _: &[u8; 33]) -> Result<bool, SqliteError> { Ok(true) }
    fn set_mesh_scope(&self, _: &str, _: &str) -> Result<(), SqliteError> { Ok(()) }
    fn upsert_gossiped_device_key(&self, _: &str, _: &[u8; 33], _: &str) -> Result<bool, SqliteError> { Ok(true) }
    fn replace_vouched_device_keys(&self, _: &str, _: &[(String, [u8; 33])]) -> Result<usize, SqliteError> { Ok(0) }
    fn delete_device_vouches(&self, _: &str) -> Result<(), SqliteError> { Ok(()) }
    fn device_ids_for_trust_source(&self, _: &str) -> Result<Vec<String>, SqliteError> { Ok(Vec::new()) }
    fn set_always_on_devices(&self, _: &HashSet<String>) -> Result<(), SqliteError> { Ok(()) }
    fn demote_device_trust_source_except(&self, _: &str, _: &HashSet<String>) -> Result<Vec<String>, SqliteError> { Ok(Vec::new()) }
}

fn open_store(dir: &Path) -> NodeRowStore<Database> {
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
    NodeRowStore::try_new(Database { conn, root: dir.to_path_buf() }).unwrap()
}

fn make_op(table: &str, key: &[(&str, &str)], data: &[(&str, Option<&str>)]) -> ProxyDbOp {
    let mut columns: Vec<Column> = key
        .iter()
        .map(|(k, v)| Column { name: (*k).into(), value: Scalar::Text((*v).into()) })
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
            .map(|(k, v)| KeyField { col: (*k).into(), val: Scalar::Text((*v).into()) })
            .collect(),
        mutation: Mutation::Upsert { columns },
    }
}

fn seal(id: &DeviceIdentity, hlc: u64, op: &ProxyDbOp) -> SignedOp {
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

#[test]
fn non_canonical_case_tables_are_rejected_without_splitting_lww() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open_store(dir.path());
    let peer = DeviceIdentity::generate();

    let upper_party = seal(
        &peer,
        10,
        &make_op(
            "PARTY_FILES",
            &[("party_id", "ops"), ("rel_path", "party.yaml")],
            &[("content", Some("evil: true"))],
        ),
    );
    let upper_agents = seal(
        &peer,
        11,
        &make_op(
            "AGENTS",
            &[("id", "rogue")],
            &[("name", Some("Rogue")), ("device_id", None)],
        ),
    );
    let leading_digit = seal(
        &peer,
        12,
        &make_op(
            "1party_files",
            &[("party_id", "ops"), ("rel_path", "party.yaml")],
            &[("content", Some("evil: true"))],
        ),
    );
    assert!(!store.apply_remote(&upper_party).unwrap());
    assert!(!store.apply_remote(&upper_agents).unwrap());
    assert!(!store.apply_remote(&leading_digit).unwrap());

    let conn = RowSyncHost::sqlite_conn(store.inner());
    let oplog_rows: i64 = conn.query_row("SELECT count(*) FROM oplog_db.oplog", [], |r| r.get(0)).unwrap();
    let head_rows: i64 = conn.query_row("SELECT count(*) FROM oplog_db.oplog_heads", [], |r| r.get(0)).unwrap();
    assert_eq!((oplog_rows, head_rows), (0, 0));

    let canonical = seal(
        &peer,
        13,
        &make_op(
            "party_files",
            &[("party_id", "ops"), ("rel_path", "party.yaml")],
            &[("content", Some("name: Ops"))],
        ),
    );
    assert!(store.apply_remote(&canonical).unwrap());
    let saved: String = RowSyncHost::sqlite_conn(store.inner())
        .query_row(
            "SELECT content FROM party_files WHERE party_id='ops' AND rel_path='party.yaml'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(saved, "name: Ops");
}

#[test]
fn peer_b_cannot_spoof_or_overwrite_human_mac_a_agents_device_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open_store(dir.path());
    let mac_a = DeviceIdentity::generate();
    let peer_b = DeviceIdentity::generate();
    let mac_a_hex = mac_a.device_id().to_hex();
    let peer_b_hex = peer_b.device_id().to_hex();
    RowSyncHost::sqlite_conn(store.inner())
        .execute(
            "INSERT INTO devices (device_id, is_local, trusted) VALUES (?1, 0, 1), (?2, 0, 1)",
            [&mac_a_hex, &peer_b_hex],
        )
        .unwrap();

    let spoof = seal(
        &peer_b,
        20,
        &make_op(
            "agents",
            &[("id", "spoofed")],
            &[("name", Some("Spoofed")), ("device_id", Some(mac_a_hex.as_str()))],
        ),
    );
    assert!(!store.apply_remote(&spoof).unwrap());
    assert!(PartyAuthorPolicy::TrustedOwnerDevices.allows(store.inner(), &mac_a_hex).unwrap());

    let self_bind = seal(
        &peer_b,
        21,
        &make_op(
            "agents",
            &[("id", "peer-b-agent")],
            &[("name", Some("Peer B")), ("device_id", Some(peer_b_hex.as_str()))],
        ),
    );
    assert!(store.apply_remote(&self_bind).unwrap());
    assert!(!PartyAuthorPolicy::TrustedOwnerDevices.allows(store.inner(), &peer_b_hex).unwrap());

    let mac_a_bind = seal(
        &mac_a,
        22,
        &make_op(
            "agents",
            &[("id", "mac-a-agent")],
            &[("name", Some("Mac A")), ("device_id", Some(mac_a_hex.as_str()))],
        ),
    );
    assert!(store.apply_remote(&mac_a_bind).unwrap());

    let hijack = seal(
        &peer_b,
        25,
        &make_op(
            "agents",
            &[("id", "mac-a-agent")],
            &[("name", Some("Hijacked")), ("device_id", None)],
        ),
    );
    assert!(!store.apply_remote(&hijack).unwrap());

    let delete_bound = seal(
        &peer_b,
        26,
        &ProxyDbOp {
            table: "agents".into(),
            key: vec![KeyField { col: "id".into(), val: Scalar::Text("mac-a-agent".into()) }],
            mutation: Mutation::Delete,
        },
    );
    assert!(!store.apply_remote(&delete_bound).unwrap());

    let retained_device: Option<String> = RowSyncHost::sqlite_conn(store.inner())
        .query_row("SELECT device_id FROM agents WHERE id = 'mac-a-agent'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(retained_device.as_deref(), Some(mac_a_hex.as_str()));

    // Non-device_id metadata edit from peer B that preserves Mac A's binding still converges.
    let metadata_edit = seal(
        &peer_b,
        27,
        &make_op(
            "agents",
            &[("id", "mac-a-agent")],
            &[("name", Some("Mac A Renamed")), ("device_id", Some(mac_a_hex.as_str()))],
        ),
    );
    assert!(store.apply_remote(&metadata_edit).unwrap());
    let (converged_name, converged_device): (String, Option<String>) =
        RowSyncHost::sqlite_conn(store.inner())
            .query_row(
                "SELECT name, device_id FROM agents WHERE id = 'mac-a-agent'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert_eq!(converged_name, "Mac A Renamed");
    assert_eq!(converged_device.as_deref(), Some(mac_a_hex.as_str()));
}

#[test]
fn content_store_and_manifest_reject_traversal_overlong_ext_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let saved = storage::store_bytes(dir.path(), b"hello-bytes", "png").unwrap();
    assert_eq!(storage::read(dir.path(), &saved.uri).unwrap(), b"hello-bytes");

    let valid_sha = "a".repeat(64);
    for bad in [
        format!("proxy://content/{valid_sha}.{}", "a".repeat(17)),
        format!("proxy://content/{valid_sha}.tar.gz"),
        format!("proxy://content/{valid_sha}.a/b"),
        "proxy://content/..%2f..%2fetc%2fpasswd".to_string(),
        "proxy://content/%2e%2e/secret.png".to_string(),
        "proxy://content/../secret.png".to_string(),
    ] {
        assert!(content_store::parse_content_ref(&bad).is_none(), "accepted bad ref {bad}");
        assert!(storage::get_path(dir.path(), &bad).is_err(), "resolved bad ref {bad}");
    }

    #[cfg(unix)]
    {
        let secret = dir.path().join("outside-secret.txt");
        std::fs::write(&secret, b"TOP-SECRET").unwrap();
        let link_sha = "b".repeat(64);
        let link_path = dir.path().join("content").join(format!("{link_sha}.png"));
        std::os::unix::fs::symlink(&secret, &link_path).unwrap();
        let link_ref = format!("proxy://content/{link_sha}.png");
        assert!(storage::get_path(dir.path(), &link_ref).is_err());
        assert!(storage::read(dir.path(), &link_ref).is_err());
    }

    let bad_manifest = ManifestRow {
        slug: "home".into(),
        username: "alice".into(),
        version: "v1".into(),
        published_at: "2026-12-28T00:00:00Z".into(),
        bundle_bytes: 5,
        page_json: serde_json::to_vec(&json!({
            "slug": "home",
            "username": "alice",
            "title": "Home",
            "visibility": "public",
            "version": "v1",
            "published_at": "2026-12-28T00:00:00Z",
            "files": [{ "path": "../escape.html", "sha256": "a".repeat(64), "bytes": 5 }],
            "bundle_bytes": 5
        }))
        .unwrap(),
    };
    assert!(bad_manifest.record().is_err());
}

struct NarrowTestSurface;

#[async_trait]
impl McpToolSurface for NarrowTestSurface {
    fn name(&self) -> &'static str { "test-surface" }
    fn session_prefix(&self) -> &'static str { "test" }
    fn server_info(&self) -> ServerInfo {
        ServerInfo { name: "test".into(), version: "0.0.0".into(), description: None }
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
    fn harness_seat_may_call(&self, tool_name: &str) -> bool { tool_name == "read_tool" }
    fn map_writer_may_call(&self, tool_name: &str) -> bool {
        matches!(tool_name, "read_tool" | "writer_tool")
    }
    fn participant_grant(&self, _: &str) -> ToolGrant { ToolGrant::Seat }
    fn allows_unattributed_owner(&self) -> bool { false }
    async fn handle_tool_call(&self, call: &ToolCallRequest, _: Option<String>, _: Option<String>) -> ToolCallResult {
        ToolCallResult::text(format!("called:{}", call.name))
    }
}

#[tokio::test]
async fn x_proxy_tool_policy_header_is_strictly_narrow_only_and_fails_closed() {
    let (_tx, rx) = watch::channel(false);
    let state = build_surface_state(
        51711,
        Arc::new(NoopMcpAgentResolver),
        Arc::new(NarrowTestSurface),
        "/mcp/test".into(),
        "/mcp/test/sse".into(),
        rx,
    );
    let app = surface_router(state);

    let call_tool = |tool: &str, policies: &[&str]| {
        let app = app.clone();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": {} }
        })
        .to_string();
        let policies: Vec<String> = policies.iter().map(|s| (*s).to_string()).collect();
        async move {
            let mut req = Request::builder()
                .method("POST")
                .uri("/")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("mcp-protocol-version", "2025-11-25")
                .header("x-proxy-participant-id", "seat-1");
            for policy in &policies {
                req = req.header("x-proxy-tool-policy", policy);
            }
            let req = req
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    41234,
                ))))
                .body(Body::from(body))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        }
    };

    let ok_read = call_tool("read_tool", &[]).await;
    assert_eq!(ok_read["result"]["content"][0]["text"], json!("called:read_tool"));
    assert_ne!(ok_read["result"]["isError"], json!(true));
    assert_eq!(call_tool("writer_tool", &[]).await["result"]["isError"], json!(true));

    for forged in ["writer", "full", "owner", "admin", "bogus"] {
        assert_eq!(call_tool("writer_tool", &[forged]).await["result"]["isError"], json!(true), "policy={forged}");
        assert_eq!(call_tool("owner_tool", &[forged]).await["result"]["isError"], json!(true), "policy={forged}");
    }

    for bad in [vec!["bogus"], vec!["full"], vec!["seat", "writer"]] {
        assert_eq!(call_tool("read_tool", &bad).await["result"]["isError"], json!(true), "policies={bad:?}");
    }
}
