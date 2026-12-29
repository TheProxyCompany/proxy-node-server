mod fixture;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use fixture::{NarrowTestSurface, make_op, open_store, seal};
use proxy_node_server::content_store::{self, storage};
use proxy_node_server::mcp_server::{NoopMcpAgentResolver, build_surface_state, surface_router};
use proxy_node_server::mesh_sync::RowSyncHost;
use proxy_node_server::mesh_sync::party_files::PartyAuthorPolicy;
use proxy_node_server::pages::manifest::ManifestRow;
use proxy_node_server::{DeviceIdentity, KeyField, Mutation, ProxyDbOp, Scalar};
use serde_json::json;
use tokio::sync::watch;
use tower::ServiceExt;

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
    let oplog_rows: i64 = conn
        .query_row("SELECT count(*) FROM oplog_db.oplog", [], |r| r.get(0))
        .unwrap();
    let head_rows: i64 = conn
        .query_row("SELECT count(*) FROM oplog_db.oplog_heads", [], |r| {
            r.get(0)
        })
        .unwrap();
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
            &[
                ("name", Some("Spoofed")),
                ("device_id", Some(mac_a_hex.as_str())),
            ],
        ),
    );
    assert!(!store.apply_remote(&spoof).unwrap());
    assert!(
        PartyAuthorPolicy::TrustedOwnerDevices
            .allows(store.inner(), &mac_a_hex)
            .unwrap()
    );

    let self_bind = seal(
        &peer_b,
        21,
        &make_op(
            "agents",
            &[("id", "peer-b-agent")],
            &[
                ("name", Some("Peer B")),
                ("device_id", Some(peer_b_hex.as_str())),
            ],
        ),
    );
    assert!(store.apply_remote(&self_bind).unwrap());
    assert!(
        !PartyAuthorPolicy::TrustedOwnerDevices
            .allows(store.inner(), &peer_b_hex)
            .unwrap()
    );

    let mac_a_bind = seal(
        &mac_a,
        22,
        &make_op(
            "agents",
            &[("id", "mac-a-agent")],
            &[
                ("name", Some("Mac A")),
                ("device_id", Some(mac_a_hex.as_str())),
            ],
        ),
    );
    assert!(store.apply_remote(&mac_a_bind).unwrap());

    for (clock, binding) in [(24, None), (25, Some(peer_b_hex.as_str()))] {
        let change = seal(
            &peer_b,
            clock,
            &make_op(
                "agents",
                &[("id", "mac-a-agent")],
                &[("device_id", binding)],
            ),
        );
        assert!(!store.apply_remote(&change).unwrap());
        let latest: i64 = RowSyncHost::sqlite_conn(store.inner())
            .query_row(
                "SELECT max(hlc) FROM oplog_db.oplog_heads WHERE table_name = 'agents'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(latest, 22);
    }

    // Claiming a third foreign device's id on Mac A's bound agent is also refused.
    let peer_c_hex = DeviceIdentity::generate().device_id().to_hex();
    let third_party = seal(
        &peer_b,
        26,
        &make_op(
            "agents",
            &[("id", "mac-a-agent")],
            &[
                ("name", Some("Third Party")),
                ("device_id", Some(peer_c_hex.as_str())),
            ],
        ),
    );
    assert!(!store.apply_remote(&third_party).unwrap());

    let delete_bound = seal(
        &peer_b,
        27,
        &ProxyDbOp {
            table: "agents".into(),
            key: vec![KeyField {
                col: "id".into(),
                val: Scalar::Text("mac-a-agent".into()),
            }],
            mutation: Mutation::Delete,
        },
    );
    assert!(!store.apply_remote(&delete_bound).unwrap());

    // Real second-Mac rebind sequence: peer B binds the agent to itself and emits
    // a full-row metadata edit carrying peer B's device_id. Mac A preserves its
    // own device_id binding while converging on peer B's updated name.
    let rebind_edit = seal(
        &peer_b,
        28,
        &make_op(
            "agents",
            &[("id", "mac-a-agent")],
            &[
                ("name", Some("Mac A Renamed By B")),
                ("device_id", Some(peer_b_hex.as_str())),
            ],
        ),
    );
    assert!(store.apply_remote(&rebind_edit).unwrap());
    let (converged_name, converged_device): (String, Option<String>) =
        RowSyncHost::sqlite_conn(store.inner())
            .query_row(
                "SELECT name, device_id FROM agents WHERE id = 'mac-a-agent'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert_eq!(converged_name, "Mac A Renamed By B");
    assert_eq!(converged_device.as_deref(), Some(mac_a_hex.as_str()));
}

#[test]
fn content_store_and_manifest_reject_traversal_overlong_ext_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let saved = storage::store_bytes(dir.path(), b"hello-bytes", "png").unwrap();
    assert_eq!(
        storage::read(dir.path(), &saved.uri).unwrap(),
        b"hello-bytes"
    );

    let valid_sha = "a".repeat(64);
    for bad in [
        format!("proxy://content/{valid_sha}.{}", "a".repeat(17)),
        format!("proxy://content/{valid_sha}.tar.gz"),
        format!("proxy://content/{valid_sha}.a/b"),
        "proxy://content/..%2f..%2fetc%2fpasswd".to_string(),
        "proxy://content/%2e%2e/secret.png".to_string(),
        "proxy://content/../secret.png".to_string(),
    ] {
        assert!(
            content_store::parse_content_ref(&bad).is_none(),
            "accepted bad ref {bad}"
        );
        assert!(
            storage::get_path(dir.path(), &bad).is_err(),
            "resolved bad ref {bad}"
        );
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
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        }
    };

    let ok_read = call_tool("read_tool", &[]).await;
    assert_eq!(
        ok_read["result"]["content"][0]["text"],
        json!("called:read_tool")
    );
    assert_ne!(ok_read["result"]["isError"], json!(true));
    assert_eq!(
        call_tool("writer_tool", &[]).await["result"]["isError"],
        json!(true)
    );

    for forged in ["writer", "full", "owner", "admin", "bogus"] {
        assert_eq!(
            call_tool("writer_tool", &[forged]).await["result"]["isError"],
            json!(true),
            "policy={forged}"
        );
        assert_eq!(
            call_tool("owner_tool", &[forged]).await["result"]["isError"],
            json!(true),
            "policy={forged}"
        );
    }

    for bad in [vec!["bogus"], vec!["full"], vec!["seat", "writer"]] {
        assert_eq!(
            call_tool("read_tool", &bad).await["result"]["isError"],
            json!(true),
            "policies={bad:?}"
        );
    }
}
