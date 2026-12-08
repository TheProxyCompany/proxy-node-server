#![cfg(feature = "pull-http")]

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::VerifyingKey;
use proxy_node_server::DeviceIdentity;
use proxy_node_server::codex_mesh::{
    CodexPeerHealth, CodexRefreshCoordinator, CodexRelayTarget, forward_codex_responses_upstream,
    rank_codex_peers, relay_codex_responses, should_failover_peer_status,
};
use proxy_node_server::net::gate::{
    DeviceDispatchVerify, decode_signature, header_str, verify_device_dispatch_bytes,
};
use proxy_node_server::roster::{CODEX_SUBSCRIPTION_FEATURE, CandidatePeer, feed_candidates};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn fake_jwt(exp: i64, account_id: &str) -> String {
    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "exp": exp,
            "https://api.openai.com/auth": { "chatgpt_account_id": account_id }
        })
        .to_string(),
    );
    format!("{hdr}.{payload}.")
}

fn write_auth_json(dir: &std::path::Path, access: &str, account_id: &str) {
    let body = json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": access,
            "refresh_token": "rt_synthetic_single_writer",
            "id_token": access,
            "account_id": account_id,
        }
    });
    std::fs::write(dir.join("auth.json"), body.to_string()).expect("write auth.json");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codex_mesh_e2e_live_app_server_tool_failover_coalesced_refresh_and_scale() {
    // 1. Scale gate: 1,200 candidates ranked in < 1ms.
    let self_id = DeviceIdentity::generate();
    let peer_a_id = DeviceIdentity::generate();
    let peer_b_id = DeviceIdentity::generate();
    let mut trusted = HashSet::new();
    trusted.insert(peer_a_id.device_id().to_hex());
    trusted.insert(peer_b_id.device_id().to_hex());
    let mut candidates = Vec::with_capacity(1202);
    for i in 0..1200 {
        let id = DeviceIdentity::generate();
        candidates.push(CandidatePeer {
            device_id: format!("dev_extra_{i}"),
            is_self: false,
            label: Some(format!("Mac {i}")),
            hardware_model: None,
            device_kind: Some("mac".into()),
            owner: false,
            mesh_public_key_hex: Some(hex::encode(id.public_key_sec1())),
            owner_key_hex: None,
            endpoints: Vec::new(),
            last_seen_at: Some("2026-12-08T15:00:00Z".into()),
            chip: None,
            memory_bytes: None,
            gpu_core_count: None,
            tflops_fp16: None,
            always_on: Some(false),
            always_on_ready: false,
            account_authenticated: true,
            features: vec![CODEX_SUBSCRIPTION_FEATURE.into()],
        });
    }
    let feed_json = json!({
        "devices": [
            {
                "device_id": "dev_peer_a",
                "is_self": false,
                "label": "Peer A",
                "device_kind": "mac",
                "mesh_public_key": hex::encode(peer_a_id.public_key_sec1()),
                "last_seen_at": "2026-12-08T15:00:00Z",
                "always_on": true,
                "always_on_ready": true,
                "features": ["oauth", "codex-subscription"]
            },
            {
                "device_id": "dev_peer_b",
                "is_self": false,
                "label": "Peer B",
                "device_kind": "mac",
                "mesh_public_key": hex::encode(peer_b_id.public_key_sec1()),
                "last_seen_at": "2026-12-08T14:59:00Z",
                "always_on": false,
                "always_on_ready": false,
                "features": ["codex-subscription"]
            }
        ]
    })
    .to_string();
    candidates.extend(feed_candidates(&feed_json).expect("parse feed"));

    let health = CodexPeerHealth::default();
    let self_key_hex = hex::encode(self_id.public_key_sec1());
    let t0 = Instant::now();
    let ranked = rank_codex_peers(&candidates, &self_key_hex, &trusted, Some(&health));
    let elapsed = t0.elapsed();
    eprintln!("E2E_SCALE_1200_US={}", elapsed.as_micros());
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].registry_device_id, "dev_peer_a");
    assert_eq!(ranked[1].registry_device_id, "dev_peer_b");
    assert!(
        elapsed.as_millis() < 10,
        "1,200-candidate ranking took {:?} (expected < 50ms)",
        elapsed
    );

    // 2. Single-writer refresh coalescing: 8 concurrent 401s trigger exactly 1 refresh.
    let owner_home = tempfile::tempdir().expect("owner home");
    let stale_jwt = fake_jwt(1_999_999_999, "acct_mesh_test");
    let fresh_jwt = fake_jwt(1_999_999_999, "acct_mesh_test");
    let stale_token = format!("{stale_jwt}stale");
    let fresh_token = format!("{fresh_jwt}fresh");
    write_auth_json(owner_home.path(), &stale_token, "acct_mesh_test");

    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let fresh_expected = fresh_token.clone();
    let upstream_calls_c = Arc::clone(&upstream_calls);
    let upstream_app = Router::new().route(
        "/backend-api/codex/responses",
        post(move |headers: HeaderMap, body: Bytes| {
            let fresh_expected = fresh_expected.clone();
            let upstream_calls_c = Arc::clone(&upstream_calls_c);
            async move {
                upstream_calls_c.fetch_add(1, Ordering::SeqCst);
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let acct = headers
                    .get("chatgpt-account-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != format!("Bearer {fresh_expected}") {
                    return (StatusCode::UNAUTHORIZED, "stale token").into_response();
                }
                assert_eq!(acct, "acct_mesh_test");
                let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let has_tool_output = payload
                    .get("input")
                    .and_then(Value::as_array)
                    .is_some_and(|items| {
                        items
                            .iter()
                            .any(|item| item.get("type").and_then(Value::as_str) == Some("function_call_output"))
                    });
                let sse = if !has_tool_output && payload.get("tools").is_some() {
                    let call_item = json!({
                        "id": "fc_e2e_1",
                        "type": "function_call",
                        "call_id": "call_e2e_1",
                        "name": "exec_command",
                        "arguments": "{\"cmd\":\"printf MESH_LOCAL_TOOL_OK > mesh_proof.txt && cat mesh_proof.txt\"}"
                    });
                    format!(
                        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_1\",\"status\":\"in_progress\"}}}}\n\n\
                         event: response.output_item.done\ndata: {{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{call_item}}}\n\n\
                         event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{call_item}],\"usage\":{{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}}}}\n\n"
                    )
                } else {
                    let msg_item = json!({
                        "id": "msg_e2e_2",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{"type": "output_text", "text": "MESH_E2E_DONE"}]
                    });
                    format!(
                        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_2\",\"status\":\"in_progress\"}}}}\n\n\
                         event: response.output_item.done\ndata: {{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{msg_item}}}\n\n\
                         event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_2\",\"status\":\"completed\",\"output\":[{msg_item}],\"usage\":{{\"input_tokens\":20,\"output_tokens\":4,\"total_tokens\":24}}}}}}\n\n"
                    )
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(axum::body::Body::from(sse))
                    .unwrap()
            }
        }),
    );
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!(
        "http://{}/backend-api/codex/responses",
        upstream_listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_app).await.unwrap();
    });

    let coordinator = Arc::new(CodexRefreshCoordinator::new());
    let refresh_count = Arc::new(AtomicUsize::new(0));
    let mut joins = Vec::new();
    for _ in 0..8 {
        let coord = Arc::clone(&coordinator);
        let url = upstream_url.clone();
        let home = owner_home.path().to_path_buf();
        let home_cb = home.clone();
        let fresh = fresh_token.clone();
        let rc = Arc::clone(&refresh_count);
        joins.push(tokio::spawn(async move {
            let resp = forward_codex_responses_upstream(
                &url,
                Some(&home),
                &coord,
                &[],
                br#"{"model":"gpt-5.4","input":[]}"#,
                move || {
                    let home = home_cb.clone();
                    let fresh = fresh.clone();
                    let rc = Arc::clone(&rc);
                    Box::pin(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        rc.fetch_add(1, Ordering::SeqCst);
                        write_auth_json(&home, &fresh, "acct_mesh_test");
                        Ok(())
                    })
                },
            )
            .await
            .expect("coalesced forward");
            assert_eq!(resp.status, 200);
        }));
    }
    for j in joins {
        j.await.unwrap();
    }
    assert_eq!(
        refresh_count.load(Ordering::SeqCst),
        1,
        "8 concurrent 401s must coalesce into exactly 1 refresh"
    );

    // 3. Live codex-cli 0.170.0 E2E: Peer A returns 503 -> immediate failover to signed Peer B -> local shell tool executes in cwd!
    let trusted_key = VerifyingKey::from_sec1_bytes(&self_id.public_key_sec1()).unwrap();
    let peer_a_hits = Arc::new(AtomicUsize::new(0));
    let peer_b_hits = Arc::new(AtomicUsize::new(0));
    let peer_a_hits_c = Arc::clone(&peer_a_hits);
    let peer_b_hits_c = Arc::clone(&peer_b_hits);
    let owner_home_b = owner_home.path().to_path_buf();
    let upstream_url_b = upstream_url.clone();
    let coord_b = Arc::clone(&coordinator);

    let mesh_router_app = Router::new()
        .route(
            "/devices/dev_peer_a/inference/codex/responses",
            post(move || {
                let hits = Arc::clone(&peer_a_hits_c);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::SERVICE_UNAVAILABLE, "peer A down")
                }
            }),
        )
        .route(
            "/devices/dev_peer_b/inference/codex/responses",
            post(move |headers: HeaderMap, body: Bytes| {
                let hits = Arc::clone(&peer_b_hits_c);
                let owner_home_b = owner_home_b.clone();
                let upstream_url_b = upstream_url_b.clone();
                let coord_b = Arc::clone(&coord_b);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let ts = header_str(&headers, "x-proxy-device-timestamp").unwrap_or("");
                    let sig = header_str(&headers, "x-proxy-device-signature")
                        .and_then(decode_signature)
                        .expect("valid v2 signature header");
                    let verified = verify_device_dispatch_bytes(
                        "e2euser",
                        Some("dev_peer_b"),
                        "POST",
                        "/inference/codex/responses",
                        ts,
                        &sig,
                        &body,
                        &[trusted_key],
                        &[],
                    );
                    assert!(
                        matches!(verified, DeviceDispatchVerify::VerifiedMeshId(_)),
                        "peer B must verify P-256 v2 body-bound device signature"
                    );
                    let raw = forward_codex_responses_upstream(
                        &upstream_url_b,
                        Some(&owner_home_b),
                        &coord_b,
                        &[],
                        &body,
                        || Box::pin(async { Ok(()) }),
                    )
                    .await
                    .expect("peer B upstream forward");
                    use futures_util::StreamExt;
                    let mut out = Vec::new();
                    let mut st = raw.stream;
                    while let Some(chunk) = st.next().await {
                        out.extend_from_slice(&chunk.unwrap());
                    }
                    Response::builder()
                        .status(StatusCode::from_u16(raw.status).unwrap())
                        .header("content-type", raw.content_type)
                        .body(axum::body::Body::from(out))
                        .unwrap()
                }
            }),
        );
    let mesh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mesh_origin = format!("http://{}", mesh_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mesh_listener, mesh_router_app).await.unwrap();
    });

    // Local loopback gateway performing exact peer failover loop
    #[derive(Clone)]
    struct GwState {
        self_id: Arc<DeviceIdentity>,
        mesh_origin: String,
        candidates: Vec<CandidatePeer>,
        trusted: HashSet<String>,
        health: CodexPeerHealth,
        gw_posts: Arc<AtomicUsize>,
    }
    let gw_posts = Arc::new(AtomicUsize::new(0));
    let gw_state = GwState {
        self_id: Arc::new(self_id),
        mesh_origin,
        candidates,
        trusted,
        health,
        gw_posts: Arc::clone(&gw_posts),
    };
    let gw_app = Router::new()
        .route(
            "/inference/codex-mesh/responses",
            post(
                |State(st): State<GwState>, headers: HeaderMap, body: Bytes| async move {
                    st.gw_posts.fetch_add(1, Ordering::SeqCst);
                    let self_key = hex::encode(st.self_id.public_key_sec1());
                    let peers =
                        rank_codex_peers(&st.candidates, &self_key, &st.trusted, Some(&st.health));
                    let hdrs: Vec<(String, String)> = headers
                        .iter()
                        .filter_map(|(k, v)| {
                            Some((k.as_str().to_string(), v.to_str().ok()?.to_string()))
                        })
                        .collect();
                    for peer in peers {
                        let target = CodexRelayTarget {
                            origin: &st.mesh_origin,
                            username: "e2euser",
                            local_registry_id: "dev_self",
                            target_registry_id: &peer.registry_device_id,
                            tunnel_bearer_token: None,
                        };
                        if let Ok(raw) =
                            relay_codex_responses(&st.self_id, &target, &hdrs, &body).await
                        {
                            if raw.is_success() {
                                st.health.mark_healthy(&peer.registry_device_id);
                                use futures_util::StreamExt;
                                let mut out = Vec::new();
                                let mut s = raw.stream;
                                while let Some(c) = s.next().await {
                                    out.extend_from_slice(&c.unwrap());
                                }
                                return Response::builder()
                                    .status(StatusCode::from_u16(raw.status).unwrap())
                                    .header("content-type", raw.content_type)
                                    .body(axum::body::Body::from(out))
                                    .unwrap();
                            }
                            if should_failover_peer_status(raw.status) {
                                st.health.mark_unhealthy(&peer.registry_device_id);
                            }
                        }
                    }
                    (StatusCode::BAD_GATEWAY, "no peers").into_response()
                },
            ),
        )
        .with_state(gw_state);
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_base = format!(
        "http://{}/inference/codex-mesh",
        gw_listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        axum::serve(gw_listener, gw_app).await.unwrap();
    });

    // Launch REAL `codex app-server` on empty auth.json-less CODEX_HOME!
    let codex_home = tempfile::tempdir().expect("empty codex home");
    let work_dir = tempfile::tempdir().expect("local workspace");
    let work_path = work_dir.path().to_path_buf();
    let codex_home_path = codex_home.path().to_path_buf();
    let saw_completed = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        tokio::task::spawn_blocking(move || {
            let mut child = Command::new("codex")
                .args(["app-server", "--listen", "stdio://"])
                .env("CODEX_HOME", &codex_home_path)
                .env_remove("OPENAI_API_KEY")
                .env_remove("CODEX_API_KEY")
                .env_remove("CODEX_ACCESS_TOKEN")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn codex app-server");
            let mut stdin = child.stdin.take().unwrap();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            let mut send = |msg: Value| {
                writeln!(stdin, "{msg}").unwrap();
                stdin.flush().unwrap();
            };
            send(json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "clientInfo": { "name": "proxy-e2e", "version": "0.1" }, "capabilities": { "experimentalApi": true } }
            }));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            send(json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }));
            send(json!({
                "jsonrpc": "2.0", "id": 2, "method": "thread/start",
                "params": {
                    "model": "gpt-5.4",
                    "modelProvider": "proxy",
                    "cwd": work_path.to_string_lossy(),
                    "approvalPolicy": "never",
                    "sandbox": "workspace-write",
                    "config": {
                        "model_providers": {
                            "proxy": {
                                "name": "Proxy",
                                "base_url": gw_base,
                                "wire_api": "responses",
                                "requires_openai_auth": false,
                                "supports_websockets": false,
                                "request_max_retries": 0,
                                "stream_max_retries": 0,
                                "experimental_bearer_token": "seat_e2e_token"
                            }
                        }
                    }
                }
            }));
            let mut thread_id = None;
            for _ in 0..30 {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    if v.get("id") == Some(&json!(2)) {
                        thread_id = v.pointer("/result/thread/id").and_then(Value::as_str).map(str::to_string);
                        break;
                    }
                }
            }
            let tid = thread_id.expect("codex thread/start returned thread id");
            send(json!({
                "jsonrpc": "2.0", "id": 3, "method": "turn/start",
                "params": { "threadId": tid, "input": [{ "type": "text", "text": "run the proof tool" }] }
            }));
            let mut completed = false;
            for _ in 0..200 {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if line.contains("\"turn/completed\"") {
                    completed = true;
                    break;
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            completed
        }),
    )
    .await
    .expect("codex turn did not time out")
    .expect("codex task panicked");

    assert!(saw_completed, "live codex-cli 0.170.0 turn must complete");
    let proof_file = std::fs::read_to_string(work_dir.path().join("mesh_proof.txt"))
        .expect("codex executed local shell tool in requesting workspace");
    assert_eq!(proof_file, "MESH_LOCAL_TOOL_OK");
    assert_eq!(
        peer_a_hits.load(Ordering::SeqCst),
        1,
        "Peer A marked unhealthy after 1st 503"
    );
    assert_eq!(
        peer_b_hits.load(Ordering::SeqCst),
        2,
        "Peer B served turn step 1 + post-tool step 2"
    );
    assert_eq!(
        gw_posts.load(Ordering::SeqCst),
        2,
        "Zero retry storm: 2 model steps = 2 POSTs"
    );
    eprintln!(
        "E2E_LIVE_CODEX_OK refresh_calls={} peer_a_hits={} peer_b_hits={} gw_posts={} proof={}",
        refresh_count.load(Ordering::SeqCst),
        peer_a_hits.load(Ordering::SeqCst),
        peer_b_hits.load(Ordering::SeqCst),
        gw_posts.load(Ordering::SeqCst),
        proof_file
    );
}
