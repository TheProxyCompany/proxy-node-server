#![cfg(feature = "pull-http")]

use std::collections::HashSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use proxy_node_server::DeviceIdentity;
use proxy_node_server::codex_mesh::{
    CodexPeerHealth, CodexRefreshCoordinator, forward_codex_responses_upstream, rank_codex_peers,
};
use proxy_node_server::roster::{CODEX_SUBSCRIPTION_FEATURE, CandidatePeer, feed_candidates};
use serde_json::json;

fn recent_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let days = (secs / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = yoe + era * 400 + i64::from(m <= 2);
    let rem = secs % 86_400;
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

#[tokio::test]
async fn rejects_alternate_destination_before_loading_credentials() {
    let empty = tempfile::tempdir().unwrap();
    for url in [
        "https://other.invalid/",
        "https://chatgpt.com:8443/",
        "http://chatgpt.com/",
    ] {
        let result = forward_codex_responses_upstream(
            url,
            Some(empty.path()),
            &CodexRefreshCoordinator::default(),
            &[],
            b"{}",
            || panic!("a rejected destination cannot refresh credentials"),
        )
        .await;
        assert!(matches!(result, Err(reason) if reason == "Unapproved Codex endpoint"));
    }
}

#[test]
fn account_feed_ranks_only_recent_trusted_advertisers_under_scale() {
    let self_id = DeviceIdentity::generate();
    let peer_a_id = DeviceIdentity::generate();
    let peer_b_id = DeviceIdentity::generate();
    let stale_id = DeviceIdentity::generate();
    let mut trusted = HashSet::new();
    trusted.insert(peer_a_id.device_id().to_hex());
    trusted.insert(peer_b_id.device_id().to_hex());
    trusted.insert(stale_id.device_id().to_hex());
    let recent = recent_rfc3339();
    let mut candidates = Vec::with_capacity(1203);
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
            last_seen_at: Some(recent.clone()),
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
                "device_id": "dev_peer_a", "is_self": false, "label": "Peer A", "device_kind": "mac",
                "mesh_public_key": hex::encode(peer_a_id.public_key_sec1()), "last_seen_at": recent,
                "always_on": true, "always_on_ready": true, "features": ["oauth", "codex-subscription"]
            },
            {
                "device_id": "dev_peer_b", "is_self": false, "label": "Peer B", "device_kind": "mac",
                "mesh_public_key": hex::encode(peer_b_id.public_key_sec1()), "last_seen_at": recent,
                "always_on": false, "always_on_ready": false, "features": ["codex-subscription"]
            },
            {
                "device_id": "dev_stale", "is_self": false, "label": "Stale Peer", "device_kind": "mac",
                "mesh_public_key": hex::encode(stale_id.public_key_sec1()), "last_seen_at": "2020-01-01T00:00:00Z",
                "always_on": false, "always_on_ready": false, "features": ["codex-subscription"]
            }
        ]
    })
    .to_string();
    candidates.extend(feed_candidates(&feed_json).expect("parse feed"));

    let health = CodexPeerHealth::default();
    let self_key_hex = hex::encode(self_id.public_key_sec1());
    let mut samples_us = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        let ranked = rank_codex_peers(&candidates, &self_key_hex, &trusted, Some(&health));
        samples_us.push(t0.elapsed().as_micros());
        assert_eq!(ranked.len(), 2, "stale offline peer must be filtered out");
        assert_eq!(ranked[0].registry_device_id, "dev_peer_a");
        assert_eq!(ranked[1].registry_device_id, "dev_peer_b");
    }
    samples_us.sort_unstable();
    let median_us = samples_us[samples_us.len() / 2];
    eprintln!(
        "RANK_1203_US median={} min={} max={} release={}",
        median_us,
        samples_us[0],
        samples_us[samples_us.len() - 1],
        !cfg!(debug_assertions)
    );
    if !cfg!(debug_assertions) {
        assert!(
            median_us < 1_000,
            "release median {median_us}us exceeded 1000us gate"
        );
    }
}

#[tokio::test]
async fn relay_rejects_non_canonical_origin_before_sending_bearer() {
    let id = DeviceIdentity::generate();
    for origin in [
        "https://evil.example",
        "http://alice.proxy.ing",
        "https://bob.proxy.ing",
        "http://127.0.0.1:9999",
    ] {
        let target = proxy_node_server::codex_mesh::CodexRelayTarget {
            origin,
            username: "alice",
            local_registry_id: "dev_self",
            target_registry_id: "dev_peer",
            tunnel_bearer_token: Some("secret-bearer"),
        };
        let res =
            proxy_node_server::codex_mesh::relay_codex_responses(&id, &target, &[], b"{}").await;
        assert!(matches!(res, Err(reason) if reason == "Unapproved mesh relay origin"));
    }
}

#[tokio::test]
async fn concurrent_401_coalesces_to_single_refresh_callback() {
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let pay = URL_SAFE_NO_PAD.encode(
        json!({"exp": 1_999_999_999, "https://api.openai.com/auth": {"chatgpt_account_id": "acct_sync"}})
            .to_string(),
    );
    let stale = format!("{hdr}.{pay}.stale");
    let fresh = format!("{hdr}.{pay}.fresh");
    let dir = tempfile::tempdir().unwrap();
    let write_tok = |path: &std::path::Path, tok: &str| {
        std::fs::write(
            path.join("auth.json"),
            json!({"tokens": {"access_token": tok, "refresh_token": "rt_syn", "account_id": "acct_sync"}})
                .to_string(),
        )
        .unwrap();
    };
    write_tok(dir.path(), &stale);

    let expected = fresh.clone();
    let app = Router::new().route(
        "/codex/responses",
        post(move |headers: HeaderMap| {
            let expected = expected.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != format!("Bearer {expected}") {
                    return (StatusCode::UNAUTHORIZED, "stale");
                }
                (
                    StatusCode::OK,
                    "data: {\"type\":\"response.completed\"}\n\n",
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/codex/responses", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let coord = Arc::new(CodexRefreshCoordinator::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let mut joins = Vec::new();
    for _ in 0..8 {
        let (c, u, d, f, rc) = (
            Arc::clone(&coord),
            url.clone(),
            dir.path().to_path_buf(),
            fresh.clone(),
            Arc::clone(&calls),
        );
        joins.push(tokio::spawn(async move {
            let d_cb = d.clone();
            let resp = proxy_node_server::codex_mesh::forward_codex_responses_loopback_test(
                &u,
                &d,
                &c,
                &[],
                b"{}",
                move || {
                    let (d_cb, f, rc) = (d_cb.clone(), f.clone(), Arc::clone(&rc));
                    Box::pin(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        rc.fetch_add(1, Ordering::SeqCst);
                        std::fs::write(
                            d_cb.join("auth.json"),
                            json!({"tokens": {"access_token": f, "refresh_token": "rt_syn", "account_id": "acct_sync"}})
                                .to_string(),
                        )
                        .unwrap();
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
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
