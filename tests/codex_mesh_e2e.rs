#![cfg(feature = "pull-http")]

use proxy_node_server::DeviceIdentity;
use proxy_node_server::codex_mesh::{CodexPeerHealth, rank_codex_peers};
use proxy_node_server::codex_mesh::{CodexRefreshCoordinator, forward_codex_responses_upstream};
use proxy_node_server::roster::{CODEX_SUBSCRIPTION_FEATURE, CandidatePeer, feed_candidates};
use serde_json::json;
use std::collections::HashSet;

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
fn account_feed_ranks_only_trusted_advertisers() {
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
    let ranked = rank_codex_peers(&candidates, &self_key_hex, &trusted, Some(&health));
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].registry_device_id, "dev_peer_a");
    assert_eq!(ranked[1].registry_device_id, "dev_peer_b");
}
