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
