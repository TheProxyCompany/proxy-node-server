use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;

use super::*;
use crate::identity::DeviceId;
use crate::net::{PullHandler, authenticate_pull_request};

#[derive(Clone)]
struct PrimingGateFixture {
    identity: Arc<DeviceIdentity>,
    devices: Arc<Mutex<DeviceRegistry>>,
    coverage_primed: bool,
    trusted: bool,
}

impl PrimingGateFixture {
    fn new(coverage_primed: bool, trusted: bool, known_peers: &[&DeviceIdentity]) -> Self {
        let mut registry = DeviceRegistry::new();
        for peer in known_peers {
            registry.insert_key(*peer.verifying_key());
        }
        Self {
            identity: Arc::new(DeviceIdentity::generate()),
            devices: Arc::new(Mutex::new(registry)),
            coverage_primed,
            trusted,
        }
    }
}

impl PullHandler for PrimingGateFixture {
    fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    fn lookup_peer_sec1(&self, peer: &DeviceId) -> Result<Option<[u8; 33]>, String> {
        let registry = self.devices.lock().unwrap();
        Ok(registry.key_for(peer).map(|key| {
            let point = key.to_encoded_point(true);
            let mut sec1 = [0u8; 33];
            sec1.copy_from_slice(point.as_bytes());
            sec1
        }))
    }

    fn is_peer_trusted(&self, _peer: &DeviceId) -> Result<bool, String> {
        Ok(self.trusted)
    }

    fn is_coverage_primed(&self) -> Result<bool, String> {
        Ok(self.coverage_primed)
    }

    fn serve_pull(&self, _peer: &DeviceId, _request: PullRequest) -> Result<PullPage, String> {
        Err("serve_pull is unreachable while gate refuses".to_string())
    }
}

impl MeshPullSocket for PrimingGateFixture {
    type Error = String;

    fn protocol_error(message: impl Into<String>) -> String {
        message.into()
    }

    fn local_identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    fn lookup_peer_sec1(&self, peer: &DeviceId) -> Result<Option<[u8; 33]>, String> {
        PullHandler::lookup_peer_sec1(self, peer)
    }

    fn is_peer_trusted(&self, peer: &DeviceId) -> Result<bool, String> {
        PullHandler::is_peer_trusted(self, peer)
    }

    fn is_coverage_primed(&self) -> Result<bool, String> {
        PullHandler::is_coverage_primed(self)
    }
}

fn signed_pull_bytes(peer: &DeviceIdentity) -> Vec<u8> {
    let now = unix_ms();
    let request = PullRequest {
        version: PULL_VERSION,
        coverage: BTreeMap::new(),
        relay_epoch: encode_hex(&[0u8; 32]),
        relay_after: 0,
        resume: None,
        limit: PULL_PAGE_LIMIT_MAX,
        audit: false,
        store: None,
        issued_at_ms: now as i64,
    };
    sign_pull_request(&request, peer, Hlc(now << 16)).unwrap()
}

#[tokio::test]
async fn coverage_priming_precedes_peer_trust_gate_across_http_and_socket_auth() {
    let peer = DeviceIdentity::generate();
    let stranger = DeviceIdentity::generate();

    // Before coverage and device_vouches finish hydrating at restart, a known peer
    // receives retryable 503 (Warming) instead of 403 not a trusted device.
    let unprimed = PrimingGateFixture::new(false, false, &[&peer]);
    let (status, msg) =
        authenticate_pull_request(&unprimed, &signed_pull_bytes(&peer)).unwrap_err();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(msg, "Origin coverage is still priming");

    // Unknown devices with no stored key still fail signature lookup with 401.
    let (stranger_status, _) =
        authenticate_pull_request(&unprimed, &signed_pull_bytes(&stranger)).unwrap_err();
    assert_eq!(stranger_status, StatusCode::UNAUTHORIZED);

    let server_key = unprimed.identity.public_key_sec1();
    let server_id = unprimed.identity.device_id();
    let client_devices = unprimed.devices.clone();
    client_devices
        .lock()
        .unwrap()
        .insert_key(*unprimed.identity.verifying_key());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, pull_router(unprimed)).await.unwrap();
    });

    let client_clock = NodeClock::new(&peer.device_id());
    let client_log = Mutex::new(OpLog::new());
    let client_store = Mutex::new(KvStore::new());
    let client_coverage = Mutex::new(CoverageVector::new());
    let client_cursors = Mutex::new(BTreeMap::new());
    let socket = OpLogPullSocket {
        identity: &peer,
        clock: &client_clock,
        registry: &client_devices,
        log: &client_log,
        store: &client_store,
        coverage: &client_coverage,
        cursors: &client_cursors,
    };

    let outcome = drain_pull_pages(
        &socket,
        &HttpPullSource::new(format!("http://{addr}")),
        &server_id,
        &server_key,
        &mut None,
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(outcome, PullOutcome::Warming);

    // Once coverage is primed, an untrusted peer still gets 403 Forbidden.
    let primed_untrusted = PrimingGateFixture::new(true, false, &[&peer]);
    let (forbid_status, forbid_msg) =
        authenticate_pull_request(&primed_untrusted, &signed_pull_bytes(&peer)).unwrap_err();
    assert_eq!(forbid_status, StatusCode::FORBIDDEN);
    assert_eq!(forbid_msg, "Pull requester is not a trusted device");

    let server2_key = primed_untrusted.identity.public_key_sec1();
    let server2_id = primed_untrusted.identity.device_id();
    client_devices
        .lock()
        .unwrap()
        .insert_key(*primed_untrusted.identity.verifying_key());
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener2, pull_router(primed_untrusted))
            .await
            .unwrap();
    });

    let err = drain_pull_pages(
        &socket,
        &HttpPullSource::new(format!("http://{addr2}")),
        &server2_id,
        &server2_key,
        &mut None,
        false,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("403"),
        "expected 403 error, got: {err}"
    );
}
