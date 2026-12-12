//! Cross-platform `.proxy.ing` node inference adapter seam and P-256 signed
//! device-to-device `/devices/<id>/inference/v1/*` request headers.
//!
//! Hardware and cloud runtimes (Apple Silicon Orchard, Linux NVIDIA CUDA, and
//! Cloud/OAuth subscription gateways such as Codex & Claude) implement
//! [`NodeInferenceAdapter`] without forcing `proxy-node-server` to link platform
//! GPU frameworks directly.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::identity::DeviceIdentity;
use crate::net::gate::canonical_payload;

pub const HEADER_DEVICE_ID: &str = "x-proxy-device-id";
pub const HEADER_DEVICE_TIMESTAMP: &str = "x-proxy-device-timestamp";
pub const HEADER_DEVICE_AUTH_VERSION: &str = "x-proxy-device-auth-version";
pub const HEADER_DEVICE_BODY_SHA256: &str = "x-proxy-device-body-sha256";
pub const HEADER_DEVICE_SIGNATURE: &str = "x-proxy-device-signature";

/// Capabilities advertised by a pluggable node inference adapter (Orchard Metal,
/// NVIDIA CUDA, or Cloud/OAuth subscription proxy).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InferenceAdapterDescriptor {
    pub adapter_id: String,
    pub hardware_family: String,
    pub supports_responses_v1: bool,
    pub supports_messages_v1: bool,
    pub supports_embeddings_v1: bool,
}

/// Cross-platform trait implemented by local or subscription inference engines
/// attached to a `proxy-node-server` node.
#[async_trait]
pub trait NodeInferenceAdapter: Send + Sync {
    fn descriptor(&self) -> InferenceAdapterDescriptor;
    async fn list_models(&self) -> Result<Vec<Value>, String>;
    async fn invoke_json(&self, route: &str, payload: Bytes) -> Result<Bytes, String>;
}

/// Signed `.proxy.ing` peer inference headers matching `_shared/device-auth.ts` v2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDeviceInferenceHeaders {
    pub path: String,
    pub device_id: String,
    pub timestamp: String,
    pub auth_version: &'static str,
    pub body_sha256: String,
    pub signature: String,
}

pub fn device_inference_path(target_registry_id: &str) -> String {
    format!("/devices/{target_registry_id}/inference/v1/responses")
}

pub fn device_inference_subpath(target_registry_id: &str, suffix: &str) -> String {
    let clean = suffix.trim_start_matches('/');
    format!("/devices/{target_registry_id}/inference/{clean}")
}

/// Build the P-256/SHA-256 v2 body-bound headers for a peer inference POST to
/// `https://<username>.proxy.ing/devices/<target_registry_id>/inference/...`.
pub fn sign_device_inference_post(
    identity: &DeviceIdentity,
    username: &str,
    local_registry_id: &str,
    target_registry_id: &str,
    body: &[u8],
) -> SignedDeviceInferenceHeaders {
    let path = device_inference_path(target_registry_id);
    sign_device_request_for_path(identity, username, local_registry_id, "POST", &path, body)
}

pub fn sign_device_request_for_path(
    identity: &DeviceIdentity,
    username: &str,
    local_registry_id: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> SignedDeviceInferenceHeaders {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
        .to_string();
    let body_sha256 = URL_SAFE_NO_PAD.encode(Sha256::digest(body));
    let canonical = canonical_payload(username, method, path, &timestamp, &body_sha256);
    let sig_bytes = identity.sign(canonical.as_bytes());
    SignedDeviceInferenceHeaders {
        path: path.to_string(),
        device_id: local_registry_id.to_string(),
        timestamp,
        auth_version: "2",
        body_sha256,
        signature: URL_SAFE_NO_PAD.encode(sig_bytes.to_bytes()),
    }
}
