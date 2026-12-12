//! Owner-route resolution, confidential transport enforcement, and signed HTTP transport helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::{DeviceId, DeviceIdentity, ENVELOPE_VERSION, OpBody, SignedOp, StoreId};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::verify_route_authority;
use crate::mesh_sync::host::MeshPoolHost;
use crate::mesh_sync::thread_control::{
    MAX_ENVELOPE_BYTES, OwnerRoute, ThreadControlHost, ThreadControlState,
};
use crate::mesh_sync::{MeshContext, decode_sec1, seen_recently};
use crate::sqlite::SqliteError;

pub(in crate::mesh_sync::thread_control) fn resolve_owner_route(
    proxy_pool: &impl MeshPoolHost,
    mesh: &MeshContext,
    owner_device_id: &str,
) -> Result<OwnerRoute, SqliteError> {
    let vouched_keys = mesh
        .vouched_keys
        .lock()
        .map_err(|_| SqliteError::Other("database lock poisoned".into()))?
        .clone();
    let direct_peer = DeviceId::from_hex(owner_device_id).ok();
    let peer = if let Some(peer) = direct_peer {
        let key = vouched_keys.get(&peer).ok_or_else(|| {
            SqliteError::Other(format!(
                "Owning device {owner_device_id} is no longer authorized; message was not sent"
            ))
        })?;
        verify_route_authority(proxy_pool, mesh, peer, key)?;
        peer
    } else {
        let candidates = mesh
            .candidates
            .lock()
            .map_err(|_| SqliteError::Other("database lock poisoned".into()))?;
        let matches = candidates
            .iter()
            .filter(|candidate| {
                candidate.account_authenticated
                    && !candidate.is_self
                    && candidate.device_id == owner_device_id
                    && candidate.last_seen_at.as_deref().is_some_and(seen_recently)
            })
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(SqliteError::Other(format!(
                "Owning device {owner_device_id} does not have a unique current authenticated route; message was not sent"
            )));
        }
        let key = decode_sec1(matches[0].mesh_public_key_hex.as_deref().ok_or_else(|| {
            SqliteError::Other(format!(
                "Owning device {owner_device_id} has no current mesh key; message was not sent"
            ))
        })?)
        .ok_or_else(|| {
            SqliteError::Other(format!(
                "Owning device {owner_device_id} has an invalid mesh key; message was not sent"
            ))
        })?;
        let peer = DeviceIdentity::device_id_from_sec1(&key).map_err(|error| {
            SqliteError::Other(format!(
                "Owning device {owner_device_id} has an invalid mesh identity ({error}); message was not sent"
            ))
        })?;
        if vouched_keys.get(&peer) != Some(&key) {
            return Err(SqliteError::Other(format!(
                "Owning device {owner_device_id} is no longer vouched by the current network; message was not sent"
            )));
        }
        drop(candidates);
        verify_route_authority(proxy_pool, mesh, peer, &key).map_err(|error| {
            if matches!(error, SqliteError::Other(_)) {
                SqliteError::Other(format!(
                    "Owning device {owner_device_id} is not an authenticated network peer; message was not sent: {error}"
                ))
            } else {
                error
            }
        })?;
        peer
    };
    if peer == mesh.identity.device_id() {
        return Err(SqliteError::Other(
            "External thread ownership changed while routing the send".to_string(),
        ));
    }
    let public_key = vouched_keys.get(&peer).copied().ok_or_else(|| {
        SqliteError::Other(format!(
            "Owning device {owner_device_id} is no longer authorized; message was not sent"
        ))
    })?;
    let link = mesh
        .links
        .lock()
        .map_err(|_| SqliteError::Other("database lock poisoned".into()))?
        .get(&peer)
        .cloned()
        .filter(|link| link.registered)
        .ok_or_else(|| {
            SqliteError::Other(format!(
                "Owning device {owner_device_id} is offline; message was not sent"
            ))
        })?;
    validate_route_confidentiality(&link.base_url)?;
    Ok(OwnerRoute {
        peer,
        public_key,
        base_url: link.base_url,
    })
}

fn validate_route_confidentiality(base_url: &str) -> Result<(), SqliteError> {
    let url = reqwest::Url::parse(base_url)
        .map_err(|error| SqliteError::Other(format!("Owning-device route is invalid: {error}")))?;
    if url.scheme() == "https" {
        return Ok(());
    }
    let allowed_http = url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            if host.eq_ignore_ascii_case("localhost") {
                return true;
            }
            host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
                std::net::IpAddr::V4(ip) => {
                    ip.is_loopback()
                        || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
                }
                std::net::IpAddr::V6(ip) => {
                    ip.is_loopback() || {
                        let segments = ip.segments();
                        segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
                    }
                }
            })
        });
    if allowed_http {
        Ok(())
    } else {
        Err(SqliteError::Other(
            "Owning-device route is not encrypted; message was not sent over the local network"
                .to_string(),
        ))
    }
}

/// Sign one payload into a mesh envelope, returning its id and bytes. Shared
/// with the peer data-browse route, which speaks the same signed request /
/// signed response shape over the same admitted identities.
pub fn seal_payload<T: Serialize>(
    store_id: &str,
    payload: &T,
    identity: &crate::device_identity::DeviceIdentityHandle,
    mesh: &MeshContext,
) -> Result<(String, Vec<u8>), SqliteError> {
    let payload = serde_json::to_vec(payload)
        .map_err(|error| SqliteError::Other(format!("Encode thread-control payload: {error}")))?;
    let op = SignedOp::seal(
        OpBody {
            v: ENVELOPE_VERSION,
            hlc: mesh.clock.now(),
            device: identity.device_id(),
            store: StoreId::new(store_id).map_err(|error| SqliteError::Other(error.to_string()))?,
            payload,
        },
        identity.identity(),
    )
    .map_err(|error| SqliteError::Other(format!("Sign thread-control payload: {error}")))?;
    let id = op.id.to_hex();
    let bytes = op
        .to_bytes()
        .map_err(|error| SqliteError::Other(format!("Encode thread-control envelope: {error}")))?;
    Ok((id, bytes))
}

fn seal_server_payload<P: MeshPoolHost, H: ThreadControlHost<P>, T: Serialize>(
    store_id: &str,
    payload: &T,
    state: &ThreadControlState<P, H>,
) -> Result<Vec<u8>, SqliteError> {
    let payload = serde_json::to_vec(payload)
        .map_err(|error| SqliteError::Other(format!("Encode thread-control response: {error}")))?;
    let op = SignedOp::seal(
        OpBody {
            v: ENVELOPE_VERSION,
            hlc: state.mesh.clock.now(),
            device: state.identity.device_id(),
            store: StoreId::new(store_id).map_err(|error| SqliteError::Other(error.to_string()))?,
            payload,
        },
        &state.identity,
    )
    .map_err(|error| SqliteError::Other(format!("Sign thread-control response: {error}")))?;
    op.to_bytes()
        .map_err(|error| SqliteError::Other(format!("Encode thread-control response: {error}")))
}

pub(in crate::mesh_sync::thread_control) fn decode_payload<T: DeserializeOwned>(
    op: &SignedOp,
) -> Result<T, String> {
    serde_json::from_slice(&op.body.payload)
        .map_err(|error| format!("Invalid thread-control payload: {error}"))
}

pub(in crate::mesh_sync::thread_control) async fn post_envelope(
    client: &reqwest::Client,
    url: &str,
    envelope: Vec<u8>,
) -> Result<Vec<u8>, SqliteError> {
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(SqliteError::Other(
            "Thread-control request exceeded the control limit".to_string(),
        ));
    }
    let response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .header(reqwest::header::ACCEPT, "application/octet-stream")
        .body(envelope)
        .send()
        .await
        .map_err(|error| SqliteError::Other(format!("Contact owning device: {error}")))?;
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_ENVELOPE_BYTES as u64)
    {
        return Err(SqliteError::Other(
            "Owning-device response exceeded the control limit".to_string(),
        ));
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|error| SqliteError::Other(format!("Read owning-device response: {error}")))?;
        if bytes.len().saturating_add(chunk.len()) > MAX_ENVELOPE_BYTES {
            return Err(SqliteError::Other(
                "Owning-device response exceeded the control limit".to_string(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let detail = String::from_utf8_lossy(&bytes);
        return Err(SqliteError::Other(format!(
            "Owning device rejected the send (HTTP {status}): {}",
            detail.trim()
        )));
    }
    Ok(bytes)
}

pub(in crate::mesh_sync::thread_control) fn signed_response<
    P: MeshPoolHost,
    H: ThreadControlHost<P>,
    T: Serialize,
>(
    state: &ThreadControlState<P, H>,
    store_id: &str,
    payload: &T,
) -> Response {
    match seal_server_payload(store_id, payload, state) {
        Ok(bytes) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Err(error) => plain_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

pub(in crate::mesh_sync::thread_control) fn plain_error(
    status: StatusCode,
    error: impl Into<String>,
) -> Response {
    (status, error.into()).into_response()
}

pub(in crate::mesh_sync::thread_control) fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

pub(in crate::mesh_sync::thread_control) fn random_nonce() -> Result<String, String> {
    let mut nonce = [0_u8; 32];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "Secure thread-control randomness is unavailable".to_string())?;
    Ok(hex::encode(nonce))
}

pub(in crate::mesh_sync::thread_control) fn outcome_unknown(
    error: impl std::fmt::Display,
) -> SqliteError {
    SqliteError::Other(format!(
        "The owning device may have received the message, but Proxy could not verify its signed result. Retrying with the same client_message_id is safe: {error}"
    ))
}
