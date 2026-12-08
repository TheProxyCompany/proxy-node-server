//! Cryptographic envelope verification and current-network peer authority checks.

mod transport;

use crate::{DeviceId, DeviceIdentity, DeviceRegistry, SignedOp, SqliteError, ports};
use serde::de::DeserializeOwned;
use std::path::Path;

use super::{ThreadControlHost, ThreadControlState};
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::mesh_sync::{MeshContext, decode_sec1, seen_recently};
use crate::scope::SCOPE_FULL;

pub use transport::seal_payload;
pub(in crate::mesh_sync::thread_control) use transport::{
    decode_payload, outcome_unknown, plain_error, post_envelope, random_nonce, resolve_owner_route,
    signed_response, unix_ms,
};

pub(in crate::mesh_sync::thread_control) fn verify_request<
    P: MeshPoolHost,
    H: ThreadControlHost<P>,
>(
    state: &ThreadControlState<P, H>,
    bytes: &[u8],
    expected_store_id: &str,
) -> Result<SignedOp, String> {
    let op = SignedOp::from_bytes(bytes)
        .map_err(|error| format!("Invalid signed thread-control envelope: {error}"))?;
    if op.body.store.as_str() != expected_store_id {
        return Err("Invalid thread-control signature domain".to_string());
    }
    // Reject unauthenticated traffic before checking out one of proxy.db's
    // four pooled connections. The exact current vouch is a cheap in-memory
    // verification key; trust, scope, and current-network checks follow only
    // after the signature proves who sent the envelope.
    let vouched_key = state
        .mesh
        .vouched_keys
        .lock()
        .map_err(|_| "Mesh authority is unavailable".to_string())?
        .get(&op.body.device)
        .copied()
        .ok_or_else(|| "Thread-control requester is not a current network peer".to_string())?;
    verify_signed_op(&op, op.body.device, &vouched_key)?;
    verify_current_peer_authority_with_key(state, op.body.device, &vouched_key)?;
    Ok(op)
}

/// [`verify_request`] without the thread-control state: parse a peer envelope,
/// prove the signature against the sender's current vouch, and confirm the
/// sender is still a trusted, full-scope, currently-networked peer. Used by the
/// peer data-browse route, which admits exactly the same devices.
pub fn verify_peer_envelope(
    proxy_pool: &impl MeshPoolHost,
    mesh: &MeshContext,
    bytes: &[u8],
    expected_store_id: &str,
) -> Result<SignedOp, String> {
    let op =
        SignedOp::from_bytes(bytes).map_err(|error| format!("Invalid signed envelope: {error}"))?;
    if op.body.store.as_str() != expected_store_id {
        return Err("Invalid signature domain".to_string());
    }
    let vouched_key = mesh
        .vouched_keys
        .lock()
        .map_err(|_| "Mesh authority is unavailable".to_string())?
        .get(&op.body.device)
        .copied()
        .ok_or_else(|| "Requester is not a current network peer".to_string())?;
    verify_signed_op(&op, op.body.device, &vouched_key)?;
    verify_route_authority(proxy_pool, mesh, op.body.device, &vouched_key)
        .map_err(|error| error.to_string())?;
    Ok(op)
}

pub(in crate::mesh_sync::thread_control) fn verify_current_peer_authority<
    P: MeshPoolHost,
    H: ThreadControlHost<P>,
>(
    state: &ThreadControlState<P, H>,
    peer: DeviceId,
) -> Result<(), String> {
    let vouched_key = state
        .mesh
        .vouched_keys
        .lock()
        .map_err(|_| "Mesh authority is unavailable".to_string())?
        .get(&peer)
        .copied()
        .ok_or_else(|| "Thread-control requester is not a current network peer".to_string())?;
    verify_current_peer_authority_with_key(state, peer, &vouched_key)
}

fn verify_current_peer_authority_with_key<P: MeshPoolHost, H: ThreadControlHost<P>>(
    state: &ThreadControlState<P, H>,
    peer: DeviceId,
    expected_key: &[u8; 33],
) -> Result<(), String> {
    let current_vouch = state
        .mesh
        .vouched_keys
        .lock()
        .map_err(|_| "Mesh authority is unavailable".to_string())?
        .get(&peer)
        .copied();
    if current_vouch != Some(*expected_key) {
        return Err("Thread-control requester is no longer a current network peer".to_string());
    }
    let db = state
        .proxy_pool
        .get()
        .map_err(|error| format!("Device registry unavailable: {error}"))?;
    if !db
        .device_key_is_trusted(&peer.to_hex())
        .map_err(|error| error.to_string())?
    {
        return Err("Thread-control requester is no longer trusted".to_string());
    }
    if db
        .mesh_scope_text(&peer.to_hex())
        .map_err(|error| error.to_string())?
        .as_deref()
        != Some(SCOPE_FULL)
    {
        return Err("Restricted peers cannot control external threads".to_string());
    }
    let stored_key = db
        .verifying_key_for(&peer.to_hex())
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Thread-control requester key is missing".to_string())?;
    if stored_key.as_slice() != expected_key {
        return Err("Thread-control requester key no longer matches its vouch".to_string());
    }
    current_network_authority(state.mesh.as_ref(), db.data_dir(), peer, expected_key)
}

pub fn verify_response<T: DeserializeOwned>(
    bytes: &[u8],
    expected_store_id: &str,
    expected_peer: DeviceId,
    expected_key: &[u8; 33],
    proxy_pool: &impl MeshPoolHost,
    mesh: &MeshContext,
) -> Result<T, SqliteError> {
    let op = SignedOp::from_bytes(bytes)
        .map_err(|error| SqliteError::Other(format!("Invalid owner response envelope: {error}")))?;
    if op.body.store.as_str() != expected_store_id {
        return Err(SqliteError::Other(
            "Owning device used an invalid response signature domain".to_string(),
        ));
    }
    verify_signed_op(&op, expected_peer, expected_key).map_err(SqliteError::Other)?;
    verify_route_authority(proxy_pool, mesh, expected_peer, expected_key)?;
    serde_json::from_slice(&op.body.payload)
        .map_err(|error| SqliteError::Other(format!("Decode owner response: {error}")))
}

fn current_network_authority(
    mesh: &MeshContext,
    data_dir: &Path,
    peer: DeviceId,
    expected_key: &[u8; 33],
) -> Result<(), String> {
    let candidates = mesh
        .candidates
        .lock()
        .map_err(|_| "Mesh authority is unavailable".to_string())?;
    let account_matches = candidates
        .iter()
        .filter(|candidate| {
            candidate.account_authenticated
                && !candidate.is_self
                && candidate.last_seen_at.as_deref().is_some_and(seen_recently)
                && candidate
                    .mesh_public_key_hex
                    .as_deref()
                    .and_then(decode_sec1)
                    .is_some_and(|key| {
                        key == *expected_key
                            && DeviceIdentity::device_id_from_sec1(&key).ok() == Some(peer)
                    })
        })
        .count();
    drop(candidates);
    let sibling_matches = ports::live_siblings(data_dir)
        .into_iter()
        .filter(|(_, sibling)| {
            decode_sec1(&sibling.mesh_public_key).is_some_and(|key| {
                key == *expected_key && DeviceIdentity::device_id_from_sec1(&key).ok() == Some(peer)
            })
        })
        .count();
    if account_matches > 1 || sibling_matches > 1 {
        return Err("Thread-control peer authority is ambiguous".to_string());
    }
    if account_matches == 0 && sibling_matches == 0 {
        return Err("Thread-control peer is absent from current network authority".to_string());
    }
    Ok(())
}

fn verify_route_authority(
    proxy_pool: &impl MeshPoolHost,
    mesh: &MeshContext,
    peer: DeviceId,
    expected_key: &[u8; 33],
) -> Result<(), SqliteError> {
    let current_vouch = mesh
        .vouched_keys
        .lock()
        .map_err(|_| SqliteError::Other("database lock poisoned".into()))?
        .get(&peer)
        .copied();
    if current_vouch != Some(*expected_key) {
        return Err(SqliteError::Other(
            "Owning device left the current network during the send".to_string(),
        ));
    }
    let db = proxy_pool.get()?;
    if !db.device_key_is_trusted(&peer.to_hex())?
        || db.mesh_scope_text(&peer.to_hex())?.as_deref() != Some(SCOPE_FULL)
        || db.verifying_key_for(&peer.to_hex())?.as_deref() != Some(expected_key.as_slice())
    {
        return Err(SqliteError::Other(
            "Owning device is no longer authorized for thread control".to_string(),
        ));
    }
    current_network_authority(mesh, db.data_dir(), peer, expected_key).map_err(SqliteError::Other)
}

fn verify_signed_op(
    op: &SignedOp,
    expected_peer: DeviceId,
    public_key: &[u8; 33],
) -> Result<(), String> {
    let mut registry = DeviceRegistry::new();
    let derived = registry
        .insert_sec1(public_key)
        .map_err(|error| format!("Invalid thread-control public key: {error}"))?;
    if derived != expected_peer || op.body.device != expected_peer {
        return Err("Thread-control signer does not match the expected device".to_string());
    }
    let verifying_key = registry
        .key_for(&derived)
        .ok_or_else(|| "Thread-control verifying key is unavailable".to_string())?;
    op.verify(verifying_key)
        .map_err(|error| format!("Invalid thread-control signature: {error}"))
}
