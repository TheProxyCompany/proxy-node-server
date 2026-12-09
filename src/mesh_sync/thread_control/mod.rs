//! Authenticated, owner-routed control for live external threads.
//!
//! Transcript rows replicate through the mesh, but a harness process can only
//! be controlled on the device that owns its source endpoint. These routes ride
//! beside the mesh pull routes and use the same admitted device identities.
//! A one-time challenge binds each command to the current endpoint generation.
//! Durable, replicated client-message receipts make a repeated command return
//! the first outcome instead of invoking the harness twice.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{DeviceId, DeviceIdentity};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::post;
use tokio::sync::Semaphore;

use crate::mesh_sync::host::MeshPoolHost;
use crate::sqlite::SqliteError;
use crate::thread_sources::{
    ExternalThreadAttachmentRef, ThreadSourceSendResult, thread_source_message_sha256,
};
#[async_trait::async_trait]
#[allow(clippy::too_many_arguments)]
pub trait ThreadControlHost<P: MeshPoolHost>: Send + Sync + 'static {
    fn device_id(&self) -> &str;

    fn current_source_binding(
        &self,
        db: &P::Db,
        conversation_id: &str,
        source_endpoint_id: &str,
        source_provider: &str,
        source_id: &str,
    ) -> Result<String, String>;

    async fn send_message_local(
        &self,
        conversation_id: String,
        source_endpoint_id: String,
        source_provider: String,
        source_id: String,
        binding_token: String,
        client_message_id: String,
        content: String,
        attachments: Vec<ExternalThreadAttachmentRef>,
    ) -> Result<ThreadSourceSendResult, String>;
}

use crate::mesh_sync::MeshContext;

pub use crate::thread_sources::{
    CHALLENGE_GRANT_STORE_ID, CHALLENGE_PATH, CHALLENGE_REQUEST_STORE_ID, CHALLENGE_TTL,
    CONTROL_VERSION, ChallengeGrant, ChallengeRequest, MAX_ACTIVE_SENDS, MAX_ACTIVE_SENDS_PER_PEER,
    MAX_ENVELOPE_BYTES, MAX_PENDING_CHALLENGES, MAX_PENDING_CHALLENGES_PER_PEER,
    REQUEST_CLOCK_SKEW, SEND_COMMAND_STORE_ID, SEND_PATH, SEND_RESULT_STORE_ID, SendTextCommand,
    SendTextResponse,
};

#[derive(Clone)]
pub(crate) struct ThreadControlState<P: MeshPoolHost, H: ThreadControlHost<P>> {
    pub(crate) identity: Arc<DeviceIdentity>,
    pub(crate) proxy_pool: Arc<P>,
    pub(crate) mesh: Arc<MeshContext>,
    pub(crate) thread_sources: Arc<H>,
    pub(super) challenges: Arc<Mutex<HashMap<String, PendingChallenge>>>,
    pub(super) send_gate: Arc<Semaphore>,
    active_sends: Arc<Mutex<HashMap<DeviceId, usize>>>,
}

#[derive(Clone)]
pub(super) struct PendingChallenge {
    pub(super) requester: DeviceId,
    pub(super) target_device_id: String,
    pub(super) target_mesh_device_id: String,
    pub(super) source_endpoint_id: String,
    pub(super) source_provider: String,
    pub(super) source_id: String,
    pub(super) conversation_id: String,
    pub(super) client_message_id: String,
    pub(super) content_sha256: String,
    pub(super) binding_token: String,
    pub(super) nonce: String,
    pub(super) expires_at_ms: i64,
    pub(super) retain_until_ms: i64,
    pub(super) consumed: bool,
}

pub(in crate::mesh_sync::thread_control) struct OwnerRoute {
    pub(in crate::mesh_sync::thread_control) peer: DeviceId,
    pub(in crate::mesh_sync::thread_control) public_key: [u8; 33],
    pub(in crate::mesh_sync::thread_control) base_url: String,
}

pub(super) struct PeerSendPermit {
    peer: DeviceId,
    active_sends: Arc<Mutex<HashMap<DeviceId, usize>>>,
}

impl PeerSendPermit {
    pub(super) fn acquire<P: MeshPoolHost, H: ThreadControlHost<P>>(
        state: &ThreadControlState<P, H>,
        peer: DeviceId,
    ) -> Result<Self, String> {
        let mut active_sends = state
            .active_sends
            .lock()
            .map_err(|_| "Thread-control send capacity is unavailable".to_string())?;
        let active = active_sends.entry(peer).or_default();
        if *active >= MAX_ACTIVE_SENDS_PER_PEER {
            return Err("Thread-control requester send capacity reached".to_string());
        }
        *active += 1;
        Ok(Self {
            peer,
            active_sends: Arc::clone(&state.active_sends),
        })
    }
}

impl Drop for PeerSendPermit {
    fn drop(&mut self) {
        let Ok(mut active_sends) = self.active_sends.lock() else {
            return;
        };
        let Some(active) = active_sends.get_mut(&self.peer) else {
            return;
        };
        *active = active.saturating_sub(1);
        if *active == 0 {
            active_sends.remove(&self.peer);
        }
    }
}

pub fn router<P: MeshPoolHost, H: ThreadControlHost<P>>(
    identity: Arc<DeviceIdentity>,
    proxy_pool: Arc<P>,
    thread_sources: Arc<H>,
) -> Router {
    let Some(mesh) = proxy_pool.mesh_context() else {
        return Router::new();
    };
    let state = Arc::new(ThreadControlState {
        identity,
        proxy_pool,
        mesh,
        thread_sources,
        challenges: Arc::new(Mutex::new(HashMap::new())),
        send_gate: Arc::new(Semaphore::new(MAX_ACTIVE_SENDS)),
        active_sends: Arc::new(Mutex::new(HashMap::new())),
    });
    Router::new()
        .route(CHALLENGE_PATH, post(issue_challenge))
        .route(SEND_PATH, post(send_text))
        .layer(DefaultBodyLimit::max(MAX_ENVELOPE_BYTES))
        .with_state(state)
}

#[allow(clippy::too_many_arguments)]
pub async fn route_send<P: MeshPoolHost>(
    proxy_pool: &Arc<P>,
    owner_device_id: &str,
    source_endpoint_id: &str,
    source_provider: &str,
    source_id: &str,
    conversation_id: String,
    content: String,
    attachments: Vec<ExternalThreadAttachmentRef>,
    client_message_id: String,
) -> Result<ThreadSourceSendResult, SqliteError> {
    let mesh = proxy_pool
        .mesh_context()
        .ok_or(SqliteError::Other("database unavailable".into()))?;
    let route = resolve_owner_route(&**proxy_pool, &mesh, owner_device_id)?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| SqliteError::Other(format!("Build owner-route HTTP client: {error}")))?;
    let requester = mesh.identity.device_id();
    let content_sha256 = thread_source_message_sha256(&content, &attachments);

    let challenge_request = ChallengeRequest {
        version: CONTROL_VERSION,
        request_nonce: random_nonce().map_err(SqliteError::Other)?,
        requester_device_id: requester.to_hex(),
        target_device_id: owner_device_id.to_string(),
        target_mesh_device_id: route.peer.to_hex(),
        source_endpoint_id: source_endpoint_id.to_string(),
        source_provider: source_provider.to_string(),
        source_id: source_id.to_string(),
        conversation_id: conversation_id.clone(),
        client_message_id: client_message_id.clone(),
        content_sha256: content_sha256.clone(),
        issued_at_ms: unix_ms(),
    };
    let (challenge_request_id, challenge_envelope) = seal_payload(
        CHALLENGE_REQUEST_STORE_ID,
        &challenge_request,
        &mesh.identity,
        &mesh,
    )?;
    let challenge_bytes = post_envelope(
        &client,
        &format!("{}{}", route.base_url.trim_end_matches('/'), CHALLENGE_PATH),
        challenge_envelope,
    )
    .await?;
    let challenge: ChallengeGrant = verify_response(
        &challenge_bytes,
        CHALLENGE_GRANT_STORE_ID,
        route.peer,
        &route.public_key,
        &**proxy_pool,
        &mesh,
    )?;
    if challenge.version != CONTROL_VERSION
        || challenge.challenge_request_id != challenge_request_id
        || challenge.requester_device_id != requester.to_hex()
        || challenge.target_device_id != owner_device_id
        || challenge.target_mesh_device_id != route.peer.to_hex()
        || challenge.source_endpoint_id != source_endpoint_id
        || challenge.source_provider != source_provider
        || challenge.source_id != source_id
        || challenge.conversation_id != conversation_id
        || challenge.client_message_id != client_message_id
        || challenge.content_sha256 != content_sha256
        || challenge.binding_token.is_empty()
        || challenge.expires_at_ms <= unix_ms()
    {
        return Err(SqliteError::Other(
            "Owning device returned an invalid thread-control challenge".to_string(),
        ));
    }

    let command = SendTextCommand {
        version: CONTROL_VERSION,
        challenge_request_id: challenge.challenge_request_id.clone(),
        requester_device_id: requester.to_hex(),
        target_device_id: owner_device_id.to_string(),
        target_mesh_device_id: route.peer.to_hex(),
        source_endpoint_id: source_endpoint_id.to_string(),
        source_provider: source_provider.to_string(),
        source_id: source_id.to_string(),
        binding_token: challenge.binding_token.clone(),
        nonce: challenge.nonce,
        conversation_id,
        client_message_id: client_message_id.clone(),
        content_sha256,
        attachments,
        content,
    };
    let (command_id, command_envelope) =
        seal_payload(SEND_COMMAND_STORE_ID, &command, &mesh.identity, &mesh)?;
    let response_bytes = post_envelope(
        &client,
        &format!("{}{}", route.base_url.trim_end_matches('/'), SEND_PATH),
        command_envelope,
    )
    .await
    .map_err(|error| {
        SqliteError::Other(format!(
            "The owning device may have received the message, but its signed result was lost. Retrying with the same client_message_id is safe: {error}"
        ))
    })?;
    let response: SendTextResponse = verify_response(
        &response_bytes,
        SEND_RESULT_STORE_ID,
        route.peer,
        &route.public_key,
        &**proxy_pool,
        &mesh,
    )
    .map_err(outcome_unknown)?;
    if response.version != CONTROL_VERSION
        || response.challenge_request_id != challenge_request_id
        || response.command_id != command_id
        || response.requester_device_id != requester.to_hex()
        || response.target_device_id != owner_device_id
        || response.target_mesh_device_id != route.peer.to_hex()
        || response.challenge_nonce != command.nonce
        || response.client_message_id != client_message_id
        || response.binding_token != command.binding_token
    {
        return Err(outcome_unknown(
            "Owning device returned a mismatched thread-control response",
        ));
    }
    if let Some(error) = response.error {
        return Err(SqliteError::Other(error));
    }
    let mut result = response
        .result
        .ok_or_else(|| outcome_unknown("Owning device returned no thread-control result"))?;
    if result.client_message_id.as_deref() != Some(client_message_id.as_str()) {
        return Err(outcome_unknown(
            "Owning device returned a result for a different client message",
        ));
    }
    result.routed = true;
    result.owner_device_id = Some(owner_device_id.to_string());
    Ok(result)
}

pub mod auth;
mod handlers;

use auth::{outcome_unknown, post_envelope, random_nonce, resolve_owner_route, unix_ms};
pub use auth::{seal_payload, verify_peer_envelope, verify_response};
use handlers::{issue_challenge, send_text};
