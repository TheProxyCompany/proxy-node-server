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

use crate::{DeviceId, DeviceIdentity, SignedOp};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use tokio::sync::Semaphore;

use crate::mesh_sync::host::MeshPoolHost;
use crate::sqlite::SqliteError;
use crate::thread_sources::{ThreadSourceSendResult, thread_source_content_sha256};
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

    async fn send_text_local(
        &self,
        conversation_id: String,
        source_endpoint_id: String,
        source_provider: String,
        source_id: String,
        binding_token: String,
        client_message_id: String,
        content: String,
    ) -> Result<ThreadSourceSendResult, String>;
}

use crate::mesh_sync::{MeshContext, decode_sec1, seen_recently};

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
    challenges: Arc<Mutex<HashMap<String, PendingChallenge>>>,
    send_gate: Arc<Semaphore>,
    active_sends: Arc<Mutex<HashMap<DeviceId, usize>>>,
}

#[derive(Clone)]
struct PendingChallenge {
    requester: DeviceId,
    target_device_id: String,
    target_mesh_device_id: String,
    source_endpoint_id: String,
    source_provider: String,
    source_id: String,
    conversation_id: String,
    client_message_id: String,
    content_sha256: String,
    binding_token: String,
    nonce: String,
    expires_at_ms: i64,
    retain_until_ms: i64,
    consumed: bool,
}

struct OwnerRoute {
    peer: DeviceId,
    public_key: [u8; 33],
    base_url: String,
}

struct PeerSendPermit {
    peer: DeviceId,
    active_sends: Arc<Mutex<HashMap<DeviceId, usize>>>,
}

impl PeerSendPermit {
    fn acquire<P: MeshPoolHost, H: ThreadControlHost<P>>(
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
    let content_sha256 = thread_source_content_sha256(&content);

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

async fn issue_challenge<P: MeshPoolHost, H: ThreadControlHost<P>>(
    State(state): State<Arc<ThreadControlState<P, H>>>,
    body: Bytes,
) -> Response {
    let op = match verify_request(&state, &body, CHALLENGE_REQUEST_STORE_ID) {
        Ok(op) => op,
        Err(error) => return plain_error(StatusCode::UNAUTHORIZED, error),
    };
    let request: ChallengeRequest = match decode_payload(&op) {
        Ok(request) => request,
        Err(error) => return plain_error(StatusCode::BAD_REQUEST, error),
    };
    let binding_token = match validate_challenge_request(&state, &op, &request) {
        Ok(binding_token) => binding_token,
        Err(error) => return plain_error(StatusCode::FORBIDDEN, error),
    };
    if let Err(error) = verify_current_peer_authority(&state, op.body.device) {
        return plain_error(StatusCode::FORBIDDEN, error);
    }

    let request_id = op.id.to_hex();
    let now = unix_ms();
    let grant = {
        let mut challenges = match state.challenges.lock() {
            Ok(challenges) => challenges,
            Err(_) => {
                return plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Thread-control challenge state is unavailable",
                );
            }
        };
        challenges.retain(|_, challenge| challenge.retain_until_ms > now);
        if let Some(existing) = challenges.get(&request_id) {
            if existing.consumed {
                return plain_error(
                    StatusCode::CONFLICT,
                    "Thread-control challenge was already consumed",
                );
            }
            if existing.expires_at_ms <= now {
                return plain_error(StatusCode::GONE, "Thread-control challenge expired");
            }
            if existing.binding_token != binding_token {
                return plain_error(
                    StatusCode::CONFLICT,
                    "Thread source binding changed during challenge replay",
                );
            }
            ChallengeGrant {
                version: CONTROL_VERSION,
                challenge_request_id: request_id.clone(),
                requester_device_id: existing.requester.to_hex(),
                target_device_id: existing.target_device_id.clone(),
                target_mesh_device_id: existing.target_mesh_device_id.clone(),
                source_endpoint_id: existing.source_endpoint_id.clone(),
                source_provider: existing.source_provider.clone(),
                source_id: existing.source_id.clone(),
                conversation_id: existing.conversation_id.clone(),
                client_message_id: existing.client_message_id.clone(),
                content_sha256: existing.content_sha256.clone(),
                binding_token: existing.binding_token.clone(),
                nonce: existing.nonce.clone(),
                expires_at_ms: existing.expires_at_ms,
            }
        } else {
            if challenges.len() >= MAX_PENDING_CHALLENGES {
                return plain_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Thread-control challenge capacity reached",
                );
            }
            let peer_pending = challenges
                .values()
                .filter(|challenge| challenge.requester == op.body.device)
                .count();
            if peer_pending >= MAX_PENDING_CHALLENGES_PER_PEER {
                return plain_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Thread-control requester challenge capacity reached",
                );
            }
            let nonce = match random_nonce() {
                Ok(nonce) => nonce,
                Err(error) => return plain_error(StatusCode::INTERNAL_SERVER_ERROR, error),
            };
            let grant = ChallengeGrant {
                version: CONTROL_VERSION,
                challenge_request_id: request_id.clone(),
                requester_device_id: op.body.device.to_hex(),
                target_device_id: request.target_device_id.clone(),
                target_mesh_device_id: request.target_mesh_device_id.clone(),
                source_endpoint_id: request.source_endpoint_id.clone(),
                source_provider: request.source_provider.clone(),
                source_id: request.source_id.clone(),
                conversation_id: request.conversation_id.clone(),
                client_message_id: request.client_message_id.clone(),
                content_sha256: request.content_sha256.clone(),
                binding_token,
                nonce,
                expires_at_ms: now + CHALLENGE_TTL.as_millis() as i64,
            };
            let retain_until_ms = grant.expires_at_ms.max(
                request
                    .issued_at_ms
                    .saturating_add(REQUEST_CLOCK_SKEW.as_millis() as i64)
                    .saturating_add(1),
            );
            challenges.insert(
                request_id,
                PendingChallenge {
                    requester: op.body.device,
                    target_device_id: grant.target_device_id.clone(),
                    target_mesh_device_id: grant.target_mesh_device_id.clone(),
                    source_endpoint_id: grant.source_endpoint_id.clone(),
                    source_provider: grant.source_provider.clone(),
                    source_id: grant.source_id.clone(),
                    conversation_id: grant.conversation_id.clone(),
                    client_message_id: grant.client_message_id.clone(),
                    content_sha256: grant.content_sha256.clone(),
                    binding_token: grant.binding_token.clone(),
                    nonce: grant.nonce.clone(),
                    expires_at_ms: grant.expires_at_ms,
                    retain_until_ms,
                    consumed: false,
                },
            );
            grant
        }
    };
    signed_response(&state, CHALLENGE_GRANT_STORE_ID, &grant)
}

async fn send_text<P: MeshPoolHost, H: ThreadControlHost<P>>(
    State(state): State<Arc<ThreadControlState<P, H>>>,
    body: Bytes,
) -> Response {
    let op = match verify_request(&state, &body, SEND_COMMAND_STORE_ID) {
        Ok(op) => op,
        Err(error) => return plain_error(StatusCode::UNAUTHORIZED, error),
    };
    let command: SendTextCommand = match decode_payload(&op) {
        Ok(command) => command,
        Err(error) => return plain_error(StatusCode::BAD_REQUEST, error),
    };
    let _global_permit = match Arc::clone(&state.send_gate).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return plain_error(
                StatusCode::TOO_MANY_REQUESTS,
                "Thread-control send capacity reached",
            );
        }
    };
    let _peer_permit = match PeerSendPermit::acquire(&state, op.body.device) {
        Ok(permit) => permit,
        Err(error) => return plain_error(StatusCode::TOO_MANY_REQUESTS, error),
    };
    if let Err(error) = consume_challenge(&state, &op, &command) {
        return plain_error(StatusCode::FORBIDDEN, error);
    }

    let result = state
        .thread_sources
        .send_text_local(
            command.conversation_id,
            command.source_endpoint_id,
            command.source_provider,
            command.source_id,
            command.binding_token.clone(),
            command.client_message_id.clone(),
            command.content,
        )
        .await;
    let response = SendTextResponse {
        version: CONTROL_VERSION,
        challenge_request_id: command.challenge_request_id,
        command_id: op.id.to_hex(),
        requester_device_id: op.body.device.to_hex(),
        target_device_id: command.target_device_id,
        target_mesh_device_id: command.target_mesh_device_id,
        challenge_nonce: command.nonce,
        client_message_id: command.client_message_id,
        binding_token: command.binding_token,
        result: result.as_ref().ok().cloned(),
        error: result.err().map(|error| error.to_string()),
    };
    signed_response(&state, SEND_RESULT_STORE_ID, &response)
}

fn validate_challenge_request<P: MeshPoolHost, H: ThreadControlHost<P>>(
    state: &ThreadControlState<P, H>,
    op: &SignedOp,
    request: &ChallengeRequest,
) -> Result<String, String> {
    if request.version != CONTROL_VERSION
        || request.request_nonce.trim().is_empty()
        || request.requester_device_id != op.body.device.to_hex()
        || request.source_endpoint_id.trim().is_empty()
        || request.source_provider.trim().is_empty()
        || request.source_id.trim().is_empty()
        || request.conversation_id.trim().is_empty()
        || request.client_message_id.trim().is_empty()
        || request.content_sha256.trim().is_empty()
    {
        return Err("Invalid thread-control challenge request".to_string());
    }
    validate_target(
        state,
        &request.target_device_id,
        &request.target_mesh_device_id,
    )?;
    let now = unix_ms();
    let delta = i128::from(now) - i128::from(request.issued_at_ms);
    if delta.unsigned_abs() > REQUEST_CLOCK_SKEW.as_millis() {
        return Err("Thread-control challenge request expired".to_string());
    }
    current_source_binding(
        state,
        &request.conversation_id,
        &request.source_endpoint_id,
        &request.source_provider,
        &request.source_id,
    )
}

fn consume_challenge<P: MeshPoolHost, H: ThreadControlHost<P>>(
    state: &ThreadControlState<P, H>,
    op: &SignedOp,
    command: &SendTextCommand,
) -> Result<(), String> {
    if command.version != CONTROL_VERSION
        || command.requester_device_id != op.body.device.to_hex()
        || command.conversation_id.trim().is_empty()
        || command.client_message_id.trim().is_empty()
        || command.content.trim().is_empty()
        || command.content_sha256 != thread_source_content_sha256(&command.content)
    {
        return Err("Invalid thread-control send command".to_string());
    }
    validate_target(
        state,
        &command.target_device_id,
        &command.target_mesh_device_id,
    )?;
    verify_current_peer_authority(state, op.body.device)?;
    let current_binding = current_source_binding(
        state,
        &command.conversation_id,
        &command.source_endpoint_id,
        &command.source_provider,
        &command.source_id,
    )?;
    if current_binding != command.binding_token {
        return Err("Thread source binding changed before delivery".to_string());
    }
    let mut challenges = state
        .challenges
        .lock()
        .map_err(|_| "Thread-control challenge state is unavailable".to_string())?;
    let now = unix_ms();
    challenges.retain(|_, challenge| challenge.retain_until_ms > now);
    let Some(challenge) = challenges.get_mut(&command.challenge_request_id) else {
        return Err("Thread-control challenge is missing or expired".to_string());
    };
    if challenge.expires_at_ms <= now {
        return Err("Thread-control challenge is missing or expired".to_string());
    }
    if challenge.requester != op.body.device
        || challenge.target_device_id != command.target_device_id
        || challenge.target_mesh_device_id != command.target_mesh_device_id
        || challenge.source_endpoint_id != command.source_endpoint_id
        || challenge.source_provider != command.source_provider
        || challenge.source_id != command.source_id
        || challenge.conversation_id != command.conversation_id
        || challenge.client_message_id != command.client_message_id
        || challenge.content_sha256 != command.content_sha256
        || challenge.binding_token != command.binding_token
        || challenge.nonce != command.nonce
        || challenge.consumed
    {
        return Err("Thread-control challenge does not match this command".to_string());
    }
    challenge.consumed = true;
    Ok(())
}

fn current_source_binding<P: MeshPoolHost, H: ThreadControlHost<P>>(
    state: &ThreadControlState<P, H>,
    conversation_id: &str,
    source_endpoint_id: &str,
    source_provider: &str,
    source_id: &str,
) -> Result<String, String> {
    let db = state
        .proxy_pool
        .get()
        .map_err(|error| format!("External thread registry unavailable: {error}"))?;
    state.thread_sources.current_source_binding(
        &db,
        conversation_id,
        source_endpoint_id,
        source_provider,
        source_id,
    )
}

fn validate_target<P: MeshPoolHost, H: ThreadControlHost<P>>(
    state: &ThreadControlState<P, H>,
    target_device_id: &str,
    target_mesh_device_id: &str,
) -> Result<(), String> {
    let local_mesh_device_id = state.identity.device_id();
    if target_mesh_device_id != local_mesh_device_id.to_hex()
        || target_device_id != state.thread_sources.device_id()
    {
        return Err("This device no longer owns the requested external thread".to_string());
    }
    if target_device_id == local_mesh_device_id.to_hex() {
        return Ok(());
    }
    let local_key = state.identity.public_key_sec1();
    let candidates = state
        .mesh
        .candidates
        .lock()
        .map_err(|_| "Mesh authority is unavailable".to_string())?;
    let matches = candidates
        .iter()
        .filter(|candidate| {
            candidate.account_authenticated
                && candidate.is_self
                && candidate.device_id == target_device_id
                && candidate.last_seen_at.as_deref().is_some_and(seen_recently)
                && candidate
                    .mesh_public_key_hex
                    .as_deref()
                    .and_then(decode_sec1)
                    .is_some_and(|key| key == local_key)
        })
        .count();
    if matches != 1 {
        return Err("This device no longer has a unique current owner identity".to_string());
    }
    Ok(())
}

pub mod auth;

use auth::{
    decode_payload, outcome_unknown, plain_error, post_envelope, random_nonce, resolve_owner_route,
    signed_response, unix_ms, verify_current_peer_authority, verify_request,
};
pub use auth::{seal_payload, verify_peer_envelope, verify_response};
