//! Signed owner-device request/reply RPC between trusted mesh devices.
//!
//! Envelopes are [`SignedOp`] frames under dedicated transport-only store ids
//! ([`REQUEST_STORE`]/[`REPLY_STORE`]) verified against the injected [`DeviceBook`]
//! and guarded against replay by [`ReplayStore`].

mod replay;
mod server;
mod transport;
pub use self::server::*;

pub use replay::{ReplayClaim, ReplayResolution, ReplayState, ReplayStore};
pub use transport::{PeerClient, PeerEndpoint};

use std::collections::HashSet;
use std::time::Duration;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use sha2::{Digest, Sha256};

use super::AgentInput;
use crate::{DeviceId, OpId};

pub const REQUEST_STORE: &str = "agent-peer.request.v1";
pub const REPLY_STORE: &str = "agent-peer.request.v1.reply";
const PAYLOAD_CONTEXT: &[u8] = b"proxy-node-server/agent-peer/payload/v1\0";

pub const PROTOCOL_VERSION: u8 = 1;
pub const ROUTE_PATH: &str = "/peer/agents";
pub const DEFAULT_MAX_SKEW: Duration = Duration::from_secs(120);

pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_COMMAND_BYTES: usize = 1024 * 1024;
pub const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_REPLY_BYTES: usize = 3 * 1024 * 1024;

pub const MAX_AGENT_ID_LEN: usize = 128;
pub const MAX_BUNDLE_FILES: usize = 64;
pub const MAX_BUNDLE_PATH_LEN: usize = 256;
pub const MAX_BUNDLE_FILE_BYTES: usize = 256 * 1024;
pub const MAX_BUNDLE_TOTAL_BYTES: usize = 1024 * 1024;
pub const MAX_EVENTS: u32 = 256;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(75);
/// How long a duplicate of an in-flight request waits for the original handler
/// to finish before answering "still working" so the client retries again.
pub const PENDING_REPLAY_WAIT: Duration = Duration::from_secs(10);
/// How long a client keeps reconciling a request whose outcome is unknown
/// (timeout, dropped connection, gateway blip) before reporting the peer down.
pub const RECONCILE_WINDOW: Duration = Duration::from_secs(30);
/// Cap on any single reconciliation attempt.
pub const RECONCILE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);
pub const RECONCILE_BASE_DELAY: Duration = Duration::from_millis(250);
pub const RECONCILE_MAX_DELAY: Duration = Duration::from_secs(4);

#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    #[error("invalid peer request: {0}")]
    Invalid(String),
    #[error("request is not authenticated as a trusted device")]
    Unauthenticated,
    #[error("the peer is still working on the request; retry the same request")]
    InProgress,
    #[error("peer {peer} is offline or unreachable: {reason}")]
    Unavailable { peer: String, reason: String },
    #[error("definition bundle digest does not match its contents")]
    DigestMismatch,
    #[error("definition bundle conflicts with divergent receiver state")]
    Divergent,
    #[error("the requested operation is not supported by this handler")]
    Unsupported,
    #[error("handler failed: {0}")]
    Handler(String),
    #[error("http transport failed: {0}")]
    Connection(#[source] reqwest::Error),
    #[error("http transport failed: {0}")]
    Transport(String),
    #[error(transparent)]
    Op(#[from] crate::OpError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Postcard(#[from] postcard::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl IntoResponse for PeerError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::InProgress => StatusCode::SERVICE_UNAVAILABLE,
            Self::Unavailable { .. } => StatusCode::BAD_GATEWAY,
            Self::DigestMismatch | Self::Divergent => StatusCode::CONFLICT,
            Self::Unsupported => StatusCode::NOT_IMPLEMENTED,
            Self::Handler(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Connection(_) | Self::Transport(_) => StatusCode::BAD_GATEWAY,
            Self::Op(_) | Self::Io(_) | Self::Postcard(_) | Self::Json(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        let message = match self {
            Self::Op(_) | Self::Io(_) | Self::Postcard(_) | Self::Json(_) => {
                "peer transport could not complete the request".to_string()
            }
            other => other.to_string(),
        };
        (status, Json(serde_json::json!({"error": message}))).into_response()
    }
}

mod hex32 {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 32], D::Error> {
        let bytes: &[u8] = Deserialize::deserialize(de)?;
        bytes
            .try_into()
            .map_err(|_| D::Error::custom("expected 32 bytes"))
    }
}

fn device_id_ser<S: Serializer>(id: &DeviceId, ser: S) -> Result<S::Ok, S::Error> {
    hex32::serialize(id.as_bytes(), ser)
}
fn device_id_de<'de, D: Deserializer<'de>>(de: D) -> Result<DeviceId, D::Error> {
    Ok(DeviceId::from_bytes(hex32::deserialize(de)?))
}
fn op_id_ser<S: Serializer>(id: &OpId, ser: S) -> Result<S::Ok, S::Error> {
    hex32::serialize(id.as_bytes(), ser)
}
fn op_id_de<'de, D: Deserializer<'de>>(de: D) -> Result<OpId, D::Error> {
    Ok(OpId::from_bytes(hex32::deserialize(de)?))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefinitionFile {
    pub path: String,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DefinitionBundle {
    pub files: Vec<DefinitionFile>,
    pub digest: String,
    #[serde(default)]
    pub expected: Option<String>,
}

impl DefinitionBundle {
    pub fn seal(mut self) -> Result<Self, PeerError> {
        validate_bundle(&self)?;
        self.digest = bundle_digest(&self.files);
        Ok(self)
    }

    pub fn verify_digest(&self) -> Result<(), PeerError> {
        validate_bundle(self)?;
        if self.digest != bundle_digest(&self.files) {
            return Err(PeerError::DigestMismatch);
        }
        Ok(())
    }
}

fn validate_bundle(bundle: &DefinitionBundle) -> Result<(), PeerError> {
    if bundle.files.len() > MAX_BUNDLE_FILES {
        return Err(PeerError::Invalid(
            "definition bundle has too many files".into(),
        ));
    }
    let mut seen = HashSet::with_capacity(bundle.files.len());
    let mut total = 0usize;
    for file in &bundle.files {
        let path = file.path.as_str();
        if path.is_empty()
            || path.len() > MAX_BUNDLE_PATH_LEN
            || path.starts_with('/')
            || path.contains('\\')
            || path.chars().any(char::is_control)
            || path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !seen.insert(path.to_string())
        {
            return Err(PeerError::Invalid(
                "definition path must be unique, relative and clean".into(),
            ));
        }
        if file.content.len() > MAX_BUNDLE_FILE_BYTES {
            return Err(PeerError::Invalid("definition file is too large".into()));
        }
        total = total.saturating_add(file.content.len());
        if total > MAX_BUNDLE_TOTAL_BYTES {
            return Err(PeerError::Invalid("definition bundle is too large".into()));
        }
    }
    if bundle.digest.len() > 64 || bundle.digest.chars().any(char::is_control) {
        return Err(PeerError::Invalid("definition digest is malformed".into()));
    }
    Ok(())
}

fn bundle_digest(files: &[DefinitionFile]) -> String {
    let mut sorted: Vec<&DefinitionFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut hasher = Sha256::new();
    for file in sorted {
        hasher.update((file.path.len() as u64).to_be_bytes());
        hasher.update(file.path.as_bytes());
        hasher.update((file.content.len() as u64).to_be_bytes());
        hasher.update(file.content.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerCommand {
    Ensure {
        agent: String,
        definitions: Option<DefinitionBundle>,
    },
    Open {
        agent: String,
    },
    Status {
        agent: String,
        #[serde(default)]
        conversation_id: Option<String>,
        #[serde(default)]
        participant_id: Option<String>,
    },
    Submit {
        agent: String,
        input: PeerAgentInput,
    },
    Events {
        agent: String,
        #[serde(default)]
        after_sequence: u64,
        #[serde(default = "default_event_limit")]
        limit: u32,
    },
    Abort {
        agent: String,
    },
    Attach {
        agent: String,
        conversation_id: String,
        participant_id: String,
        definitions: Option<DefinitionBundle>,
    },
    ResultOwnership {
        agent: String,
        sequence: u64,
    },
    InputCursor {
        agent: String,
        input_id: String,
    },
    AbortInput {
        agent: String,
        input_id: String,
    },
}

impl PeerCommand {
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::ResultOwnership { .. }
                | Self::Status { .. }
                | Self::Events { .. }
                | Self::InputCursor { .. }
        )
    }
}

fn default_event_limit() -> u32 {
    64
}

mod json_string {
    use super::*;

    pub fn serialize<S: Serializer>(
        value: &Option<serde_json::Value>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            None => Option::<String>::None.serialize(ser),
            Some(value) => {
                let text = serde_json::to_string(value).map_err(serde::ser::Error::custom)?;
                Some(text).serialize(ser)
            }
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<serde_json::Value>, D::Error> {
        let text: Option<String> = Deserialize::deserialize(de)?;
        text.map(|text| serde_json::from_str(&text).map_err(D::Error::custom))
            .transpose()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerAgentInput {
    pub id: String,
    pub kind: String,
    pub message: String,
    pub source: Option<String>,
    #[serde(
        default,
        serialize_with = "json_string::serialize",
        deserialize_with = "json_string::deserialize"
    )]
    pub data: Option<serde_json::Value>,
    pub conversation_id: Option<String>,
    pub participant_id: Option<String>,
    pub task_id: Option<String>,
}

impl From<AgentInput> for PeerAgentInput {
    fn from(input: AgentInput) -> Self {
        Self {
            id: input.id,
            kind: input.kind,
            message: input.message,
            source: input.source,
            data: input.data,
            conversation_id: input.conversation_id,
            participant_id: input.participant_id,
            task_id: input.task_id,
        }
    }
}

impl From<PeerAgentInput> for AgentInput {
    fn from(input: PeerAgentInput) -> Self {
        Self {
            id: input.id,
            kind: input.kind,
            message: input.message,
            source: input.source,
            data: input.data,
            conversation_id: input.conversation_id,
            participant_id: input.participant_id,
            task_id: input.task_id,
        }
    }
}

impl PeerCommand {
    pub fn agent_id(&self) -> &str {
        match self {
            Self::Ensure { agent, .. }
            | Self::Open { agent }
            | Self::Status { agent, .. }
            | Self::Submit { agent, .. }
            | Self::Events { agent, .. }
            | Self::Abort { agent }
            | Self::Attach { agent, .. }
            | Self::ResultOwnership { agent, .. }
            | Self::InputCursor { agent, .. }
            | Self::AbortInput { agent, .. } => agent,
        }
    }

    pub fn validate(&self) -> Result<(), PeerError> {
        if !super::supervisor::valid_id(self.agent_id()) {
            return Err(PeerError::Invalid("invalid agent id".into()));
        }
        match self {
            Self::Ensure { definitions, .. } => {
                if let Some(bundle) = definitions {
                    bundle.verify_digest()?;
                }
            }
            Self::Attach {
                conversation_id,
                participant_id,
                definitions,
                ..
            } => {
                if [conversation_id, participant_id]
                    .iter()
                    .any(|id| id.is_empty() || id.len() > 256 || id.chars().any(char::is_control))
                {
                    return Err(PeerError::Invalid("invalid Party attachment scope".into()));
                }
                if let Some(bundle) = definitions {
                    bundle.verify_digest()?;
                }
            }
            Self::Submit { input, .. } => {
                if input.id.is_empty()
                    || input.id.len() > 256
                    || !matches!(input.kind.as_str(), "prompt" | "event" | "observation")
                    || input.message.len() > MAX_COMMAND_BYTES
                {
                    return Err(PeerError::Invalid("invalid agent input".into()));
                }
            }
            Self::Events { limit, .. } => {
                if *limit == 0 || *limit > MAX_EVENTS {
                    return Err(PeerError::Invalid("event limit out of bounds".into()));
                }
            }
            Self::InputCursor { input_id, .. } | Self::AbortInput { input_id, .. } => {
                if input_id.is_empty() || input_id.len() > 256 {
                    return Err(PeerError::Invalid("invalid input id".into()));
                }
            }
            Self::Status {
                conversation_id,
                participant_id,
                ..
            } => match (conversation_id, participant_id) {
                (None, None) => {}
                (Some(cid), Some(pid))
                    if ![cid, pid].iter().any(|id| {
                        id.is_empty() || id.len() > 256 || id.chars().any(char::is_control)
                    }) => {}
                _ => {
                    return Err(PeerError::Invalid("invalid Party status scope".into()));
                }
            },
            Self::ResultOwnership { .. } | Self::Open { .. } | Self::Abort { .. } => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestPayload {
    pub v: u8,
    #[serde(serialize_with = "device_id_ser", deserialize_with = "device_id_de")]
    pub target: DeviceId,
    pub timestamp_ms: u64,
    pub command: PeerCommand,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplyPayload {
    pub v: u8,
    #[serde(serialize_with = "op_id_ser", deserialize_with = "op_id_de")]
    pub request_id: OpId,
    #[serde(serialize_with = "device_id_ser", deserialize_with = "device_id_de")]
    pub requester: DeviceId,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(
        default,
        serialize_with = "json_string::serialize",
        deserialize_with = "json_string::deserialize"
    )]
    pub payload: Option<serde_json::Value>,
}
