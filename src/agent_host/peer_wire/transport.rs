use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{DeviceBook, DeviceId, DeviceIdentity, OpId, SignedOp};
use axum::http::header;

use super::{
    MAX_RESPONSE_BYTES, OUTCOME_UNKNOWN_STATUS, PROTOCOL_VERSION, PeerCommand, PeerError,
    REPLY_STORE, REQUEST_STORE, REQUEST_TIMEOUT, ROUTE_PATH, ReplyPayload, RequestPayload,
    decode_frame, frame_envelope, now_ms, seal_payload, verified_device_key, verify_envelope,
};

/// Recorded state of one admitted request id.
pub enum ReplayState {
    Pending,
    Completed(Vec<u8>),
}

impl ReplayState {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Pending => vec![0],
            Self::Completed(bytes) => {
                let mut out = Vec::with_capacity(1 + bytes.len());
                out.push(1);
                out.extend_from_slice(bytes);
                out
            }
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, PeerError> {
        match bytes.split_first() {
            Some((&0, &[])) => Ok(Self::Pending),
            Some((&1, reply)) => Ok(Self::Completed(reply.to_vec())),
            _ => Err(PeerError::Invalid("corrupt replay record".into())),
        }
    }
}

/// In-process claim on one request id, held while admitting or handling it.
#[derive(Debug)]
pub struct ReplayClaim<'a> {
    in_flight: &'a Mutex<HashSet<OpId>>,
    id: OpId,
}

impl Drop for ReplayClaim<'_> {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.id);
    }
}

/// Durable replay state: one file per request id under a private, fsynced directory.
#[derive(Debug)]
pub struct ReplayStore {
    dir: PathBuf,
    _lease: std::fs::File,
    in_flight: Mutex<HashSet<OpId>>,
}

impl ReplayStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, PeerError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lease = options.open(dir.join("replay.lock"))?;
        lease
            .try_lock()
            .map_err(|_| PeerError::Invalid("replay store is held by another server".into()))?;
        Ok(Self {
            dir,
            _lease: lease,
            in_flight: Mutex::new(HashSet::new()),
        })
    }

    fn path(&self, id: &OpId) -> PathBuf {
        self.dir.join(format!("{}.replay", id.to_hex()))
    }

    pub fn get(&self, id: &OpId) -> Result<Option<ReplayState>, PeerError> {
        match std::fs::read(self.path(id)) {
            Ok(bytes) => Ok(Some(ReplayState::decode(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn claim(&self, id: &OpId) -> Result<Option<ReplayClaim<'_>>, PeerError> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if in_flight.insert(*id) {
            Ok(Some(ReplayClaim {
                in_flight: &self.in_flight,
                id: *id,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn admit(&self, id: &OpId) -> Result<(), PeerError> {
        self.write_state(id, &ReplayState::Pending)
    }

    pub fn complete(&self, id: &OpId, reply: Vec<u8>) -> Result<(), PeerError> {
        self.write_state(id, &ReplayState::Completed(reply))
    }

    fn write_state(&self, id: &OpId, state: &ReplayState) -> Result<(), PeerError> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(self.path(id))?;
        file.write_all(&state.encode())?;
        file.sync_all()?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

/// Verified mesh endpoint (HTTPS, loopback HTTP, or encrypted Tailscale CGNAT/ULA).
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub(super) url: reqwest::Url,
}

impl PeerEndpoint {
    pub fn new(url: &str) -> Result<Self, PeerError> {
        let url = reqwest::Url::parse(url)
            .map_err(|_| PeerError::Invalid("invalid endpoint URL".into()))?;
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(PeerError::Invalid(
                "endpoint URL must not carry credentials or a fragment".into(),
            ));
        }
        let host = url.host_str().unwrap_or("");
        let protected_http = host.eq_ignore_ascii_case("localhost")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| match ip {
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
                });
        match url.scheme() {
            "https" => {}
            "http" if protected_http => {}
            _ => {
                return Err(PeerError::Invalid(
                    "endpoint must use HTTPS, loopback, or the encrypted Tailscale address range"
                        .into(),
                ));
            }
        }
        let url = url
            .join(ROUTE_PATH)
            .map_err(|_| PeerError::Invalid("endpoint URL cannot host the route".into()))?;
        Ok(Self { url })
    }
}

/// Authenticated peer client.
pub struct PeerClient<D: DeviceBook> {
    identity: Arc<DeviceIdentity>,
    devices: D,
    target: DeviceId,
    endpoint: PeerEndpoint,
    http: reqwest::Client,
}

impl<D: DeviceBook> PeerClient<D> {
    pub fn new(
        identity: Arc<DeviceIdentity>,
        devices: D,
        target: DeviceId,
        endpoint: PeerEndpoint,
    ) -> Result<Self, PeerError> {
        let _ = verified_device_key(
            &devices,
            &target,
            || PeerError::Invalid("target device is not trusted".into()),
            || PeerError::Invalid("target device key mismatch".into()),
        )?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| PeerError::Transport(e.to_string()))?;
        Ok(Self {
            identity,
            devices,
            target,
            endpoint,
            http,
        })
    }

    pub async fn command(&self, command: PeerCommand) -> Result<serde_json::Value, PeerError> {
        command.validate()?;
        let read_only = command.is_read_only();
        let submitting = matches!(command, PeerCommand::Submit { .. });
        let request = RequestPayload {
            v: PROTOCOL_VERSION,
            target: self.target,
            timestamp_ms: now_ms(),
            command,
        };
        let envelope = seal_payload(REQUEST_STORE, &request, &self.identity)?;
        let body = frame_envelope(&envelope, &request)?;
        let mut response = self
            .http
            .post(self.endpoint.url.clone())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| {
                if (e.is_timeout() && !read_only) || (submitting && !e.is_connect()) {
                    PeerError::OutcomeUnknown
                } else if e.is_timeout() || e.is_connect() {
                    PeerError::Connection(e)
                } else {
                    PeerError::Transport(e.to_string())
                }
            })?;
        let status = response.status();
        if status == OUTCOME_UNKNOWN_STATUS {
            return Err(PeerError::OutcomeUnknown);
        }
        if !status.is_success() {
            return Err(PeerError::Transport(format!("http status {status}")));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE_BYTES)
        {
            return Err(PeerError::Invalid("response body too large".into()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            if submitting {
                PeerError::OutcomeUnknown
            } else {
                PeerError::Transport(e.to_string())
            }
        })? {
            if bytes.len() as u64 + chunk.len() as u64 > MAX_RESPONSE_BYTES {
                return Err(PeerError::Invalid("response body too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        self.verify_reply(&bytes, &envelope).await
    }

    async fn verify_reply(
        &self,
        bytes: &[u8],
        request_envelope: &SignedOp,
    ) -> Result<serde_json::Value, PeerError> {
        let (reply_envelope, payload): (SignedOp, ReplyPayload) =
            decode_frame(bytes, None, |msg| PeerError::Transport(msg.into()))?;
        if payload.v != PROTOCOL_VERSION {
            return Err(PeerError::Transport("unsupported reply version".into()));
        }
        if reply_envelope.body.device != self.target
            || payload.request_id != request_envelope.id
            || payload.requester != self.identity.device_id()
        {
            return Err(PeerError::Unauthenticated);
        }
        let key = verified_device_key(
            &self.devices,
            &self.target,
            || PeerError::Unauthenticated,
            || PeerError::Unauthenticated,
        )?;
        verify_envelope(&reply_envelope, REPLY_STORE, &payload, &key)?;
        if let Some(error) = payload.error {
            return Err(match error.as_str() {
                "the requested operation is not supported by this handler" => {
                    PeerError::Unsupported
                }
                "request is a replay whose outcome is unknown; not retried" => {
                    PeerError::OutcomeUnknown
                }
                _ => PeerError::Handler(error),
            });
        }
        payload
            .payload
            .ok_or_else(|| PeerError::Transport("reply carried no payload".into()))
    }
}
