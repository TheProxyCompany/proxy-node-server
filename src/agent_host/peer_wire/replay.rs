use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::PeerError;
use crate::OpId;
use std::time::Duration;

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
/// Owns its share of the in-flight set so the handler can run in its own task.
#[derive(Debug)]
pub struct ReplayClaim {
    in_flight: Arc<Mutex<HashSet<OpId>>>,
    id: OpId,
}

impl Drop for ReplayClaim {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.id);
    }
}

/// Outcome of looking up one request id in the durable replay store.
pub enum ReplayResolution {
    /// The handler already finished; serve this stored reply verbatim.
    Completed(Vec<u8>),
    /// This request holds the claim and must run the handler. Covers both a
    /// fresh id and a durable `Pending` record whose earlier handler is gone
    /// (crash or a restart); handlers are idempotent on their command, so
    /// re-running reconciles the request instead of failing it.
    Claimed(ReplayClaim),
    /// Another request is still running the handler and did not finish within
    /// the wait budget. The client should retry the same request.
    StillPending,
}

/// Durable replay state: one file per request id under a private, fsynced directory.
#[derive(Debug)]
pub struct ReplayStore {
    dir: PathBuf,
    _lease: std::fs::File,
    in_flight: Arc<Mutex<HashSet<OpId>>>,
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
            in_flight: Arc::new(Mutex::new(HashSet::new())),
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

    pub fn claim(&self, id: &OpId) -> Result<Option<ReplayClaim>, PeerError> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if in_flight.insert(*id) {
            Ok(Some(ReplayClaim {
                in_flight: Arc::clone(&self.in_flight),
                id: *id,
            }))
        } else {
            Ok(None)
        }
    }

    /// Resolve a non-read-only request id for execution. Completed replies are
    /// returned as-is; an in-flight duplicate waits up to `wait` for the
    /// original handler to finish; a stale `Pending` record is claimed so the
    /// handler runs again and the reply is durably recorded.
    pub async fn resolve(&self, id: &OpId, wait: Duration) -> Result<ReplayResolution, PeerError> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(ReplayState::Completed(reply)) = self.get(id)? {
                return Ok(ReplayResolution::Completed(reply));
            }
            if let Some(claim) = self.claim(id)? {
                // Another request may have completed between the read above
                // and this claim: re-check under the claim before admitting.
                if let Some(ReplayState::Completed(reply)) = self.get(id)? {
                    drop(claim);
                    return Ok(ReplayResolution::Completed(reply));
                }
                return Ok(ReplayResolution::Claimed(claim));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(ReplayResolution::StillPending);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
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
