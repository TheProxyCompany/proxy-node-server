//! Durable agent processes owned by the node, rather than by an HTTP client.
//!
//! The runtime owns its durable inbox and effect journal. This module owns its
//! process, authenticated attachment, and a replayable output log. A successful
//! pipe write is never reported as durable acceptance: only the runtime's
//! fsynced `accepted` event completes `submit`.

mod event_log;
mod history_reader;
pub mod input_state;
mod ops_control;
mod ops_submit;
mod register;
mod runtime;
mod supervise;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};

use self::event_log::{EventLog, open_log, read_log};
pub use self::ops_control::{EventSubscription, ForcedCancelReport};
use self::runtime::{publish, spawn};
pub use self::supervise::resolve_retryable_input_id_from_outcomes;
use self::supervise::supervise;

#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("invalid agent request: {0}")]
    Invalid(String),
    #[error("agent not registered: {0}")]
    NotFound(String),
    #[error("agent is busy; configuration was not changed")]
    Busy,
    #[error("agent access denied")]
    Forbidden,
    #[error("runtime acceptance is unknown; retry the same input id")]
    AcceptanceUnknown,
    #[error("pending input authority changed; submit a newly authorized input")]
    AuthorityRefused,
    #[error("runtime rejected input: {0}")]
    Rejected(String),
    #[error("agent process stopped")]
    Stopped,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// Trusted application configuration. Never deserialize this from an HTTP
/// request or persist it: `env` can contain provider credentials.
#[derive(Clone, PartialEq)]
pub struct AgentSpec {
    pub id: String,
    pub display_name: Option<String>,
    pub command: PathBuf,
    pub args: Vec<String>,
    pub agent_dir: PathBuf,
    pub state_dir: PathBuf,
    pub workspace: PathBuf,
    pub seat_config: Value,
    pub env: BTreeMap<String, String>,
}

/// Registration metadata for routing and authorization, without launch credentials.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceDescriptor {
    pub id: String,
    pub creator_id: Option<String>,
    pub owner_agent_id: String,
    pub conversation_id: Option<String>,
    pub participant_id: Option<String>,
    pub task_id: Option<String>,
    pub agent_dir: PathBuf,
    pub state_dir: PathBuf,
    pub workspace: PathBuf,
}

fn same_process(left: &AgentSpec, right: &AgentSpec) -> bool {
    left.id == right.id
        && left.display_name == right.display_name
        && left.command == right.command
        && left.args == right.args
        && left.agent_dir == right.agent_dir
        && left.state_dir == right.state_dir
        && left.workspace == right.workspace
        && left.env == right.env
}

fn seat_equal_ignoring_skills(left: &Value, right: &Value) -> bool {
    let strip = |value: &Value| {
        let mut copy = value.clone();
        if let Some(obj) = copy.as_object_mut() {
            obj.remove("skills");
            obj.remove("skills_digest");
        }
        copy
    };
    strip(left) == strip(right)
}

pub(super) fn write_seat_config(spec: &AgentSpec) -> Result<(), HostError> {
    std::fs::create_dir_all(&spec.state_dir)?;
    let tmp = spec.state_dir.join("seat.json.tmp");
    let dst = spec.state_dir.join("seat.json");
    std::fs::write(&tmp, serde_json::to_vec(&spec.seat_config)?)?;
    std::fs::rename(&tmp, &dst)?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeReadiness {
    pub ready: bool,
    pub agent_name: String,
    #[serde(default)]
    pub checked_at: u64,
    pub components: BTreeMap<String, ComponentReadiness>,
    #[serde(default)]
    pub work_ahead: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComponentReadiness {
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(flatten)]
    pub evidence: BTreeMap<String, Value>,
}

impl RuntimeReadiness {
    pub fn verified(&self) -> bool {
        let status = |key: &str, expected: &str| {
            self.components.get(key).is_some_and(|component| {
                component.ready && component.status.as_deref() == Some(expected)
            })
        };
        let model_ok = self.components.get("model").is_some_and(|component| {
            component.ready
                && matches!(
                    component.status.as_deref(),
                    Some("inference_verified" | "ready")
                )
        });
        self.ready
            && !self.agent_name.trim().is_empty()
            && ["model", "mcp", "memory", "life_map"].iter().all(|key| {
                self.components
                    .get(*key)
                    .is_some_and(|component| component.ready)
            })
            && model_ok
            && status("mcp", "tools_verified")
            && status("memory", "journal_and_optchat_open")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentInput {
    pub id: String,
    #[serde(rename = "type", default = "prompt_kind")]
    pub kind: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

pub fn prompt_kind() -> String {
    "prompt".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostEvent {
    pub sequence: u64,
    pub agent_id: String,
    pub event: Value,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ShutdownMode {
    PreserveShell = 1,
    CancelInstance = 2,
}

impl ShutdownMode {
    pub(super) fn confirmed(self, acknowledgement: u8) -> bool {
        acknowledgement == self as u8
            || (self == Self::PreserveShell && acknowledgement == Self::CancelInstance as u8)
    }
}

pub(super) struct ProcessState {
    pub(super) stop: Option<watch::Sender<Option<ShutdownMode>>>,
    pub(super) finished: Option<oneshot::Receiver<()>>,
}

impl ProcessState {
    async fn wait_for_supervisor(&mut self) -> bool {
        // Cancellation must leave the exit fence available to the next waiter.
        let Some(finished) = self.finished.as_mut() else {
            return false;
        };
        let _ = finished.await;
        self.finished = None;
        true
    }
}

type Acknowledgements = HashMap<String, Vec<oneshot::Sender<Result<Value, String>>>>;

pub use event_log::{CleanupReceiptState, clears_host_stop, host_stop_message};

pub(super) struct HostLease(pub(super) File);

impl Drop for HostLease {
    fn drop(&mut self) {
        // A forked child can retain the open file description until exec.
        let _ = self.0.unlock();
    }
}

pub(super) struct Agent {
    pub(super) hooks: Arc<dyn SupervisorHooks>,
    _lease: Arc<HostLease>,
    creator: Option<String>,
    pub(super) spec: Mutex<AgentSpec>,
    pub(super) process: AsyncMutex<ProcessState>,
    pub(super) unreaped: AsyncMutex<Option<Child>>,
    pub(super) generation: AtomicU64,
    pub(super) retired: AtomicBool,
    pub(super) shutdown_confirmed: AtomicU8,
    pub(super) pid: AtomicU32,
    pub(super) stdin: AsyncMutex<Option<ChildStdin>>,
    pub(super) submission: AsyncMutex<()>,
    pub(super) inputs: Mutex<HashSet<String>>,
    pub(super) input_conversations: Mutex<Vec<(String, Option<String>)>>,
    pub(super) active_children: Mutex<HashMap<String, PathBuf>>,
    pub(super) acknowledgements: Mutex<Acknowledgements>,
    pub(super) state: Mutex<Value>,
    pub(super) readiness: Mutex<Option<RuntimeReadiness>>,
    pub(super) log: Mutex<EventLog>,
    log_path: PathBuf,
    pub(super) updates: watch::Sender<u64>,
}

pub struct HandoffFenceGuard {
    fenced: Arc<Mutex<HashSet<String>>>,
    id: String,
}

impl Drop for HandoffFenceGuard {
    fn drop(&mut self) {
        self.fenced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

#[derive(Clone)]
pub struct AgentHost {
    root: PathBuf,
    pub(super) agents: Arc<Mutex<HashMap<String, Arc<Agent>>>>,
    retired_ids: Arc<Mutex<HashSet<String>>>,
    pub(super) handoff_fenced: Arc<Mutex<HashSet<String>>>,
    lease: Arc<HostLease>,
    closing: Arc<AtomicBool>,
    pub(super) hooks: Arc<dyn SupervisorHooks>,
}

/// Optional host callbacks invoked on durable agent lifecycle transitions.
pub trait SupervisorHooks: Send + Sync {
    fn on_child_stopped(&self, _event: &Value) {}
    fn on_turn_settled(&self, _agent_id: &str, _pid: Option<u32>) {}
    fn on_harness_child_changed(&self) {}
}

pub(super) struct NoopSupervisorHooks;
impl SupervisorHooks for NoopSupervisorHooks {}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}

fn private_directory(path: &Path) -> Result<(), HostError> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
