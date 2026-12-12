//! Worksite engine data model. Plain data + JSON shaping for `/cli` - no
//! rusqlite here; row mapping lives in `src/database/worksites.rs`.

use serde_json::{Value, json};

pub const WORKSITE_MARKER_FILE: &str = ".proxy-worksite.json";

/// Non-terminal states occupy disk and count toward pool capacity.
pub const LIVE_STATES: &[&str] = &[
    "warming",
    "ready",
    "leased",
    "merging",
    "dirty_hold",
    "draining",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorksiteState {
    Warming,
    Ready,
    Leased,
    Merging,
    DirtyHold,
    Draining,
    Retired,
    Failed,
    Lost,
}

impl WorksiteState {
    pub fn as_str(self) -> &'static str {
        match self {
            WorksiteState::Warming => "warming",
            WorksiteState::Ready => "ready",
            WorksiteState::Leased => "leased",
            WorksiteState::Merging => "merging",
            WorksiteState::DirtyHold => "dirty_hold",
            WorksiteState::Draining => "draining",
            WorksiteState::Retired => "retired",
            WorksiteState::Failed => "failed",
            WorksiteState::Lost => "lost",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "warming" => WorksiteState::Warming,
            "ready" => WorksiteState::Ready,
            "leased" => WorksiteState::Leased,
            "merging" => WorksiteState::Merging,
            "dirty_hold" => WorksiteState::DirtyHold,
            "draining" => WorksiteState::Draining,
            "retired" => WorksiteState::Retired,
            "failed" => WorksiteState::Failed,
            "lost" => WorksiteState::Lost,
            _ => return None,
        })
    }
}

/// Who currently holds a leased site. `kind` is required; everything else is
/// contextual. Serialized as the `holder` object of the `/cli` contract.
#[derive(Debug, Clone, Default)]
pub struct Holder {
    pub kind: String,
    pub conversation_id: Option<String>,
    pub participant_id: Option<String>,
    pub agent_id: Option<String>,
    pub work_kind: Option<String>,
    pub work_id: Option<String>,
    pub goal_node_id: Option<String>,
}

impl Holder {
    pub fn from_json(value: &Value) -> Result<Self, String> {
        let kind = value
            .get("kind")
            .and_then(Value::as_str)
            .ok_or("holder.kind is required")?;
        if !matches!(kind, "party_seat" | "party" | "move" | "manual") {
            return Err(format!("unknown holder kind '{kind}'"));
        }
        let field = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_string);
        let goal_node_id = field("goal_node_id");
        if let Some(goal) = &goal_node_id {
            // The goal id reaches a commit message as a trailer. Anything that
            // is not an id shape could carry its own blank line and key, and
            // forge attribution on a commit pushed to main.
            if !is_node_id(goal) {
                return Err(format!("holder.goal_node_id '{goal}' is not a node id"));
            }
        }
        Ok(Holder {
            kind: kind.to_string(),
            conversation_id: field("conversation_id"),
            participant_id: field("participant_id"),
            agent_id: field("agent_id"),
            work_kind: field("work_kind"),
            work_id: field("work_id"),
            goal_node_id,
        })
    }

    fn to_json(&self) -> Value {
        json!({
            "kind": self.kind,
            "conversation_id": self.conversation_id,
            "participant_id": self.participant_id,
            "agent_id": self.agent_id,
            "work_kind": self.work_kind,
            "work_id": self.work_id,
            "goal_node_id": self.goal_node_id,
        })
    }
}

/// One physical worksite: a git worktree of `project_root` plus its seeded
/// environment. Mirrors one `worksites` row.
#[derive(Debug, Clone)]
pub struct Worksite {
    pub id: String,
    pub state: WorksiteState,
    /// `git` (worktree of a repo root), `folder` (a draft for a plain
    /// directory the user registered), or `blank` (a draft for nowhere yet).
    pub root_kind: String,
    pub project_root: String,
    pub path: String,
    pub base_ref: String,
    pub head_sha: Option<String>,
    /// Branch and newest-commit subject at the site root, refreshed by the same
    /// health probe that counts dirty files: a card has to say what code is in
    /// the site, and a sha alone does not.
    pub branch: Option<String>,
    pub head_subject: Option<String>,
    pub proxy_port: Option<i64>,
    pub holder: Option<Holder>,
    pub dirty_files: i64,
    pub ahead_commits: i64,
    pub operation_in_progress: Option<String>,
    pub last_error: Option<String>,
    pub failure_count: i64,
    pub provision_ms: Option<i64>,
    pub submodule_init_ms: Option<i64>,
    pub seed_ms: Option<i64>,
    pub recycle_ms: Option<i64>,
    pub merge_ms: Option<i64>,
    pub disposition: Option<String>,
    pub merge_commit: Option<String>,
    pub created_at: String,
    pub ready_at: Option<String>,
    pub leased_at: Option<String>,
    pub released_at: Option<String>,
    pub retired_at: Option<String>,
    pub last_seen_at: String,
    /// When the tree last changed, as the health probe saw it: the sweep's
    /// health write moves this only when the verdict (dirty, ahead, branch,
    /// newest commit) differs from the previous probe, and a fresh lease
    /// stamps it at lease time. `last_seen_at` is a heartbeat and cannot
    /// carry this signal.
    pub last_activity_at: Option<String>,
}

/// How long a held lease's tree may sit unchanged before the site reads as
/// stale on the board. Deliberately a constant, not a config knob: a leased
/// tree nobody has touched for a full day deserves a flag, and a paused party
/// keeps its lease either way - the flag reports, it never releases.
pub const STALE_AFTER_SECS: i64 = 24 * 60 * 60;

impl Worksite {
    /// True only when `conversation_id` is the primary owning holder of this
    /// worksite (never true for child sessions that borrowed the worksite).
    pub fn is_owned_by_conversation(&self, conversation_id: &str) -> bool {
        self.holder
            .as_ref()
            .and_then(|holder| holder.conversation_id.as_deref())
            == Some(conversation_id)
    }

    /// The moment this lease crossed [`STALE_AFTER_SECS`] without its tree
    /// changing, or None while it still counts as active. Only a `leased`
    /// site can be stale: a `dirty_hold` site is parked by design, and every
    /// other state has no seat that could be working. The activity clock
    /// falls back to `leased_at` for rows probed before the column existed.
    pub fn stale_since(&self, now: &chrono::DateTime<chrono::Utc>) -> Option<String> {
        if self.state != WorksiteState::Leased {
            return None;
        }
        let last_activity = self
            .last_activity_at
            .as_deref()
            .or(self.leased_at.as_deref())?;
        let at = chrono::DateTime::parse_from_rfc3339(last_activity)
            .ok()?
            .with_timezone(&chrono::Utc);
        let crossed = at + chrono::Duration::seconds(STALE_AFTER_SECS);
        (*now >= crossed).then(|| crossed.format("%Y-%m-%dT%H:%M:%SZ").to_string())
    }

    /// The `/cli` WorksiteJson contract shape. `holder` is emitted only while
    /// a lease is meaningful (leased/merging/dirty_hold); drained and retired
    /// rows keep holder columns as forensics but never serialize them.
    pub fn to_json(&self) -> Value {
        let holder = match self.state {
            WorksiteState::Leased | WorksiteState::Merging | WorksiteState::DirtyHold => {
                self.holder.as_ref().map(Holder::to_json)
            }
            _ => None,
        };
        json!({
            "id": self.id,
            "state": self.state.as_str(),
            "root_kind": self.root_kind,
            "project_root": self.project_root,
            "path": self.path,
            "base_ref": self.base_ref,
            "head_sha": self.head_sha,
            "branch": self.branch,
            "head_subject": self.head_subject,
            "proxy_port": self.proxy_port,
            "holder": holder,
            "health": {
                "dirty_files": self.dirty_files,
                "ahead_commits": self.ahead_commits,
                "operation_in_progress": self.operation_in_progress,
                "last_error": self.last_error,
                "failure_count": self.failure_count,
                "last_seen_at": self.last_seen_at,
                "last_activity_at": self.last_activity_at,
                "stale_since": self.stale_since(&chrono::Utc::now()),
            },
            "timings": {
                "provision_ms": self.provision_ms,
                "submodule_init_ms": self.submodule_init_ms,
                "seed_ms": self.seed_ms,
                "recycle_ms": self.recycle_ms,
                "merge_ms": self.merge_ms,
            },
            "disposition": self.disposition,
            "merge_commit": self.merge_commit,
            "created_at": self.created_at,
            "ready_at": self.ready_at,
            "leased_at": self.leased_at,
            "released_at": self.released_at,
            "retired_at": self.retired_at,
        })
    }
}

/// One `worksite_metadata` row: the fleet-visible projection of a worksite.
/// Replicated over the mesh so every device's work board can see every
/// device's sites; local filesystem paths, leases, and disk state never
/// leave the owning device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorksiteMetadata {
    pub worksite_id: String,
    /// Mesh device id (hex) of the device the site lives on.
    pub device_id: String,
    pub state: String,
    pub disposition: Option<String>,
    /// The ref the site was cut from (`base_ref`).
    pub branch: String,
    /// The conversation whose work holds or last held the site.
    pub conversation_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl WorksiteMetadata {
    pub fn to_json(&self) -> Value {
        json!({
            "worksite_id": self.worksite_id,
            "device_id": self.device_id,
            "state": self.state,
            "disposition": self.disposition,
            "branch": self.branch,
            "conversation_id": self.conversation_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// One `worksite_pool` row: per-project-root warm-pool tuning + EWMAs.
#[derive(Debug, Clone)]
pub struct PoolRow {
    pub project_root: String,
    pub enabled: bool,
    pub target_ready: i64,
    pub max_total: i64,
    pub idle_quiet_secs: i64,
    pub idle_ttl_secs: i64,
    pub min_free_disk_gb: i64,
    pub provision_ms_ewma: Option<i64>,
    pub submodule_init_ms_ewma: Option<i64>,
    pub recycle_ms_ewma: Option<i64>,
    pub last_provision_at: Option<String>,
    pub last_sweep_at: Option<String>,
}

impl PoolRow {
    pub fn to_json(
        &self,
        counts: &std::collections::HashMap<String, i64>,
        warming_blocked_by: Option<&str>,
        free_disk_gb: Option<f64>,
    ) -> Value {
        let count = |state: &str| counts.get(state).copied().unwrap_or(0);
        json!({
            "project_root": self.project_root,
            "enabled": self.enabled,
            "target_ready": self.target_ready,
            "max_total": self.max_total,
            "min_free_disk_gb": self.min_free_disk_gb,
            "counts": {
                "warming": count("warming"),
                "ready": count("ready"),
                "leased": count("leased"),
                "merging": count("merging"),
                "dirty_hold": count("dirty_hold"),
                "draining": count("draining"),
                "failed": count("failed"),
                "lost": count("lost"),
            },
            "provision_ms_ewma": self.provision_ms_ewma,
            "submodule_init_ms_ewma": self.submodule_init_ms_ewma,
            "recycle_ms_ewma": self.recycle_ms_ewma,
            "eta_ms": self.provision_ms_ewma,
            "warming_blocked_by": warming_blocked_by,
            "free_disk_gb": free_disk_gb,
            "last_provision_at": self.last_provision_at,
            "last_sweep_at": self.last_sweep_at,
        })
    }
}

/// What a lease or provision request asks for. Matching against ready pool
/// sites is exact on `(project_root, root_kind)`.
#[derive(Debug, Clone)]
pub struct WorksiteSpec {
    pub project_root: String,
    pub root_kind: String,
    pub base_ref: String,
}

impl WorksiteSpec {
    pub fn new(project_root: String) -> Self {
        WorksiteSpec {
            project_root,
            root_kind: "git".to_string(),
            base_ref: "origin/main".to_string(),
        }
    }
}

/// The shape a graph node id has. Ids reach commit-message trailers, so
/// anything outside this alphabet - a newline, a colon, a name - is not an id
/// and never gets to look like one.
pub fn is_node_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

mod marker;
pub use self::marker::*;
