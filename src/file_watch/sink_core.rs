//! Core `ImportSink` trait, `SyncOutcome`, and hash-debounced `sync_target` step.

use std::path::Path;
use std::time::Duration;

use super::{SyncTarget, TargetHash, target_hash};

pub trait ImportSink: Send + Sync {
    fn import(&self, target: &SyncTarget) -> bool;

    fn loadout_missing(&self, _path: &Path) -> bool {
        true
    }

    fn page_missing(&self, _slug: &str) -> bool {
        true
    }

    fn party_missing(&self, _id: &str) -> bool {
        true
    }
}

pub const PAGE_MISSING_GRACE: Duration = Duration::from_secs(5);

pub fn fires_party_definitions_changed(target: &SyncTarget) -> bool {
    !matches!(
        target,
        SyncTarget::Widget(_) | SyncTarget::Page(_) | SyncTarget::AgentIdentity { .. }
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    Imported(u64),
    Unchanged,
    NotReady,
    Failed,
}

pub fn sync_target(
    sink: &dyn ImportSink,
    data_root: &Path,
    target: &SyncTarget,
    previous: Option<u64>,
) -> SyncOutcome {
    let hash = match target_hash(data_root, target) {
        TargetHash::Ready(hash) => hash,
        TargetHash::NotReady => {
            tracing::debug!(
                ?target,
                "definition files missing or empty; skipping import until the next change"
            );
            return SyncOutcome::NotReady;
        }
        TargetHash::Missing => {
            let settled = match target {
                SyncTarget::Loadout(path) => sink.loadout_missing(path),
                SyncTarget::Page(slug) => sink.page_missing(slug),
                SyncTarget::Party(id) => sink.party_missing(id),
                _ => true,
            };
            return if settled {
                SyncOutcome::NotReady
            } else {
                SyncOutcome::Failed
            };
        }
    };
    if previous == Some(hash) {
        tracing::debug!(?target, "definition files unchanged; skipping reimport");
        return SyncOutcome::Unchanged;
    }
    if sink.import(target) {
        SyncOutcome::Imported(hash)
    } else {
        SyncOutcome::Failed
    }
}

pub fn agent_scan_failed(report: &[String]) -> bool {
    report.iter().any(|line| {
        line.starts_with("skipped agent folder '")
            || line.starts_with("skipped agent habits '")
            || line.starts_with("orphaned agent scan failed")
            || line.starts_with("skipped loadout '")
            || line.starts_with("could not delete orphaned file loadout '")
            || line.starts_with("skillset file read failed ")
            || line.starts_with("skillset directory scan failed ")
            || line.starts_with("skillset database import failed ")
            || line.starts_with("skillset orphan scan failed:")
            || line.starts_with("skillset orphan delete failed ")
    })
}
