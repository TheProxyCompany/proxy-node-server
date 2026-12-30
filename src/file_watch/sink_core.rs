//! Core `ImportSink` trait, `ImportStatus`, `SyncOutcome`, and hash-debounced `sync_target` step.

use std::path::Path;
use std::time::Duration;

use super::{SyncTarget, TargetHash, target_hash};

/// Whether a `SyncTarget` import settled cleanly enough to record its content
/// hash, or hit a transient contention/I/O failure that must leave the hash
/// unrecorded so the next sweep retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportStatus {
    /// Imported cleanly or skipped deterministic permanent conditions
    /// (invalid syntax, untrusted/offline peer device, identity mismatch).
    Settled,
    /// Hit a transient database lock/busy or filesystem I/O failure; leave the
    /// target hash unrecorded so the next cycle retries.
    TransientFailure,
}

/// True when `err` represents transient SQLite lock contention, busy timeout,
/// out-of-memory, or underlying I/O failure rather than a deterministic schema,
/// constraint, or query error.
pub fn is_transient_sqlite_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::DatabaseBusy
                    | rusqlite::ErrorCode::DatabaseLocked
                    | rusqlite::ErrorCode::SystemIoFailure
                    | rusqlite::ErrorCode::OutOfMemory,
                ..
            },
            _
        )
    )
}

pub trait ImportSink: Send + Sync {
    fn import(&self, target: &SyncTarget) -> ImportStatus;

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
    match sink.import(target) {
        ImportStatus::Settled => SyncOutcome::Imported(hash),
        ImportStatus::TransientFailure => SyncOutcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct StubSink {
        status: ImportStatus,
        calls: AtomicUsize,
    }

    impl ImportSink for StubSink {
        fn import(&self, _target: &SyncTarget) -> ImportStatus {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.status
        }
    }

    #[test]
    fn settled_import_records_hash_while_transient_failure_retries() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("agents/scout")).expect("create agent dir");
        fs::write(dir.path().join("agents/scout/agent.yaml"), "name: Scout\n")
            .expect("write manifest");

        let transient = StubSink {
            status: ImportStatus::TransientFailure,
            calls: AtomicUsize::new(0),
        };
        assert_eq!(
            sync_target(&transient, dir.path(), &SyncTarget::Agents, None),
            SyncOutcome::Failed
        );
        assert_eq!(transient.calls.load(Ordering::SeqCst), 1);

        let settled = StubSink {
            status: ImportStatus::Settled,
            calls: AtomicUsize::new(0),
        };
        let SyncOutcome::Imported(hash) =
            sync_target(&settled, dir.path(), &SyncTarget::Agents, None)
        else {
            panic!("settled import must return Imported(hash)");
        };
        assert_eq!(
            sync_target(&settled, dir.path(), &SyncTarget::Agents, Some(hash)),
            SyncOutcome::Unchanged
        );
        assert_eq!(settled.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn transient_sqlite_error_classifier_separates_locks_from_permanent_errors() {
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        );
        let locked = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
            None,
        );
        let constraint = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
            None,
        );
        assert!(is_transient_sqlite_error(&busy));
        assert!(is_transient_sqlite_error(&locked));
        assert!(!is_transient_sqlite_error(&constraint));
        assert!(!is_transient_sqlite_error(&rusqlite::Error::InvalidQuery));
    }
}
