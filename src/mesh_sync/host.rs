//! Host database, connection-pool, graph-apply, fire, and thread-control traits
//! decoupling `proxy-node-server`'s mesh sync engine from `grand-central`.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::SignedOp;
use crate::mesh_sync::context::MeshContext;
use crate::sqlite::SqliteError;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProxyBillingIdentity {
    pub username: String,
    pub registry_device_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalCheckpointSnapshot {
    /// Number of successful maintenance cycles completed by both workers.
    pub completed_runs: u64,
    /// Minimum number of background TRUNCATE attempts started across both schemas.
    pub truncate_started: u64,
    /// Minimum number returning a checkpoint result (including busy) across both schemas.
    pub truncate_runs: u64,
    pub unfolded_frames: Option<i64>,
    pub max_sample_age: Option<Duration>,
    pub missing_samples: u8,
    pub stale_samples: u8,
    pub consecutive_errors: u64,
}

impl WalCheckpointSnapshot {
    pub fn unavailable() -> Self {
        Self {
            missing_samples: 2,
            ..Self::default()
        }
    }

    pub fn telemetry_is_current(self) -> bool {
        self.missing_samples == 0 && self.stale_samples == 0 && self.consecutive_errors == 0
    }
}

pub trait PartyTargetSpec {
    fn party_id(&self) -> &str;
    fn config_json(&self) -> &str;
}

impl PartyTargetSpec for (String, String) {
    fn party_id(&self) -> &str {
        &self.0
    }
    fn config_json(&self) -> &str {
        &self.1
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAdmissionState {
    pub trusted: bool,
    pub is_local: bool,
    pub public_key: Option<Vec<u8>>,
    pub trust_source: Option<String>,
}

pub trait MeshDbHost {
    fn sqlite_conn(&self) -> &rusqlite::Connection;
    fn data_dir(&self) -> &Path;
    fn mesh_context(&self) -> Option<Arc<MeshContext>>;

    fn with_immediate_transaction<T>(
        &self,
        label: &'static str,
        f: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError>;

    fn emit_row_upsert_keyed(&self, table: &str, key: &[(&str, &str)]) -> Result<(), SqliteError>;

    fn emit_row_delete_keyed(&self, table: &str, key: &[(&str, &str)]) -> Result<(), SqliteError>;

    fn publish_mesh_head(&self);

    fn get_app_config(&self, key: &str) -> Result<Option<String>, SqliteError> {
        super::app_config_sql::get_app_config_in_txn(self.sqlite_conn(), key)
    }

    fn set_app_config(&self, key: &str, value: &str) -> Result<(), SqliteError> {
        self.with_immediate_transaction("set_app_config", || {
            super::app_config_sql::set_app_config_in_txn(self.sqlite_conn(), key, value)
        })
    }

    fn delete_app_config(&self, key: &str) -> Result<(), SqliteError> {
        self.with_immediate_transaction("delete_app_config", || {
            super::app_config_sql::delete_app_config_in_txn(self.sqlite_conn(), key)
        })
    }

    /// Returns the current row only if the device has no retirement tombstone.
    fn device_admission_state(
        &self,
        device_hex: &str,
    ) -> Result<Option<DeviceAdmissionState>, SqliteError>;
    fn device_key_is_trusted(&self, device_hex: &str) -> Result<bool, SqliteError>;
    fn device_is_retired(&self, device_hex: &str) -> Result<bool, SqliteError>;
    fn agent_id_for_device(&self, device_hex: &str) -> Result<Option<String>, SqliteError>;
    fn verifying_key_for(&self, device_hex: &str) -> Result<Option<Vec<u8>>, SqliteError>;
    fn mesh_scope_text(&self, device_hex: &str) -> Result<Option<String>, SqliteError>;
    fn mesh_scope_for(&self, device_hex: &str) -> Result<crate::scope::MeshScope, SqliteError> {
        match self.mesh_scope_text(device_hex)? {
            Some(raw) => crate::scope::MeshScope::parse_raw(&raw).map_err(SqliteError::Other),
            None => Ok(crate::scope::MeshScope::Full),
        }
    }
    fn device_trust_source(&self, device_hex: &str) -> Result<Option<String>, SqliteError>;
    fn mark_device_trust_source(
        &self,
        device_hex: &str,
        trust_source: &str,
    ) -> Result<(), SqliteError>;
    fn trust_device_key(&self, device_hex: &str, sec1: &[u8; 33]) -> Result<bool, SqliteError>;
    fn set_mesh_scope(&self, device_hex: &str, scope: &str) -> Result<(), SqliteError>;
    fn upsert_gossiped_device_key(
        &self,
        device_hex: &str,
        sec1: &[u8; 33],
        introduced_by: &str,
    ) -> Result<bool, SqliteError>;
    fn replace_vouched_device_keys(
        &self,
        peer_hex: &str,
        devices: &[(String, [u8; 33])],
    ) -> Result<usize, SqliteError>;
    fn delete_device_vouches(&self, peer_hex: &str) -> Result<(), SqliteError>;
    fn device_ids_for_trust_source(&self, source: &str) -> Result<Vec<String>, SqliteError>;
    fn set_always_on_devices(&self, ids: &HashSet<String>) -> Result<(), SqliteError>;
    fn demote_device_trust_source_except(
        &self,
        source: &str,
        keep: &HashSet<String>,
    ) -> Result<Vec<String>, SqliteError>;
    fn demote_device_trust_source_for(
        &self,
        _source: &str,
        _device_hex: &str,
    ) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn adopt_device_label_if_empty(
        &self,
        _device_hex: &str,
        _label: &str,
    ) -> Result<(), SqliteError> {
        Ok(())
    }
    fn set_device_label(&self, _device_hex: &str, _label: &str) -> Result<(), SqliteError> {
        Ok(())
    }

    fn emit_row_upsert(&self, table: &str, pk: &str) -> Result<(), SqliteError> {
        self.emit_row_upsert_keyed(table, &[("id", pk)])
    }

    fn tunnel_username(&self) -> Option<String> {
        None
    }

    fn stored_proxy_billing_identity(
        &self,
    ) -> Result<Option<Option<ProxyBillingIdentity>>, SqliteError> {
        Ok(None)
    }

    fn import_party_folder(&self, _folder: &Path, _from_mesh: bool) -> Result<(), SqliteError> {
        Ok(())
    }

    fn remove_imported_party_definition(&self, _party_id: &str) -> Result<(), SqliteError> {
        Ok(())
    }

    fn notify_party_definitions_changed(&self) {}

    fn notify_pages_changed(&self, _slug: &str) {}

    fn reconcile_skillset_files(&self) -> Result<(), SqliteError> {
        Ok(())
    }

    fn ancillary_content_refs(&self) -> Result<Vec<String>, SqliteError> {
        Ok(Vec::new())
    }
}

pub trait MeshPoolHost: Clone + Send + Sync + 'static {
    type Db: MeshDbHost + Send + 'static;

    fn get(&self) -> Result<Self::Db, SqliteError>;
    fn data_dir(&self) -> &Path;
    fn mesh_context(&self) -> Option<Arc<MeshContext>>;
    fn with_oplog_transaction<T>(
        &self,
        label: &'static str,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError>;
    fn pool_under_pressure(&self) -> bool {
        false
    }
    fn wal_checkpoint_snapshot(&self) -> WalCheckpointSnapshot {
        WalCheckpointSnapshot::default()
    }
    fn request_wal_checkpoint(&self) {}
    fn notify_pages_changed(&self, _slug: &str) {}
}

impl<P: MeshPoolHost> MeshPoolHost for Arc<P> {
    type Db = P::Db;

    fn get(&self) -> Result<Self::Db, SqliteError> {
        (**self).get()
    }

    fn data_dir(&self) -> &Path {
        (**self).data_dir()
    }

    fn mesh_context(&self) -> Option<Arc<MeshContext>> {
        (**self).mesh_context()
    }

    fn with_oplog_transaction<T>(
        &self,
        label: &'static str,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        (**self).with_oplog_transaction(label, f)
    }

    fn pool_under_pressure(&self) -> bool {
        (**self).pool_under_pressure()
    }

    fn wal_checkpoint_snapshot(&self) -> WalCheckpointSnapshot {
        (**self).wal_checkpoint_snapshot()
    }

    fn request_wal_checkpoint(&self) {
        (**self).request_wal_checkpoint();
    }

    fn notify_pages_changed(&self, slug: &str) {
        (**self).notify_pages_changed(slug);
    }
}

/// Host callback interface for applying non-row (`trellis`) store ops and
/// post-pull hooks during the N-peer mesh pull loop.
pub trait MeshGraphApplier<P: MeshPoolHost>: Clone + Send + Sync + 'static {
    fn apply_trellis_batch(
        &self,
        pool: &Arc<P>,
        mesh: &MeshContext,
        ops: &[&SignedOp],
        preclassified: bool,
    ) -> Result<(), SqliteError>;

    fn apply_trellis_remote_with_progress(
        &self,
        pool: &Arc<P>,
        mesh: &MeshContext,
        op: &SignedOp,
    ) -> Result<bool, SqliteError>;

    fn after_party_files_pass(&self, _db: &P::Db, _data_root: &Path) {}
    fn on_avatar_blobs_hydrated(&self) {}
    fn on_conversation_blob_hydrated(&self, _conversation_id: &str) {}
    fn kick_party_wake(&self, _data_root: &Path, _pool: &Arc<P>, _mesh: &Arc<MeshContext>) {}
}
