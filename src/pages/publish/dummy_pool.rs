use crate::mesh_sync::host::DeviceAdmissionState;
use crate::sqlite::SqliteError;

#[derive(Clone)]
pub(crate) struct DummyPagesPool;
impl crate::mesh_sync::host::MeshDbHost for DummyPagesPool {
    fn sqlite_conn(&self) -> &rusqlite::Connection {
        unreachable!()
    }
    fn data_dir(&self) -> &std::path::Path {
        unreachable!()
    }
    fn mesh_context(&self) -> Option<std::sync::Arc<crate::mesh_sync::context::MeshContext>> {
        None
    }
    fn with_immediate_transaction<T>(
        &self,
        _: &'static str,
        _: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        unreachable!()
    }
    fn emit_row_upsert_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> {
        unreachable!()
    }
    fn emit_row_delete_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> {
        unreachable!()
    }
    fn publish_mesh_head(&self) {}
    fn device_admission_state(&self, _: &str) -> Result<Option<DeviceAdmissionState>, SqliteError> {
        Ok(None)
    }
    fn device_key_is_trusted(&self, _: &str) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn device_is_retired(&self, _: &str) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn agent_id_for_device(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn verifying_key_for(&self, _: &str) -> Result<Option<Vec<u8>>, SqliteError> {
        Ok(None)
    }
    fn mesh_scope_text(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn device_trust_source(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn mark_device_trust_source(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn trust_device_key(&self, _: &str, _: &[u8; 33]) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn set_mesh_scope(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn upsert_gossiped_device_key(
        &self,
        _: &str,
        _: &[u8; 33],
        _: &str,
    ) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn replace_vouched_device_keys(
        &self,
        _: &str,
        _: &[(String, [u8; 33])],
    ) -> Result<usize, SqliteError> {
        Ok(0)
    }
    fn delete_device_vouches(&self, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn device_ids_for_trust_source(&self, _: &str) -> Result<Vec<String>, SqliteError> {
        Ok(Vec::new())
    }
    fn set_always_on_devices(
        &self,
        _: &std::collections::HashSet<String>,
    ) -> Result<(), SqliteError> {
        Ok(())
    }
    fn demote_device_trust_source_except(
        &self,
        _: &str,
        _: &std::collections::HashSet<String>,
    ) -> Result<Vec<String>, SqliteError> {
        Ok(Vec::new())
    }
}
impl crate::mesh_sync::host::MeshPoolHost for DummyPagesPool {
    type Db = DummyPagesPool;
    fn get(&self) -> Result<Self::Db, SqliteError> {
        unreachable!()
    }
    fn data_dir(&self) -> &std::path::Path {
        unreachable!()
    }
    fn mesh_context(&self) -> Option<std::sync::Arc<crate::mesh_sync::context::MeshContext>> {
        None
    }
    fn with_oplog_transaction<T>(
        &self,
        _: &'static str,
        _: impl FnOnce(&rusqlite::Connection) -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        unreachable!()
    }
}
