//! [`DeviceBook`] adapter over `ProxyDbPool`, delegating SQLite key queries and
//! `/devices` verification to `proxy_node_server::sqlite::device_book`.

use crate::sqlite::device_book::{
    load_registry_conn, relayable_keyed_devices, verified_device_entries,
};
use crate::{DeviceBook, DeviceId, DeviceIdentity, DeviceRegistry, HttpPullSource};

use super::context::MeshContext;
use super::host::{MeshDbHost, MeshPoolHost};
use crate::sqlite::SqliteError;

#[derive(Clone)]
pub struct NodeDeviceBook<P: MeshPoolHost> {
    pool: P,
}

impl<P: MeshPoolHost> NodeDeviceBook<P> {
    pub fn new(pool: P) -> Self {
        Self { pool }
    }
}

impl<P: MeshPoolHost> DeviceBook for NodeDeviceBook<P> {
    fn known_devices(&self) -> Vec<(DeviceId, [u8; 33])> {
        self.try_known_devices().unwrap_or_default()
    }

    fn try_known_devices(&self) -> Result<Vec<(DeviceId, [u8; 33])>, String> {
        let db = self.pool.get().map_err(|error| error.to_string())?;
        relayable_keyed_devices(db.sqlite_conn()).map_err(|error| error.to_string())
    }

    fn try_key_for_device(&self, id: &DeviceId) -> Result<Option<[u8; 33]>, String> {
        let db = self.pool.get().map_err(|error| error.to_string())?;
        if !db
            .device_key_is_trusted(&id.to_hex())
            .map_err(|error| error.to_string())?
        {
            return Ok(None);
        }
        let Some(key) = db
            .verifying_key_for(&id.to_hex())
            .map_err(|error| error.to_string())?
        else {
            return Ok(None);
        };
        let sec1 = <[u8; 33]>::try_from(key.as_slice())
            .map_err(|_| "mesh caller key is not compressed SEC1".to_string())?;
        if DeviceIdentity::device_id_from_sec1(&sec1).ok().as_ref() != Some(id) {
            return Err("mesh caller key does not derive its device id".to_string());
        }
        Ok(Some(sec1))
    }
}

pub fn load_registry(pool: &impl MeshPoolHost) -> Result<DeviceRegistry, SqliteError> {
    let db = pool.get()?;
    load_registry_conn(db.sqlite_conn(), None)
}

pub fn load_registry_for_peer(
    pool: &impl MeshPoolHost,
    peer: &DeviceId,
) -> Result<DeviceRegistry, SqliteError> {
    let db = pool.get()?;
    load_registry_conn(db.sqlite_conn(), Some(&peer.to_hex()))
}

pub async fn learn_devices(
    pool: &impl MeshPoolHost,
    source: &HttpPullSource,
    peer: &DeviceId,
) -> Result<usize, SqliteError> {
    let resp = source
        .fetch_devices()
        .await
        .map_err(|e| SqliteError::Other(format!("fetch /devices: {e}")))?;
    let introduced_by = peer.to_hex();
    let db = pool.get()?;
    let mut learned = 0;
    for (id_hex, sec1) in verified_device_entries(&resp.devices) {
        if db.upsert_gossiped_device_key(&id_hex, &sec1, &introduced_by)? {
            learned += 1;
        }
    }
    Ok(learned)
}

pub async fn learn_attested_devices<P: MeshPoolHost>(
    pool: &P,
    source: &HttpPullSource,
    peer: &DeviceId,
    peer_sec1: &[u8; 33],
    mesh: &MeshContext,
) -> Result<usize, SqliteError> {
    let resp = source
        .fetch_attested_devices(*peer, peer_sec1)
        .await
        .map_err(|e| SqliteError::Other(format!("fetch attested /devices: {e}")))?;
    let devices = verified_device_entries(&resp.devices);
    let peer_hex = peer.to_hex();
    let lost_authority = || {
        SqliteError::Other(format!(
            "peer {peer_hex} lost mesh authority during device-book fetch"
        ))
    };
    if mesh
        .vouched_keys
        .lock()
        .map_err(|_| SqliteError::Busy("database is locked".into()))?
        .get(peer)
        != Some(peer_sec1)
    {
        return Err(lost_authority());
    }
    let store_pool = pool.clone();
    let store_peer = peer_hex.clone();
    let stored = tokio::task::spawn_blocking(move || -> Result<usize, SqliteError> {
        store_pool
            .get()?
            .replace_vouched_device_keys(&store_peer, &devices)
    })
    .await
    .map_err(|error| SqliteError::Other(format!("store attested devices task: {error}")))??;
    if mesh
        .vouched_keys
        .lock()
        .map_err(|_| SqliteError::Busy("database is locked".into()))?
        .get(peer)
        != Some(peer_sec1)
    {
        let delete_pool = pool.clone();
        let delete_peer = peer_hex.clone();
        tokio::task::spawn_blocking(move || -> Result<(), SqliteError> {
            delete_pool.get()?.delete_device_vouches(&delete_peer)
        })
        .await
        .map_err(|error| SqliteError::Other(format!("delete device vouches task: {error}")))??;
        return Err(lost_authority());
    }
    Ok(stored)
}

/// Refresh a peer's live harness-session inventory from its `/sessions` route.
pub async fn refresh_peer_sessions(
    client: &reqwest::Client,
    mesh: &MeshContext,
    peer: &DeviceId,
    base_url: &str,
) {
    let value = match client
        .get(format!("{base_url}/sessions"))
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.json::<serde_json::Value>().await {
            Ok(value) => value,
            Err(_) => return,
        },
        _ => return,
    };
    if let Ok(mut sessions) = mesh.sessions.lock() {
        sessions.insert(*peer, value);
    }
}
