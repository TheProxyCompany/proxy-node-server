pub use crate::net::{endpoint_has_confidential_transport, parse_mesh_peers};
use crate::{DeviceId, DeviceIdentity, HttpPullSource, RelayCursor};

use crate::mesh_sync::device_book;
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::ports;
use crate::scope::SCOPE_FULL;
use crate::sqlite::SqliteError;

pub fn admit_device_key(
    db: &impl MeshDbHost,
    peer: &DeviceId,
    sec1: &[u8; 33],
    trust_source: Option<&str>,
) -> Result<(), SqliteError> {
    let device_hex = peer.to_hex();
    if let Some(state) = db.device_admission_state(&device_hex)?
        && state.trusted
        && state.public_key.as_deref() == Some(sec1.as_slice())
        && (state.trust_source.is_none()
            || (!state.is_local && state.trust_source.as_deref() == trust_source))
    {
        return Ok(());
    }
    db.with_immediate_transaction("admit mesh device key", || {
        let was_trusted = db.device_key_is_trusted(&device_hex)?;
        let prior_trust_source = db.device_trust_source(&device_hex)?;
        let row_created = db.trust_device_key(&device_hex, sec1)?;
        if !db.device_key_is_trusted(&device_hex)? {
            return Err(SqliteError::Other(format!(
                "device trust admission refused for {device_hex}"
            )));
        }
        if !was_trusted && (row_created || prior_trust_source.as_deref() != Some("proxy.ing")) {
            db.set_mesh_scope(&device_hex, SCOPE_FULL)?;
        }
        if let Some(trust_source) = trust_source
            && (!was_trusted || prior_trust_source.as_deref() == Some(trust_source))
        {
            db.mark_device_trust_source(&device_hex, trust_source)?;
        }
        Ok(())
    })
}

/// Trust a directly-configured peer from its `/identity`, verify relay key
/// possession, and pre-stage its device gossip, returning the peer's device id.
pub async fn register_peer<P: MeshPoolHost>(
    pool: &P,
    source: &HttpPullSource,
    local_identity: &DeviceIdentity,
) -> Result<DeviceId, SqliteError> {
    let identity = source
        .fetch_identity()
        .await
        .map_err(|e| SqliteError::Other(format!("fetch peer /identity: {e}")))?;
    let peer = DeviceId::from_bytes(identity.device_id);
    let sec1 = <[u8; 33]>::try_from(identity.public_key_sec1.as_slice())
        .map_err(|_| SqliteError::Other("peer identity key is not a SEC1 point".into()))?;
    let derived = DeviceIdentity::device_id_from_sec1(&sec1)
        .map_err(|e| SqliteError::Other(format!("peer identity key is not on curve: {e}")))?;
    if derived != peer {
        return Err(SqliteError::Other(
            "peer /identity key does not derive its advertised device id".into(),
        ));
    }
    {
        let db = pool.get()?;
        admit_device_key(&db, &peer, &sec1, None)?;
    }
    source
        .fetch_relay_head(local_identity, peer, &sec1, RelayCursor::START)
        .await
        .map_err(|error| {
            SqliteError::Other(format!("peer did not prove relay key possession: {error}"))
        })?;

    if let Err(error) = device_book::learn_devices(pool, source, &peer).await {
        tracing::warn!(peer = %peer.to_hex(), %error, "mesh pull: learn_devices failed");
    }
    Ok(peer)
}

/// Whether `data_root` may join the mesh.
///
/// `PROXY_MESH_ISOLATED=1` and `PROXY_MESH_DISABLED=1` fail closed. A PR build
/// root (`~/Proxy-pr-N`) meshes iff it has joined a `proxy.ing` address.
/// `~/Proxy` always meshes; `~/Proxy-Dev`, `~/Proxy-wt-N`, or roots with
/// `PROXY_MESH_ENABLED=1` mesh only while no live `~/Proxy` sibling is running
/// on this Mac.
pub fn mesh_allowed(data_root: &std::path::Path) -> bool {
    if mesh_isolated() {
        return false;
    }
    let disabled = env_is_one("PROXY_MESH_DISABLED");
    let enabled = env_is_one("PROXY_MESH_ENABLED");
    if disabled && enabled {
        tracing::warn!("mesh: PROXY_MESH_DISABLED and PROXY_MESH_ENABLED both set; staying off");
        return false;
    }
    if disabled {
        return false;
    }
    if is_production_root(data_root) {
        return true;
    }
    if !enabled && !is_canonical_root(data_root) {
        return false;
    }
    live_production_sibling(data_root).is_none()
}

/// Pull request number for a `~/Proxy-pr-<digits>` root, or `None`.
fn pull_request_root(data_root: &std::path::Path) -> Option<u32> {
    home_relative_name(data_root)?
        .strip_prefix("Proxy-pr-")
        .filter(|suffix| !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()))
        .and_then(|suffix| suffix.parse().ok())
}

fn env_is_one(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| value == "1")
}

/// Hard quarantine flag (`PROXY_MESH_ISOLATED=1`).
pub fn mesh_isolated() -> bool {
    env_is_one("PROXY_MESH_ISOLATED")
}

/// Whether a registry request should announce this account and device.
pub fn registry_heartbeat_allowed(data_root: &std::path::Path) -> bool {
    mesh_allowed(data_root)
}

/// Subscription sharing only advertises or serves from the production `~/Proxy`
/// root under the existing mesh policy; dev, worktree, PR, and isolated roots
/// are always refused.
pub fn codex_subscription_sharing_allowed(data_root: &std::path::Path) -> bool {
    is_production_root(data_root) && mesh_allowed(data_root)
}

pub fn sibling_root_admissible(my_data_root: &std::path::Path, sibling_root: &str) -> bool {
    let sibling = std::path::Path::new(sibling_root);
    is_canonical_root(sibling) || sibling.starts_with(my_data_root)
}

pub fn live_production_sibling(my_data_root: &std::path::Path) -> Option<String> {
    ports::live_siblings(my_data_root)
        .into_iter()
        .map(|(root, _)| root)
        .find(|root| is_production_root(std::path::Path::new(root)))
}

pub fn is_production_root(data_root: &std::path::Path) -> bool {
    home_relative_name(data_root) == Some("Proxy")
}

fn is_canonical_root(data_root: &std::path::Path) -> bool {
    let Some(name) = home_relative_name(data_root) else {
        return false;
    };
    name == "Proxy"
        || name == "Proxy-Dev"
        || name
            .strip_prefix("Proxy-wt-")
            .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()))
        || pull_request_root(data_root).is_some()
}

fn home_relative_name(data_root: &std::path::Path) -> Option<&str> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
    data_root.strip_prefix(&home).ok()?.to_str()
}
