//! The person's Macs, as a machine picker lists them, and the one that is
//! always on.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use super::context::{CandidatePeer, candidate_device_id};
use super::host::MeshDbHost;
use super::party_files::{ALWAYS_ON, resolve_device};
use crate::ports;
use crate::sqlite::SqliteError;

const PHONE: &str = "phone";

/// One Mac of this person's network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Machine {
    /// Its mesh id.
    pub id: String,
    pub label: Option<String>,
    /// Whether it is this machine.
    pub local: bool,
    /// Whether it may be given the always-on role: this machine, and every
    /// one whose Proxy the registry says knows the role.
    pub ready: bool,
    /// Its id in the proxy.ing registry, once a feed has listed it.
    #[serde(skip)]
    pub registry_id: Option<String>,
}

/// The Macs a file may be sent to: this one first, then the others by label.
/// Never a phone, an agent's own identity, or another Proxy on this machine.
pub fn machines(db: &impl MeshDbHost) -> Result<Vec<Machine>, SqliteError> {
    let listed = listed_by_the_registry(db);
    let instances = instances_on_this_machine(db);
    let mut machines = Vec::new();
    for device in trusted_devices(db, &listed)? {
        let kind = listed
            .get(&device.id)
            .and_then(|listing| listing.device_kind.as_deref());
        let agent = db.agent_id_for_device(&device.id)?;
        if kind != Some(PHONE) && agent.is_none() && !instances.contains(&device.id) {
            machines.push(device);
        }
    }
    machines.sort_by_cached_key(|machine| {
        let label = machine.label.as_deref().map(str::to_lowercase);
        (!machine.local, label.is_none(), label, machine.id.clone())
    });
    Ok(machines)
}

/// The machine a file that asks for `always-on` runs on.
pub fn always_on_machine(db: &impl MeshDbHost) -> Result<Option<Machine>, SqliteError> {
    let Some(id) = resolve_device(db, ALWAYS_ON)? else {
        return Ok(None);
    };
    let devices = trusted_devices(db, &listed_by_the_registry(db))?;
    Ok(devices.into_iter().find(|device| device.id == id))
}

/// The Mac a label, an id or the start of an id stands for.
pub fn machine(db: &impl MeshDbHost, spec: &str) -> Result<Option<Machine>, SqliteError> {
    let Some(id) = resolve_device(db, spec)? else {
        return Ok(None);
    };
    Ok(machines(db)?.into_iter().find(|machine| machine.id == id))
}

/// This machine and every device this person trusts. One the mesh has not
/// reached yet goes by the label the registry gave it.
fn trusted_devices(
    db: &impl MeshDbHost,
    listed: &HashMap<String, CandidatePeer>,
) -> Result<Vec<Machine>, SqliteError> {
    let own = own_listing(db);
    let devices = trusted_rows(db)?.into_iter().map(|(id, label, local)| {
        // This Mac's registry row goes by `is_self` when its mesh key does
        // not match this Mac's mesh id: a fresh Mac whose first heartbeat
        // carried no mesh key, or one whose key moved since. Without it the
        // registry id of the very Mac being picked is unknown, and the pick
        // is refused although proxy.ing lists it.
        let listing = listed.get(&id).or_else(|| own.as_ref().filter(|_| local));
        Machine {
            ready: local || listing.is_some_and(|listing| listing.always_on_ready),
            registry_id: listing.map(|listing| listing.device_id.clone()),
            label: label.or_else(|| listing.and_then(|listing| listing.label.clone())),
            id,
            local,
        }
    });
    Ok(devices.collect())
}

fn trusted_rows(db: &impl MeshDbHost) -> Result<Vec<(String, Option<String>, bool)>, SqliteError> {
    let failed = |error| SqliteError::Other(format!("device query: {error}"));
    let conn = db.sqlite_conn();
    let mut statement = conn
        .prepare(
            "SELECT device_id, display_name, is_local FROM devices
             WHERE is_local = 1 OR trusted = 1",
        )
        .map_err(failed)?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)? != 0))
        })
        .map_err(failed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    Ok(rows)
}

/// What the last registry feed said of each device, by mesh id.
fn listed_by_the_registry(db: &impl MeshDbHost) -> HashMap<String, CandidatePeer> {
    account_listings(db)
        .into_iter()
        .filter_map(|listing| Some((mesh_id(listing.mesh_public_key_hex.as_deref()?)?, listing)))
        .collect()
}

/// The rows of the last registry feed, as proxy.ing listed them.
fn account_listings(db: &impl MeshDbHost) -> Vec<CandidatePeer> {
    let Some(mesh) = db.mesh_context() else {
        return Vec::new();
    };
    let Some(roster) = mesh.candidates.lock().ok() else {
        return Vec::new();
    };
    roster
        .iter()
        .filter(|listing| listing.account_authenticated)
        .cloned()
        .collect()
}

/// The registry row the feed marks as this Mac's own.
fn own_listing(db: &impl MeshDbHost) -> Option<CandidatePeer> {
    account_listings(db)
        .into_iter()
        .find(|listing| listing.is_self && listing.device_kind.as_deref() != Some(PHONE))
}

/// The registry id of a Mac named by its proxy.ing id (`dev_…`), the id
/// `proxy.ing` and the app show. The mesh knows the Mac by another id, so a
/// person who copies the one proxy.ing shows is answered here.
pub fn registry_mac(db: &impl MeshDbHost, named: &str) -> Option<String> {
    let named = named.trim();
    account_listings(db)
        .into_iter()
        .find(|listing| {
            listing.device_id.eq_ignore_ascii_case(named)
                && listing.device_kind.as_deref() != Some(PHONE)
        })
        .map(|listing| listing.device_id)
}

/// How many Macs this person has: this one and every trusted Mac.
pub fn mac_count(db: &impl MeshDbHost) -> Result<usize, SqliteError> {
    Ok(machines(db)?.len())
}

fn instances_on_this_machine(db: &impl MeshDbHost) -> HashSet<String> {
    ports::live_siblings(db.data_dir())
        .iter()
        .filter_map(|(_, instance)| mesh_id(&instance.mesh_public_key.to_lowercase()))
        .collect()
}

fn mesh_id(key_hex: &str) -> Option<String> {
    candidate_device_id(key_hex).map(|id| id.to_hex())
}
