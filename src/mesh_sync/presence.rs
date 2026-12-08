//! proxy.ing presence provider (D14), client-side only. proxy.ing today is a
//! cloudflared reverse tunnel exposing a desktop at a per-account hostname; there
//! is no device-presence registry yet. So this provider treats the account's
//! known device hostnames as the rendezvous: `advertise` is a no-op (the tunnel
//! is managed by `TunnelManager`), and `browse` probes each hostname's `/head`
//! for a live node server, reaching a desktop exactly the way ProxyMobile does.
//!
//! Named server-side follow-ups (OUT of scope, proxy-web-services): a
//! device-presence registry keyed by account, and per-device tunnel hostnames so
//! the mesh can address individual desktops instead of guessing. Until they land,
//! this degrades to "reach the configured hostnames"; LAN (mDNS) and Tailscale
//! carry the full N-mesh.

use std::time::Duration;

use crate::{LocalAdvert, PeerInfo, PresenceProvider};

use crate::sqlite::SqliteError;

/// Per-probe timeout. `reqwest::Client` has no timeout by default, so one
/// blackholed proxy.ing hostname would otherwise hang `browse` indefinitely.
/// Mirrors `proxy-node-server`'s `DEFAULT_REQUEST_TIMEOUT`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Probes a fixed set of the account's device tunnel hostnames for live nodes.
pub struct ProxyIngPresence {
    hostnames: Vec<String>,
    client: reqwest::Client,
}

impl ProxyIngPresence {
    /// `hostnames` are full base URLs, e.g. `https://desk.alice.proxy.ing`.
    pub fn new(hostnames: Vec<String>) -> Self {
        Self {
            hostnames,
            client: reqwest::Client::builder()
                .timeout(PROBE_TIMEOUT)
                .build()
                .expect("reqwest client build"),
        }
    }
}

impl PresenceProvider for ProxyIngPresence {
    type Error = SqliteError;

    async fn advertise(&self, _me: &LocalAdvert) -> Result<(), SqliteError> {
        // The reverse tunnel is brought up by TunnelManager; nothing to do here.
        Ok(())
    }

    async fn browse(&self) -> Result<Vec<PeerInfo>, SqliteError> {
        // Probe every hostname concurrently: a single blackholed host must not
        // delay the others past its own timeout.
        let probes = self.hostnames.iter().map(|base| {
            let base = base.trim_end_matches('/');
            let url = format!("{base}/head");
            async move {
                let live = self
                    .client
                    .get(&url)
                    .send()
                    .await
                    .map(|resp| resp.status().is_success())
                    .unwrap_or(false);
                live.then(|| PeerInfo {
                    device_id: None,
                    addrs: Vec::new(),
                    base_url: Some(base.to_string()),
                    source: "proxy-ing",
                })
            }
        });
        Ok(futures::future::join_all(probes)
            .await
            .into_iter()
            .flatten()
            .collect())
    }
}
