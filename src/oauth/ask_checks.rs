//! Production `.proxy.ing` public-key lookup (`ProxyIngKeys`) and replay-guarded
//! party ask verification (`AskChecks`).

use std::sync::Arc;
use std::time::Duration;

use crate::device_identity::DeviceIdentityHandle;
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::oauth::Ask;
use crate::oauth::ask_proof::{
    AskProof, AskRefusal, AskSender, KeyBook, PartyScope, Signed,
    first_sighting_conn, now, sign_with_identity, verify_party_ask_signature,
};
use crate::sqlite::SqliteError;

pub fn sign(identity: &DeviceIdentityHandle, fields: &Signed<'_>, now_secs: u64) -> AskProof {
    sign_with_identity(identity.identity(), fields, now_secs)
}

pub struct ProxyIngKeys {
    pub origin: String,
}

impl Default for ProxyIngKeys {
    fn default() -> Self {
        Self {
            origin: crate::network_env::ProxyNetworkEnv::current().api_base_url(),
        }
    }
}

impl KeyBook for ProxyIngKeys {
    fn key(&self, user: &str, key_id: &str) -> Result<Option<Vec<u8>>, String> {
        let env = crate::network_env::ProxyNetworkEnv::current();
        env.validate_outbound_url(&self.origin)?;
        let url = format!(
            "{}/v1/proxy-ing/addresses/{user}/keys/{key_id}",
            self.origin.trim_end_matches('/')
        );
        let key_id = key_id.to_string();
        std::thread::spawn(move || -> Result<Option<Vec<u8>>, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .build()
                    .map_err(|error| error.to_string())?;
                let response = env
                    .apply_staging_access_headers(
                        client.get(&url).header("accept", "application/json"),
                    )
                    .send()
                    .await
                    .map_err(|error| format!("proxy.ing did not answer: {error}"))?;
                match response.status().as_u16() {
                    404 => Ok(None),
                    200 => {
                        let body: serde_json::Value = response
                            .json()
                            .await
                            .map_err(|error| format!("proxy.ing answered no key: {error}"))?;
                        if body.get("key_id").and_then(|id| id.as_str()) != Some(key_id.as_str()) {
                            return Err("proxy.ing answered another key".to_string());
                        }
                        let key = body
                            .get("public_key")
                            .and_then(|key| key.as_str())
                            .ok_or_else(|| "proxy.ing answered no key".to_string())?;
                        hex::decode(key)
                            .map(Some)
                            .map_err(|_| "proxy.ing answered a key that is not hex".to_string())
                    }
                    status => Err(format!("proxy.ing answered {status}")),
                }
            })
        })
        .join()
        .map_err(|_| "the key lookup stopped".to_string())?
    }
}

#[derive(Clone)]
pub struct AskChecks {
    pub now: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub keys: Arc<dyn KeyBook>,
}

impl Default for AskChecks {
    fn default() -> Self {
        Self {
            now: Arc::new(now),
            keys: Arc::new(ProxyIngKeys::default()),
        }
    }
}

impl AskChecks {
    pub fn check_party_ask<P: MeshPoolHost>(
        &self,
        pool: &P,
        ask: &Ask,
        here: &str,
        party: &PartyScope,
    ) -> Result<AskSender, AskRefusal> {
        let now_secs = (self.now)();
        let (sender, proof) = verify_party_ask_signature(now_secs, &*self.keys, ask, here, party)?;
        if let Some(proof) = proof {
            let db = pool
                .get()
                .map_err(|error| AskRefusal::Unchecked(error.to_string()))?;
            if !first_sighting(&db, &proof.nonce, &proof.key_id, now_secs)
                .map_err(|error| AskRefusal::Unchecked(error.to_string()))?
            {
                return Err(AskRefusal::Replayed);
            }
        }
        Ok(sender)
    }
}

pub fn first_sighting<D: MeshDbHost>(
    db: &D,
    nonce: &str,
    key_id: &str,
    now_secs: u64,
) -> Result<bool, SqliteError> {
    first_sighting_conn(db.sqlite_conn(), nonce, key_id, now_secs)
}
