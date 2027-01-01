//! Production `.proxy.ing` public-key lookup (`ProxyIngKeys`) and replay-guarded
//! party ask verification (`AskChecks`).

use std::sync::Arc;
use std::time::Duration;

use crate::device_identity::DeviceIdentityHandle;
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::oauth::Ask;
use crate::oauth::ask_proof::{
    AskProof, AskRefusal, AskSender, KeyBook, PROXY_ING_API, PartyScope, Signed,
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
            origin: std::env::var("PROXY_ING_API_URL")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| PROXY_ING_API.to_string()),
        }
    }
}

impl KeyBook for ProxyIngKeys {
    fn key(&self, user: &str, key_id: &str) -> Result<Option<Vec<u8>>, String> {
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
                let response = reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .build()
                    .map_err(|error| error.to_string())?
                    .get(&url)
                    .header("accept", "application/json")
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
    pub fn check_life_map_ask<P: MeshPoolHost>(
        &self,
        pool: &P,
        ask: &Ask,
        here: &str,
        channel: &super::life_map::LifeMapScope<'_>,
    ) -> Result<AskSender, AskRefusal> {
        let now_secs = (self.now)();
        let (sender, proof) = self.verify_life_map_ask(ask, here, channel, now_secs)?;
        self.record_proof(pool, &proof, now_secs)?;
        Ok(sender)
    }

    pub fn verify_life_map_ask(
        &self,
        ask: &Ask,
        here: &str,
        channel: &super::life_map::LifeMapScope<'_>,
        now_secs: u64,
    ) -> Result<(AskSender, AskProof), AskRefusal> {
        if ask.redirect_uri != format!("https://{}/oauth/lifemap-callback", channel.host) {
            return Err(AskRefusal::Malformed(
                "the return address is not the host of the Life Map".into(),
            ));
        }
        let recipient = super::ask_proof::recipient(here, "proxy");
        let fields = Signed {
            to: &recipient,
            from: channel.host,
            kind: super::ask_proof::KIND_LIFE_MAP,
            scope: channel.word,
            redirect_uri: &ask.redirect_uri,
            code_challenge: &ask.code_challenge,
        };
        super::ask_proof::verify_ask_signature(now_secs, &*self.keys, ask.scope.as_deref(), &fields)
    }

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
            self.record_proof(pool, &proof, now_secs)?;
        }
        Ok(sender)
    }

    fn record_proof<P: MeshPoolHost>(
        &self,
        pool: &P,
        proof: &AskProof,
        now_secs: u64,
    ) -> Result<(), AskRefusal> {
        let db = pool
            .get()
            .map_err(|error| AskRefusal::Unchecked(error.to_string()))?;
        if !first_sighting(&db, &proof.nonce, &proof.key_id, now_secs)
            .map_err(|error| AskRefusal::Unchecked(error.to_string()))?
        {
            return Err(AskRefusal::Replayed);
        }
        Ok(())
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
