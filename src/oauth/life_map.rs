use crate::address::AgentAddress;

use super::ask_proof::{AskProof, PROOF_PREFIX};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifeMapScope<'scope> {
    pub channel: &'scope str,
    pub host: &'scope str,
    pub word: &'scope str,
}

pub(crate) fn valid_channel_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

impl<'scope> LifeMapScope<'scope> {
    pub fn read(scope: Option<&'scope str>) -> Result<Option<Self>, &'static str> {
        let words = scope.unwrap_or_default().split_whitespace();
        if words.clone().any(|word| word.starts_with("contact:")) {
            return Err("Contact access is no longer available");
        }
        if !words.clone().any(|word| word.starts_with("lifemap:")) {
            return Ok(None);
        }
        let mut channel = None;
        let mut proof = None;
        for word in words {
            if word.starts_with(PROOF_PREFIX) && proof.is_none() {
                proof = Some(AskProof::parse(word).map_err(|_| "Invalid Life Map signature")?);
            } else if let Some(components) =
                word.strip_prefix("lifemap:").filter(|_| channel.is_none())
            {
                let (id, host) = components
                    .split_once(";host=")
                    .ok_or("Missing Life Map host")?;
                if !valid_channel_id(id) {
                    return Err("Invalid Life Map channel");
                }
                let address = AgentAddress::parse(host).map_err(|_| "Invalid Life Map host")?;
                if address.agent.is_some() || address.host() != host {
                    return Err("Invalid Life Map host");
                }
                channel = Some(Self {
                    channel: id,
                    host,
                    word,
                });
            } else {
                return Err("A Life Map connection cannot request other access");
            }
        }
        proof.ok_or("A Life Map connection needs a signature")?;
        Ok(channel)
    }
}
