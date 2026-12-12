//! Bounded process-local cache of foreign or endpoint-rejected Gemini
//! `thoughtSignature` tokens so failovers between Google AI Studio, Vertex AI,
//! chat-completions routes, and Proxy Credits do not pay an HTTP 400 retry on
//! every subsequent turn.

use super::wire::{GeminiPart, GeminiRequest, thought_signature};
use crate::inference::InferenceRequest;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, OnceLock};

pub(super) const SKIP_THOUGHT_SIGNATURE_VALIDATOR: &str = "skip_thought_signature_validator";
pub(super) const PROXY_CREDITS_ENDPOINT_KEY: &str = "proxy-credits|gateway";
const MAX_TRACKED_THOUGHT_SIGNATURES: usize = 4096;

struct BoundedSignatureSet {
    entries: HashSet<[u8; 16]>,
    order: VecDeque<[u8; 16]>,
}

impl BoundedSignatureSet {
    fn new() -> Self {
        Self {
            entries: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, key: [u8; 16]) {
        if !self.entries.insert(key) {
            return;
        }
        if self.order.len() >= MAX_TRACKED_THOUGHT_SIGNATURES
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key);
    }

    fn contains(&self, key: &[u8; 16]) -> bool {
        self.entries.contains(key)
    }
}

fn foreign_thought_signatures() -> &'static Mutex<BoundedSignatureSet> {
    static CACHE: OnceLock<Mutex<BoundedSignatureSet>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BoundedSignatureSet::new()))
}

fn signature_cache_key(scope: &str, endpoint_key: &str, signature: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(scope.as_bytes());
    hasher.update([0]);
    hasher.update(endpoint_key.as_bytes());
    hasher.update([0]);
    hasher.update(signature.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub fn remember_external_metadata(metadata: Option<&Value>) {
    let Some(signature) = thought_signature(metadata) else {
        return;
    };
    if signature.is_empty() || signature == SKIP_THOUGHT_SIGNATURE_VALIDATOR {
        return;
    }
    if let Ok(mut set) = foreign_thought_signatures().lock() {
        set.insert(signature_cache_key("external", "", &signature));
    }
}

pub(super) fn is_known_foreign_thought_signature(
    endpoint_key: Option<&str>,
    signature: &str,
) -> bool {
    if signature.is_empty() || signature == SKIP_THOUGHT_SIGNATURE_VALIDATOR {
        return false;
    }
    let Ok(set) = foreign_thought_signatures().lock() else {
        return false;
    };
    if set.contains(&signature_cache_key("external", "", signature)) {
        return true;
    }
    endpoint_key.is_some_and(|ep| set.contains(&signature_cache_key("rejected", ep, signature)))
}

pub(super) fn remember_rejected_thought_signatures(endpoint_key: &str, body: &GeminiRequest) {
    let Ok(mut set) = foreign_thought_signatures().lock() else {
        return;
    };
    for content in &body.contents {
        for part in &content.parts {
            match part {
                GeminiPart::FunctionCall {
                    thought_signature: Some(sig),
                    ..
                }
                | GeminiPart::Thought {
                    thought_signature: Some(sig),
                    ..
                } if !sig.is_empty() && sig != SKIP_THOUGHT_SIGNATURE_VALIDATOR => {
                    set.insert(signature_cache_key("rejected", endpoint_key, sig));
                }
                _ => {}
            }
        }
    }
}

pub(super) fn is_foreign_thought_signature_error(status: u16, error_text: &str) -> bool {
    if status != 400 {
        return false;
    }
    let lower = error_text.to_ascii_lowercase();
    lower.contains("invalid thought signature") || lower.contains("corrupted thought signature")
}

pub(super) fn retry_body_for_400(
    request: &InferenceRequest,
    initial_body: GeminiRequest,
    status: u16,
    error_text: &str,
    credential_provider: &str,
    endpoint_key: &str,
) -> Option<GeminiRequest> {
    if is_foreign_thought_signature_error(status, error_text) {
        remember_rejected_thought_signatures(endpoint_key, &initial_body);
        tracing::warn!(
            model = %request.model.name,
            credential_provider,
            "Gemini rejected foreign thought signature; retrying with validator skip placeholder"
        );
        return Some(super::build_request_for_endpoint(
            request,
            Some(endpoint_key),
            true,
        ));
    }
    if initial_body.generation_config.thinking_config.is_some()
        && super::adaptive::is_unsupported_thinking_config_error(
            status,
            error_text,
            super::parse_error_message(error_text).as_deref(),
        )
    {
        tracing::warn!(
            model = %request.model.name,
            credential_provider,
            "Gemini rejected thinkingConfig; retrying without thinkingConfig"
        );
        let mut fallback = initial_body;
        fallback.generation_config.thinking_config = None;
        return Some(fallback);
    }
    None
}
