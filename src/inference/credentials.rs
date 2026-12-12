//! Credential storage for API keys.

use crate::inference::InferenceError;
use std::collections::HashMap;
use std::collections::HashSet;
use std::env;
use std::sync::RwLock;

/// Trait for credential storage.
/// Proxy implements this with Keychain, tests use in-memory.
pub trait CredentialStore: Send + Sync {
    /// Get API key for a provider.
    fn get(&self, provider: &str) -> Option<String>;

    /// Set API key for a provider.
    fn set(&self, provider: &str, key: String) -> Result<(), InferenceError>;

    /// Remove API key for a provider.
    fn remove(&self, provider: &str) -> Result<(), InferenceError>;

    /// Check if credentials are configured for a provider.
    fn has(&self, provider: &str) -> bool {
        self.get(provider).is_some()
    }

    /// List all providers with configured credentials.
    fn list_configured(&self) -> Vec<String>;
}

/// In-memory credential store (for testing and CLI usage).
pub struct MemoryCredentialStore {
    keys: RwLock<HashMap<String, String>>,
}

impl MemoryCredentialStore {
    /// Create a new empty store.
    pub fn new() -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
        }
    }

    /// Create a store with initial credentials.
    pub fn with_credentials(credentials: Vec<(String, String)>) -> Self {
        let store = Self::new();
        for (provider, key) in credentials {
            let _ = store.set(&provider, key);
        }
        store
    }
}

impl Default for MemoryCredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn get(&self, provider: &str) -> Option<String> {
        self.keys.read().ok()?.get(provider).cloned()
    }

    fn set(&self, provider: &str, key: String) -> Result<(), InferenceError> {
        self.keys
            .write()
            .map_err(|_| InferenceError::Internal("Lock poisoned".into()))?
            .insert(provider.to_string(), key);
        Ok(())
    }

    fn remove(&self, provider: &str) -> Result<(), InferenceError> {
        self.keys
            .write()
            .map_err(|_| InferenceError::Internal("Lock poisoned".into()))?
            .remove(provider);
        Ok(())
    }

    fn list_configured(&self) -> Vec<String> {
        self.keys
            .read()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default()
    }
}

/// Environment-backed credential store (read-only).
///
/// Provider mapping:
/// - anthropic -> ANTHROPIC_API_KEY
/// - openai -> OPENAI_API_KEY
/// - google -> GOOGLE_API_KEY
/// - xai -> XAI_API_KEY
pub struct EnvCredentialStore;

impl EnvCredentialStore {
    pub fn new() -> Self {
        Self
    }
}

impl Default for EnvCredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore for EnvCredentialStore {
    fn get(&self, provider: &str) -> Option<String> {
        let env_var = provider_env_var(provider)?;
        let value = env::var(env_var).ok()?;
        let value = value.trim();
        if value.is_empty() {
            None
        } else {
            Some(value.to_string())
        }
    }

    fn set(&self, _provider: &str, _key: String) -> Result<(), InferenceError> {
        Err(InferenceError::InvalidRequest(
            "EnvCredentialStore is read-only".to_string(),
        ))
    }

    fn remove(&self, _provider: &str) -> Result<(), InferenceError> {
        Err(InferenceError::InvalidRequest(
            "EnvCredentialStore is read-only".to_string(),
        ))
    }

    fn list_configured(&self) -> Vec<String> {
        let mut providers = HashSet::new();

        for (env_var, value) in env::vars() {
            if !env_var.ends_with("_API_KEY") || value.trim().is_empty() {
                continue;
            }
            let provider = env_var.trim_end_matches("_API_KEY").to_ascii_lowercase();
            if !provider.is_empty() {
                providers.insert(provider);
            }
        }

        let mut providers = providers.into_iter().collect::<Vec<_>>();
        providers.sort();
        providers
    }
}

fn provider_env_var(provider: &str) -> Option<String> {
    let provider = provider.trim();
    if provider.is_empty() {
        return None;
    }

    if provider.eq_ignore_ascii_case("anthropic") {
        return Some("ANTHROPIC_API_KEY".to_string());
    }
    if provider.eq_ignore_ascii_case("openai") {
        return Some("OPENAI_API_KEY".to_string());
    }
    if provider.eq_ignore_ascii_case("google") {
        return Some("GOOGLE_API_KEY".to_string());
    }
    if provider.eq_ignore_ascii_case("xai") {
        return Some("XAI_API_KEY".to_string());
    }

    let normalized = provider
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string();

    if normalized.is_empty() {
        return None;
    }

    Some(format!("{}_API_KEY", normalized))
}
