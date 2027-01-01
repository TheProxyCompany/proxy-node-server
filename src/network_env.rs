//! Canonical Proxy network environment (Live vs Staging) and hard production fence.
//!
//! When a build or test harness runs in staging mode (`PROXY_NETWORK_ENV=staging`,
//! `PROXY_ENV=staging`, `PROXY_PR_ISOLATED=1`, or `PROXY_QA_FIRST_RUN=1`), every
//! address, registry, sync, mesh, OAuth, and Proxy Credits call routes to
//! `*.staging.proxy.ing` and `api.staging.theproxycompany.com`, Keychain items
//! use `staging.`-prefixed accounts, and any accidental outbound call to
//! production `*.proxy.ing` or `api.theproxycompany.com` fails immediately.

pub const LIVE_ADDRESS_DOMAIN: &str = "proxy.ing";
pub const STAGING_ADDRESS_DOMAIN: &str = "staging.proxy.ing";

pub const LIVE_API_BASE_URL: &str = "https://api.theproxycompany.com";
pub const STAGING_API_BASE_URL: &str = "https://api.staging.theproxycompany.com";

pub const LIVE_WEB_ORIGIN: &str = "https://proxy.ing";
pub const STAGING_WEB_ORIGIN: &str = "https://staging.proxy.ing";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyNetworkEnv {
    Live,
    Staging,
}

impl ProxyNetworkEnv {
    pub fn from_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "staging" | "stage" | "qa" | "preview" => Some(Self::Staging),
            "live" | "prod" | "production" => Some(Self::Live),
            _ => None,
        }
    }

    pub fn from_vars(
        network_env: Option<&str>,
        proxy_env: Option<&str>,
        pr_isolated: Option<&str>,
        qa_first_run: Option<&str>,
    ) -> Self {
        if let Some(explicit) = network_env.and_then(Self::from_label) {
            return explicit;
        }
        if let Some(explicit) = proxy_env.and_then(Self::from_label) {
            return explicit;
        }
        if is_truthy(pr_isolated) || is_truthy(qa_first_run) {
            return Self::Staging;
        }
        Self::Live
    }

    pub fn current() -> Self {
        Self::from_vars(
            std::env::var("PROXY_NETWORK_ENV").ok().as_deref(),
            std::env::var("PROXY_ENV").ok().as_deref(),
            std::env::var("PROXY_PR_ISOLATED").ok().as_deref(),
            std::env::var("PROXY_QA_FIRST_RUN").ok().as_deref(),
        )
    }

    pub const fn is_staging(self) -> bool {
        matches!(self, Self::Staging)
    }

    pub const fn address_domain(self) -> &'static str {
        match self {
            Self::Live => LIVE_ADDRESS_DOMAIN,
            Self::Staging => STAGING_ADDRESS_DOMAIN,
        }
    }

    pub const fn default_api_base_url(self) -> &'static str {
        match self {
            Self::Live => LIVE_API_BASE_URL,
            Self::Staging => STAGING_API_BASE_URL,
        }
    }

    pub const fn web_origin(self) -> &'static str {
        match self {
            Self::Live => LIVE_WEB_ORIGIN,
            Self::Staging => STAGING_WEB_ORIGIN,
        }
    }

    /// Resolves the API base URL, enforcing the outbound production fence in staging.
    pub fn checked_api_base_url(self) -> Result<String, String> {
        self.checked_api_base_url_with(
            std::env::var("PROXY_API_BASE_URL").ok().as_deref(),
            std::env::var("PROXY_ING_API_URL").ok().as_deref(),
        )
    }

    pub fn checked_api_base_url_with(
        self,
        api_override: Option<&str>,
        ing_override: Option<&str>,
    ) -> Result<String, String> {
        let candidate = api_override
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .or_else(|| ing_override.map(str::trim).filter(|v| !v.is_empty()))
            .unwrap_or_else(|| self.default_api_base_url())
            .trim_end_matches('/')
            .to_string();
        self.validate_outbound_url(&candidate)?;
        Ok(candidate)
    }

    /// Infallible API base URL helper for default configs; falls back to the
    /// canonical environment base URL if an override fails validation.
    pub fn api_base_url(self) -> String {
        self.checked_api_base_url()
            .unwrap_or_else(|_| self.default_api_base_url().to_string())
    }

    pub fn keychain_account(self, base_account: &str) -> String {
        match self {
            Self::Live => base_account.to_string(),
            Self::Staging => {
                if base_account.starts_with("staging.") {
                    base_account.to_string()
                } else {
                    format!("staging.{base_account}")
                }
            }
        }
    }

    /// Hard client fence: in Staging mode, refuses any outbound request targeting
    /// production `api.theproxycompany.com`, `proxy.ing`, or `<name>.proxy.ing`
    /// while permitting `api.staging.theproxycompany.com`, `staging.proxy.ing`,
    /// `<name>.staging.proxy.ing`, and loopback harnesses.
    pub fn validate_outbound_url(self, url: &str) -> Result<(), String> {
        if !self.is_staging() {
            return Ok(());
        }
        let Some(host) = extract_url_host(url) else {
            return Err(format!(
                "staging/QA build refused malformed outbound URL: {url}"
            ));
        };
        if matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
            return Ok(());
        }
        if host == "api.theproxycompany.com" || host == "proxy.ing" || host == "www.proxy.ing" {
            return Err(format!(
                "staging/QA build refused outbound production request to {host}; use api.staging.theproxycompany.com or *.staging.proxy.ing"
            ));
        }
        if host.ends_with(".proxy.ing")
            && host != "staging.proxy.ing"
            && !host.ends_with(".staging.proxy.ing")
        {
            return Err(format!(
                "staging/QA build refused outbound production address request to {host}; use <name>.staging.proxy.ing"
            ));
        }
        Ok(())
    }

    /// Optional Cloudflare Access service-token headers for headless QA clients.
    pub fn staging_access_headers(self) -> Option<(String, String)> {
        if !self.is_staging() {
            return None;
        }
        let id = non_empty_env("PROXY_CF_ACCESS_CLIENT_ID")
            .or_else(|| non_empty_env("CF_ACCESS_CLIENT_ID"))?;
        let secret = non_empty_env("PROXY_CF_ACCESS_CLIENT_SECRET")
            .or_else(|| non_empty_env("CF_ACCESS_CLIENT_SECRET"))?;
        Some((id, secret))
    }

    #[cfg(feature = "pull-http")]
    pub fn apply_staging_access_headers(
        self,
        builder: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        if let Some((client_id, client_secret)) = self.staging_access_headers() {
            builder
                .header("cf-access-client-id", client_id)
                .header("cf-access-client-secret", client_secret)
        } else {
            builder
        }
    }
}

fn is_truthy(raw: Option<&str>) -> bool {
    raw.is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = ["https://", "http://", "wss://", "ws://"]
        .into_iter()
        .find_map(|scheme| trimmed.strip_prefix(scheme))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        &host_port[..=end]
    } else {
        host_port.split(':').next()?
    };
    let lowered = host.trim().to_ascii_lowercase();
    (!lowered.is_empty()).then_some(lowered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_network_env_from_flags_and_overrides() {
        assert_eq!(
            ProxyNetworkEnv::from_vars(None, None, None, None),
            ProxyNetworkEnv::Live
        );
        assert_eq!(
            ProxyNetworkEnv::from_vars(None, None, Some("1"), None),
            ProxyNetworkEnv::Staging
        );
        assert_eq!(
            ProxyNetworkEnv::from_vars(None, None, None, Some("1")),
            ProxyNetworkEnv::Staging
        );
        assert_eq!(
            ProxyNetworkEnv::from_vars(Some("live"), None, Some("1"), Some("1")),
            ProxyNetworkEnv::Live
        );
        assert_eq!(
            ProxyNetworkEnv::from_vars(Some("staging"), None, None, None),
            ProxyNetworkEnv::Staging
        );
    }

    #[test]
    fn staging_fence_refuses_production_hosts_and_allows_staging_or_loopback() {
        let staging = ProxyNetworkEnv::Staging;
        assert!(
            staging
                .validate_outbound_url(
                    "https://api.theproxycompany.com/v1/proxy-ing/usernames/validate"
                )
                .is_err()
        );
        assert!(
            staging
                .validate_outbound_url("https://jack.proxy.ing/client/v1/threads")
                .is_err()
        );
        assert!(staging.validate_outbound_url("https://proxy.ing").is_err());
        assert!(
            staging
                .checked_api_base_url_with(Some("https://api.theproxycompany.com"), None)
                .is_err()
        );

        assert!(
            staging
                .validate_outbound_url(
                    "https://api.staging.theproxycompany.com/v1/proxy-ing/devices/authorize"
                )
                .is_ok()
        );
        assert!(
            staging
                .validate_outbound_url("https://qa-host.staging.proxy.ing/client/v1/threads")
                .is_ok()
        );
        assert!(
            staging
                .validate_outbound_url("https://staging.proxy.ing")
                .is_ok()
        );
        assert!(
            staging
                .validate_outbound_url("http://127.0.0.1:51732/v1/health")
                .is_ok()
        );
    }

    #[test]
    fn staging_address_grammar_and_keychain_accounts_never_touch_live() {
        let live = ProxyNetworkEnv::Live;
        let staging = ProxyNetworkEnv::Staging;

        let addr = crate::address::AgentAddress::parse_in("qa-host", staging).unwrap();
        assert_eq!(addr.host_in(staging), "qa-host.staging.proxy.ing");
        assert_eq!(addr.origin_in(staging), "https://qa-host.staging.proxy.ing");

        let explicit = crate::address::AgentAddress::parse_in(
            "https://qa-peer.staging.proxy.ing/claude",
            staging,
        )
        .unwrap();
        assert_eq!(explicit.user, "qa-peer");
        assert_eq!(explicit.agent.as_deref(), Some("claude"));

        let prod_err =
            crate::address::AgentAddress::parse_in("jack.proxy.ing", staging).unwrap_err();
        assert!(matches!(
            prod_err,
            crate::address::AddressError::ProductionAddressInStaging(_)
        ));

        assert_eq!(
            live.keychain_account("proxy.ing.device-key.jack"),
            "proxy.ing.device-key.jack"
        );
        assert_eq!(
            staging.keychain_account("proxy.ing.device-key.qa-host"),
            "staging.proxy.ing.device-key.qa-host"
        );
    }
}
