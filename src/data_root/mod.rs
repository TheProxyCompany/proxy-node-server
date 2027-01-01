//! Cross-platform `~/Proxy` data-root directory bootstrap, exclusive lock,
//! `config.json` persistence, panic log hook, and subprocess environment.

pub mod hw_uuid;
pub mod portable_path;
pub mod process_env;

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum DataRootError {
    #[error("data root is already locked by running process {owner_pid}")]
    DataRootLocked { owner_pid: u32 },
    #[error("{0}")]
    Other(String),
}

/// Proxy configuration stored at `<data_root>/config.json` (`~/Proxy/config.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub onboarding: OnboardingConfig,
    #[serde(default)]
    pub sync: SyncConfig,
    #[serde(default)]
    pub snapshots: SnapshotConfig,
    #[serde(default)]
    pub finder_sidebar: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notifications_enabled: Option<bool>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default = "default_proxy_credits_first")]
    pub proxy_credits_first: bool,
    #[serde(default)]
    pub allow_agent_make_move: bool,
    #[serde(default)]
    pub allow_agent_send_text: bool,
    #[serde(default)]
    pub allow_agent_send_email: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_endpoint_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_api_token: Option<String>,
}

fn default_proxy_credits_first() -> bool {
    true
}

pub const CURRENT_ONBOARDING_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingConfig {
    #[serde(default = "current_onboarding_version")]
    pub version: u32,
    #[serde(default)]
    pub status: OnboardingStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub welcome_party_session_id: Option<String>,
}

impl Default for OnboardingConfig {
    fn default() -> Self {
        Self {
            version: CURRENT_ONBOARDING_VERSION,
            status: OnboardingStatus::default(),
            completed_at: None,
            skipped_at: None,
            welcome_party_session_id: None,
        }
    }
}

fn current_onboarding_version() -> u32 {
    CURRENT_ONBOARDING_VERSION
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStatus {
    #[default]
    NotStarted,
    Completed,
    Skipped,
}

impl OnboardingConfig {
    pub fn should_present(&self) -> bool {
        self.version < CURRENT_ONBOARDING_VERSION
            || !matches!(
                self.status,
                OnboardingStatus::Completed | OnboardingStatus::Skipped
            )
    }

    pub fn should_pause_background(&self) -> bool {
        self.completed_at.is_none()
            && self.skipped_at.is_none()
            && !matches!(
                self.status,
                OnboardingStatus::Completed | OnboardingStatus::Skipped
            )
    }
}

pub fn default_sync_base_url() -> String {
    crate::network_env::ProxyNetworkEnv::current().api_base_url()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    pub enabled: bool,
    #[serde(default = "default_sync_base_url")]
    pub base_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anon_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sync: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<String>,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: default_sync_base_url(),
            anon_key: None,
            provider: None,
            path: None,
            encrypted: false,
            last_sync: None,
            last_checked_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotConfig {
    pub auto_create: bool,
    pub retention_count: u32,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            auto_create: true,
            retention_count: 30,
        }
    }
}

impl ProxyConfig {
    pub fn new_first_run() -> Self {
        Self::new_first_run_with(|| None)
    }

    pub fn new_first_run_with(host_device_id: impl FnOnce() -> Option<String>) -> Self {
        let device_id = host_device_id()
            .or_else(hw_uuid::hardware_uuid)
            .unwrap_or_else(|| {
                tracing::warn!(
                    "failed to read platform hardware UUID, falling back to random UUID"
                );
                Uuid::new_v4().to_string()
            });
        Self {
            device_id,
            created_at: Utc::now().to_rfc3339(),
            onboarding: OnboardingConfig::default(),
            sync: SyncConfig::default(),
            snapshots: SnapshotConfig::default(),
            finder_sidebar: false,
            notifications_enabled: Some(true),
            timezone: iana_time_zone::get_timezone().ok(),
            proxy_credits_first: default_proxy_credits_first(),
            allow_agent_make_move: false,
            allow_agent_send_text: false,
            allow_agent_send_email: false,
            push_endpoint_url: None,
            push_api_token: None,
        }
    }
}

/// Panic evidence that outlives log rotation, under `<data_root>/logs/panics.log`.
pub const PANIC_LOG_NAME: &str = "panics.log";

fn record_panic(panic_log: &Path, payload: &str, location: &str) {
    let thread = std::thread::current();
    let thread_name = thread.name().unwrap_or("unnamed").to_string();
    let backtrace = std::backtrace::Backtrace::force_capture().to_string();

    if let Some(dir) = panic_log.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let record = format!(
        "--- {} thread={} at {}\n{}\n{}\n",
        chrono::Utc::now().to_rfc3339(),
        thread_name,
        location,
        payload,
        backtrace
    );
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(panic_log)
    {
        use std::io::Write as _;
        let _ = file.write_all(record.as_bytes());
    }

    tracing::error!(%payload, %location, %thread_name, %backtrace, "Panic");
}

fn report_panic(panic_log: &Path, info: &std::panic::PanicHookInfo<'_>) {
    let payload = info
        .payload()
        .downcast_ref::<&str>()
        .map(|payload| payload.to_string())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string());
    let location = info
        .location()
        .map(|location| location.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    record_panic(panic_log, &payload, &location);
}

pub fn install_panic_logging_hook(data_root: &Path) {
    static HOOK: std::sync::Once = std::sync::Once::new();
    let panic_log = data_root.join("logs").join(PANIC_LOG_NAME);
    HOOK.call_once(move || {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            report_panic(&panic_log, info);
            previous(info);
        }));
    });
}

/// Take the exclusive per-data-root non-blocking lock on `<data_root>/proxy.lock`.
pub fn acquire_data_root_lock(path: &Path) -> Result<fs::File, DataRootError> {
    use std::io::{Read, Write};

    let lock_path = path.join("proxy.lock");
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| {
            DataRootError::Other(format!("Failed to open {}: {}", lock_path.display(), e))
        })?;

    #[cfg(unix)]
    let locked = {
        use std::os::fd::AsRawFd;
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    };
    #[cfg(not(unix))]
    let locked = file.try_lock().is_ok();

    if !locked {
        let mut contents = String::new();
        let _ = file.read_to_string(&mut contents);
        let owner_pid = contents.trim().parse::<u32>().unwrap_or(0);
        tracing::warn!(
            owner_pid,
            lock = %lock_path.display(),
            "data root is owned by a live instance; refusing to start"
        );
        return Err(DataRootError::DataRootLocked { owner_pid });
    }

    let _ = file.set_len(0);
    let _ = write!(file, "{}", std::process::id());
    let _ = file.flush();
    Ok(file)
}

/// Resolve the default Proxy node data root (`$PROXY_DATA_ROOT`, or `~/Proxy`).
pub fn default_data_root() -> PathBuf {
    if let Some(explicit) = std::env::var_os("PROXY_DATA_ROOT")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Proxy")
}

/// Ensure the `~/Proxy/` directory structure exists for a Proxy node.
pub fn ensure_directory_structure(path: &Path) -> Result<(), DataRootError> {
    fs::create_dir_all(path)
        .map_err(|e| DataRootError::Other(format!("Failed to create data directory: {}", e)))?;

    let subdirs = [
        "agents",
        "graph",
        "content",
        "snapshots",
        "changesets/inbox",
        "changesets/outbox",
        "changesets/applied",
        "exports",
        "events",
        "hooks",
        "skills",
        "prompts",
        "widgets",
    ];

    for subdir in subdirs {
        let dir_path = path.join(subdir);
        fs::create_dir_all(&dir_path)
            .map_err(|e| DataRootError::Other(format!("Failed to create {}: {}", subdir, e)))?;
    }

    Ok(())
}

/// Load `<data_root>/config.json` or create it on first run.
pub fn load_or_create_config(path: &Path) -> Result<ProxyConfig, DataRootError> {
    load_or_create_config_with(path, || None)
}

/// Load `<data_root>/config.json` or create it on first run using `host_device_id`
/// when a device identity needs to be initialized.
pub fn load_or_create_config_with(
    path: &Path,
    host_device_id: impl FnOnce() -> Option<String>,
) -> Result<ProxyConfig, DataRootError> {
    let config_path = path.join("config.json");

    let config = if config_path.exists() {
        let content = fs::read_to_string(&config_path)
            .map_err(|e| DataRootError::Other(format!("Failed to read config.json: {}", e)))?;
        let mut config: ProxyConfig = serde_json::from_str(&content)
            .map_err(|e| DataRootError::Other(format!("Failed to parse config.json: {}", e)))?;

        let stale_hosts = [
            "https://eden.theproxycompany.com",
            "https://proxy.theproxycompany.com",
        ];
        let stale_host = stale_hosts.contains(&config.sync.base_url.trim_end_matches('/'));
        let missing_id = config.device_id.trim().is_empty();
        let missing_date = config.created_at.trim().is_empty();
        if !(stale_host || missing_id || missing_date) {
            return Ok(config);
        }
        if missing_id || missing_date {
            let defaults = ProxyConfig::new_first_run_with(host_device_id);
            if missing_id {
                config.device_id = defaults.device_id;
            }
            if missing_date {
                config.created_at = defaults.created_at;
            }
        }
        if stale_host {
            config.sync.base_url = default_sync_base_url();
        }
        config
    } else {
        ProxyConfig::new_first_run_with(host_device_id)
    };
    write_config_atomic(path, &config)?;
    Ok(config)
}

pub fn write_config_atomic(data_dir: &Path, config: &ProxyConfig) -> Result<(), DataRootError> {
    use std::io::Write;

    let bytes = serde_json::to_vec_pretty(config)
        .map_err(|error| DataRootError::Other(format!("Failed to serialize config: {error}")))?;
    let write = || -> std::io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(data_dir)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(data_dir.join("config.json"))?;
        Ok(())
    };
    write().map_err(|error| DataRootError::Other(format!("Failed to write config.json: {error}")))
}

pub fn is_first_run(data_dir: &str) -> bool {
    !PathBuf::from(data_dir).join("config.json").exists()
}

pub fn should_present_onboarding(data_dir: &str) -> bool {
    let config_path = PathBuf::from(data_dir).join("config.json");
    let Ok(content) = fs::read_to_string(&config_path) else {
        return true;
    };
    let Ok(config) = serde_json::from_str::<ProxyConfig>(&content) else {
        return true;
    };
    config.onboarding.should_present()
}

const TIMESTAMP_KEYS: &[&str] = &["timestamp", "created_at", "made_at"];

pub fn localize_walk(value: &mut serde_json::Value, tz: chrono_tz::Tz) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if TIMESTAMP_KEYS.contains(&key.as_str()) {
                    if let Some(s) = val.as_str()
                        && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s)
                    {
                        *val = serde_json::Value::String(dt.with_timezone(&tz).to_rfc3339());
                    }
                } else {
                    localize_walk(val, tz);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                localize_walk(item, tz);
            }
        }
        _ => {}
    }
}
