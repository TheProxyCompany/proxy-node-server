//! Cross-platform `cloudflared` tunnel process manager for `<name>.proxy.ing`.

pub mod install;

mod process;
use process::RunningCloudflared;
pub use process::{orphaned_cloudflared_pids, reap_orphaned_cloudflared, select_metrics_port};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, watch};
use tokio::task::JoinHandle;

#[derive(Clone, Serialize, Deserialize)]
pub struct TunnelConfig {
    pub id: String,
    pub username: String,
    pub tunnel_token: String,
    pub local_port: i32,
    pub metrics_port: i32,
    pub enabled: bool,
    pub updated_at: String,
}

impl std::fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("username", &self.username)
            .field("tunnel_token", &"[REDACTED]")
            .field("local_port", &self.local_port)
            .field("metrics_port", &self.metrics_port)
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

pub trait TunnelConfigSource: Send + Sync + 'static {
    fn load_config(&self) -> Result<Option<TunnelConfig>, String>;
}

#[derive(Debug, Clone)]
pub enum TunnelState {
    Stopped,
    Starting,
    Connected,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallProgress {
    pub phase: String,
    pub progress: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub state: String,
    pub error_message: Option<String>,
    pub username: Option<String>,
    pub local_port: Option<i32>,
    pub metrics_port: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install: Option<InstallProgress>,
}

const RESTART_BACKOFF_BASE: Duration = Duration::from_secs(5);
const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(120);
const MAX_RESTART_ATTEMPTS: u32 = 10;

pub fn restart_delay(attempt: u32) -> Option<Duration> {
    (1..=MAX_RESTART_ATTEMPTS)
        .contains(&attempt)
        .then(|| exponential_backoff_interval(RESTART_BACKOFF_BASE, RESTART_BACKOFF_MAX, attempt))
}

pub struct TunnelManager {
    state: RwLock<TunnelState>,
    connected_epoch: watch::Sender<u64>,
    install_state: RwLock<Option<InstallProgress>>,
    active_metrics_port: RwLock<Option<i32>>,
    lifecycle: Mutex<()>,
    child: Mutex<Option<RunningCloudflared>>,
    runtime_dir: Result<PathBuf, String>,
    owns_runtime_dir: bool,
    start_task: Mutex<Option<JoinHandle<()>>>,
    health_task: Mutex<Option<JoinHandle<()>>>,
    generation: AtomicU64,
    restart_attempts: AtomicU32,
    config_source: Arc<dyn TunnelConfigSource>,
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        if let Some(handle) = self.health_task.get_mut().take() {
            handle.abort();
        }
        if let Some(handle) = self.start_task.get_mut().take() {
            handle.abort();
        }
        self.child.get_mut().take();
        if self.owns_runtime_dir
            && let Ok(dir) = &self.runtime_dir
        {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

impl TunnelManager {
    pub fn new(config_source: Arc<dyn TunnelConfigSource>) -> Self {
        Self::build(config_source, process::instance_dir(), true)
    }

    pub fn with_runtime_dir(
        config_source: Arc<dyn TunnelConfigSource>,
        runtime_dir: PathBuf,
    ) -> Self {
        Self::build(config_source, Ok(runtime_dir), false)
    }

    fn build(
        config_source: Arc<dyn TunnelConfigSource>,
        runtime_dir: Result<PathBuf, String>,
        owns_runtime_dir: bool,
    ) -> Self {
        let (connected_epoch, _) = watch::channel(0u64);
        Self {
            runtime_dir,
            owns_runtime_dir,
            state: RwLock::new(TunnelState::Stopped),
            connected_epoch,
            install_state: RwLock::new(None),
            active_metrics_port: RwLock::new(None),
            lifecycle: Mutex::new(()),
            child: Mutex::new(None),
            start_task: Mutex::new(None),
            health_task: Mutex::new(None),
            generation: AtomicU64::new(0),
            restart_attempts: AtomicU32::new(0),
            config_source,
        }
    }

    /// Subscribe to a monotonic counter incremented on every transition into
    /// `TunnelState::Connected` (initial connect and every reconnect).
    pub fn subscribe_connected(&self) -> watch::Receiver<u64> {
        self.connected_epoch.subscribe()
    }

    pub async fn start(self: &Arc<Self>) -> Result<(), String> {
        self.restart_attempts.store(0, Ordering::Release);
        self.start_from_config(None).await
    }

    async fn start_from_config(
        self: &Arc<Self>,
        only_if_generation: Option<u64>,
    ) -> Result<(), String> {
        let generation =
            only_if_generation.unwrap_or_else(|| self.generation.load(Ordering::Acquire));
        let config = self.load_config().await;
        let _lifecycle = self.lifecycle.lock().await;
        if !self.is_current_generation(generation) {
            return Ok(());
        }
        let config = match config? {
            Some(config) => config,
            None => {
                let message = "Tunnel is not configured yet".to_string();
                self.set_state(TunnelState::Error(message.clone())).await;
                return Err(message);
            }
        };
        if config.username.trim().is_empty() {
            let message = "Tunnel config username cannot be empty".to_string();
            self.set_state(TunnelState::Error(message.clone())).await;
            return Err(message);
        }
        if config.tunnel_token.trim().is_empty() {
            let message = "Tunnel config token cannot be empty".to_string();
            self.set_state(TunnelState::Error(message.clone())).await;
            return Err(message);
        }
        if only_if_generation.is_some() && !config.enabled {
            return Ok(());
        }

        let mut start_task = self.start_task.lock().await;
        if matches!(
            *self.state.read().await,
            TunnelState::Starting | TunnelState::Connected
        ) {
            return Ok(());
        }
        let dir = match self.runtime_dir.as_ref() {
            Ok(dir) => dir.clone(),
            Err(message) => {
                self.set_state(TunnelState::Error(message.clone())).await;
                return Err(message.clone());
            }
        };
        if let Err(err) = process::ensure_private_dir(&dir) {
            let message = format!("Cannot prepare tunnel directory: {err}");
            self.set_state(TunnelState::Error(message.clone())).await;
            return Err(message);
        }
        if self.child.lock().await.is_none()
            && let Err(err) = process::sweep_stale_tokens(&dir)
        {
            let message = format!("Cannot prepare tunnel directory: {err}");
            self.set_state(TunnelState::Error(message.clone())).await;
            return Err(message);
        }
        if let Some(previous) = start_task.take() {
            previous.abort();
        }
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.set_state(TunnelState::Starting).await;

        let manager = Arc::clone(self);
        *start_task = Some(tokio::spawn(async move {
            manager.start_inner(config, generation, dir).await;
        }));

        Ok(())
    }

    async fn start_inner(self: Arc<Self>, config: TunnelConfig, generation: u64, dir: PathBuf) {
        let cloudflared_path = match self.which_cloudflared().await {
            Ok(path) => path,
            Err(err) => {
                self.set_error_if_current(generation, err).await;
                return;
            }
        };
        if !self.is_current_generation(generation) {
            return;
        }
        reap_orphaned_cloudflared(&cloudflared_path).await;
        let metrics_port = match select_metrics_port(config.metrics_port) {
            Ok(port) => port,
            Err(err) => {
                self.set_error_if_current(generation, err).await;
                return;
            }
        };
        let _lifecycle = self.lifecycle.lock().await;
        if !self.is_current_generation(generation) {
            return;
        }
        let mut slot = self.child.lock().await;
        slot.take();
        match RunningCloudflared::spawn(&cloudflared_path, metrics_port, &dir, &config.tunnel_token)
        {
            Ok(running) => *slot = Some(running),
            Err(err) => {
                self.set_error_if_current(
                    generation,
                    format!("Failed to start cloudflared: {err}"),
                )
                .await;
                return;
            }
        }
        drop(slot);

        *self.active_metrics_port.write().await = Some(metrics_port);

        {
            let mut health_guard = self.health_task.lock().await;
            if let Some(handle) = health_guard.take() {
                handle.abort();
            }
            let manager = Arc::downgrade(&self);
            *health_guard = Some(tokio::spawn(async move {
                TunnelManager::run_health_loop(manager, metrics_port, generation).await;
            }));
        }
    }

    pub async fn stop(self: &Arc<Self>) -> Result<(), String> {
        let _lifecycle = self.lifecycle.lock().await;

        let running = self.child.lock().await.take();
        let start_task = {
            let mut start_task = self.start_task.lock().await;
            self.generation.fetch_add(1, Ordering::AcqRel);
            start_task.take()
        };
        if let Some(start_task) = start_task {
            start_task.abort();
            let _ = start_task.await;
        }

        {
            let mut health_guard = self.health_task.lock().await;
            if let Some(handle) = health_guard.take() {
                handle.abort();
                let _ = handle.await;
            }
        }

        self.set_state(TunnelState::Stopped).await;
        *self.active_metrics_port.write().await = None;
        if let Some(mut running) = running {
            let child = &mut running.child;
            #[cfg(unix)]
            if let Some(pid) = child.id() {
                let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
            }
            if tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }

        Ok(())
    }

    pub async fn status(&self) -> Result<TunnelStatus, String> {
        let (state, error_message) = {
            let state = self.state.read().await;
            state_fields(&state)
        };
        let config = self.load_config().await?;
        let install = self.install_state.read().await.clone();
        let active_metrics_port = *self.active_metrics_port.read().await;

        Ok(TunnelStatus {
            state: state.to_string(),
            error_message,
            username: config.as_ref().map(|cfg| cfg.username.clone()),
            local_port: config.as_ref().map(|cfg| cfg.local_port),
            metrics_port: active_metrics_port.or(config.as_ref().map(|cfg| cfg.metrics_port)),
            install,
        })
    }

    pub(crate) async fn set_install_state(&self, progress: Option<InstallProgress>) {
        *self.install_state.write().await = progress;
    }

    fn is_current_generation(&self, generation: u64) -> bool {
        self.generation.load(Ordering::Acquire) == generation
    }

    async fn set_error_if_current(&self, generation: u64, message: String) {
        if self.is_current_generation(generation) {
            self.set_state(TunnelState::Error(message)).await;
        }
    }

    async fn load_config(&self) -> Result<Option<TunnelConfig>, String> {
        let source = Arc::clone(&self.config_source);
        tokio::task::spawn_blocking(move || source.load_config())
            .await
            .map_err(|e| format!("Failed to join tunnel config task: {}", e))?
    }

    async fn set_state(&self, state: TunnelState) -> bool {
        let mut guard = self.state.write().await;
        let became_connected =
            !matches!(*guard, TunnelState::Connected) && matches!(state, TunnelState::Connected);
        let changed = !matches!(
            (&*guard, &state),
            (TunnelState::Connected, TunnelState::Connected)
                | (TunnelState::Stopped, TunnelState::Stopped)
                | (TunnelState::Starting, TunnelState::Starting)
        );
        *guard = state;
        drop(guard);
        if became_connected {
            self.connected_epoch
                .send_modify(|epoch| *epoch = epoch.saturating_add(1));
        }
        changed
    }

    async fn run_health_loop(weak: Weak<Self>, metrics_port: i32, generation: u64) {
        let client = reqwest::Client::new();
        let ready_url = format!("http://127.0.0.1:{}/ready", metrics_port);

        const UNHEALTHY_INTERVAL_BASE: Duration = Duration::from_secs(5);
        const UNHEALTHY_INTERVAL_MAX: Duration = Duration::from_secs(60);
        const HEALTHY_INTERVAL: Duration = Duration::from_secs(60);
        let mut consecutive_probe_failures = 0_u32;

        while let Some(manager) = weak.upgrade() {
            if !manager.is_current_generation(generation) {
                break;
            }
            let child_state = {
                let mut child_guard = manager.child.lock().await;
                match child_guard.as_mut() {
                    Some(child) => match child.child.try_wait() {
                        Ok(Some(status)) => {
                            child_guard.take();
                            Some(Err(format!("cloudflared exited with status {}", status)))
                        }
                        Ok(None) => Some(Ok(())),
                        Err(err) => {
                            child_guard.take();
                            Some(Err(format!("Failed to poll cloudflared process: {}", err)))
                        }
                    },
                    None => None,
                }
            };

            match child_state {
                Some(Ok(())) => {}
                Some(Err(message)) => {
                    if !manager.is_current_generation(generation) {
                        break;
                    }
                    manager.set_state(TunnelState::Error(message)).await;
                    *manager.active_metrics_port.write().await = None;
                    manager.schedule_restart(generation);
                    break;
                }
                None => break,
            }

            drop(manager);
            let is_ready = client
                .get(&ready_url)
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false);

            let Some(manager) = weak.upgrade() else {
                return;
            };
            if !manager.is_current_generation(generation) {
                return;
            }
            let sleep_duration = if is_ready {
                consecutive_probe_failures = 0;
                manager.restart_attempts.store(0, Ordering::Release);
                manager.set_state(TunnelState::Connected).await;
                HEALTHY_INTERVAL
            } else {
                consecutive_probe_failures = consecutive_probe_failures.saturating_add(1);
                manager.set_state(TunnelState::Starting).await;
                exponential_backoff_interval(
                    UNHEALTHY_INTERVAL_BASE,
                    UNHEALTHY_INTERVAL_MAX,
                    consecutive_probe_failures,
                )
            };

            drop(manager);
            tokio::time::sleep(sleep_duration).await;
        }
    }

    fn schedule_restart(self: &Arc<Self>, generation: u64) {
        let attempt = self.restart_attempts.fetch_add(1, Ordering::AcqRel) + 1;
        let Some(delay) = restart_delay(attempt) else {
            return;
        };
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let Some(manager) = weak.upgrade() else {
                return;
            };
            let _ = manager.start_from_config(Some(generation)).await;
        });
    }
}

pub fn state_fields(state: &TunnelState) -> (&'static str, Option<String>) {
    match state {
        TunnelState::Stopped => ("stopped", None),
        TunnelState::Starting => ("starting", None),
        TunnelState::Connected => ("connected", None),
        TunnelState::Error(message) => ("error", Some(message.clone())),
    }
}

pub fn exponential_backoff_interval(
    base: Duration,
    max: Duration,
    consecutive_failures: u32,
) -> Duration {
    let exponent = consecutive_failures.saturating_sub(1).min(5);
    let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
    let interval = base.saturating_mul(multiplier);
    if interval > max { max } else { interval }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener as StdTcpListener;

    #[test]
    fn select_metrics_port_skips_busy_preferred_port() {
        let listener = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let preferred_port = listener.local_addr().unwrap().port();
        let selected_port = select_metrics_port(i32::from(preferred_port)).unwrap();

        assert_ne!(selected_port, i32::from(preferred_port));
        assert!((1..=65_535).contains(&selected_port));
    }
}
