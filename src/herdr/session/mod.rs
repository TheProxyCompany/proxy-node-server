//! Persistent Herdr PTY session manager for external CLI harnesses (`claude-code`, `codex`, `hermes`, `opencode`, `pi`).
//!
//! Replaces `tmux_agent` shell-outs with an in-process Herdr `PtyIoActor` + `detect`
//! state machine so hosted CLI sessions stay alive in `Grand Central` on the owner
//! Mac Studio and report `Idle` / `Working` / `Blocked` accurately.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::watch;

use super::agent_resume::{self, AgentSessionRef};
use super::detect::{self, Agent, AgentDetection, AgentState};
use super::pty::{
    PtyIoActor, PtyIoActorConfig, PtyIoActorHandle, PtyReadResult, spawn_pty_process,
};
use super::screen::ScreenBuffer;
#[derive(Debug, thiserror::Error)]
pub enum HerdrError {
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Other(String),
}

const DEFAULT_ROWS: u16 = 40;
const DEFAULT_COLS: u16 = 120;
const READY_TIMEOUT: Duration = Duration::from_secs(60);
const SUBMIT_ENTER_DELAY: Duration = Duration::from_millis(120);

pub struct HostedPtySession {
    pub key: String,
    pub agent: Agent,
    pub source_id: String,
    pub cwd: PathBuf,
    pub(crate) handle: PtyIoActorHandle,
    pub child: Mutex<Child>,
    pub screen: Arc<Mutex<ScreenBuffer>>,
    pub last_activity: Mutex<Instant>,
    output_seq: Arc<AtomicU64>,
    output_tx: watch::Sender<u64>,
    reader_exited: Arc<AtomicBool>,
}

impl HostedPtySession {
    pub fn pid(&self) -> Option<u32> {
        self.child.lock().ok().map(|child| child.id())
    }

    pub fn is_alive(&self) -> bool {
        if self.reader_exited.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut child) = self.child.lock() else {
            return false;
        };
        matches!(child.try_wait(), Ok(None))
    }

    pub fn subscribe_updates(&self) -> watch::Receiver<u64> {
        self.output_tx.subscribe()
    }

    pub fn output_sequence(&self) -> u64 {
        self.output_seq.load(Ordering::Acquire)
    }

    pub fn detection(&self) -> AgentDetection {
        let Ok(screen) = self.screen.lock() else {
            return AgentDetection {
                state: AgentState::Unknown,
                skip_state_update: false,
                visible_idle: false,
                visible_blocker: false,
                visible_working: false,
            };
        };
        let text = screen.snapshot();
        detect::detect_agent_with_osc(
            Some(self.agent),
            &text,
            screen.osc_title(),
            screen.osc_progress(),
        )
    }

    pub fn snapshot_text(&self) -> String {
        self.screen.lock().map(|s| s.snapshot()).unwrap_or_default()
    }

    pub fn resize(&self, rows: u16, cols: u16) {
        self.handle
            .resize(rows.max(24), cols.max(80), 0, 0, Vec::new());
    }

    pub fn send_raw_bytes(&self, bytes: &[u8]) -> Result<(), HerdrError> {
        self.handle.validate_input_submission(bytes).map_err(|e| {
            HerdrError::InvalidArgument(format!("PTY input validation failed: {e}"))
        })?;
        self.handle
            .try_write_user_input(Bytes::copy_from_slice(bytes))
            .map_err(|e| HerdrError::Other(format!("PTY raw write failed: {e}")))?;
        self.handle.write_terminal_response(|| None);
        if let Ok(mut last) = self.last_activity.lock() {
            *last = Instant::now();
        }
        Ok(())
    }

    pub fn interrupt(&self) -> Result<(), HerdrError> {
        // Send Esc first for TUI harnesses (Claude Code / OpenCode), then SIGINT to foreground pgid.
        let _ = self
            .handle
            .try_write_user_input(Bytes::from_static(b"\x1b"));
        if let Some(pgid) = self.handle.foreground_process_group_id() {
            unsafe {
                let _ = libc::killpg(pgid as libc::pid_t, libc::SIGINT);
            }
        } else if let Some(pid) = self.pid() {
            unsafe {
                let _ = libc::kill(pid as libc::pid_t, libc::SIGINT);
            }
        }
        Ok(())
    }

    pub fn shutdown(&self) -> bool {
        self.handle.shutdown();
        let Ok(mut child) = self.child.lock() else {
            return false;
        };
        let pid = child.id() as libc::pid_t;
        if pid <= 0 {
            let _ = child.kill();
            let _ = child.wait();
            return true;
        }
        unsafe {
            let _ = libc::killpg(pid, libc::SIGTERM);
        }
        let _ = child.kill();
        let _ = child.wait();

        if wait_for_pgid_exit(pid, Duration::from_millis(250)) {
            return true;
        }
        unsafe {
            let _ = libc::killpg(pid, libc::SIGKILL);
        }
        wait_for_pgid_exit(pid, Duration::from_secs(2))
    }

    pub fn export_handoff_fd(&self) -> Result<i32, HerdrError> {
        self.handle
            .begin_handoff(Duration::from_secs(2))
            .map_err(|e| HerdrError::Other(format!("PTY handoff begin failed: {e}")))?;
        match self.handle.duplicate_for_handoff() {
            Ok(fd) => {
                let _ = self.handle.release_after_commit();
                Ok(fd)
            }
            Err(err) => {
                let _ = self.handle.rollback_handoff();
                self.handle
                    .nudge_child_redraw_after_handoff(DEFAULT_ROWS, DEFAULT_COLS, 0, 0);
                Err(HerdrError::Other(format!("PTY handoff dup failed: {err}")))
            }
        }
    }

    pub fn wait_until_ready(
        &self,
        timeout: Duration,
        ready_markers: &[String],
    ) -> Result<(), HerdrError> {
        let started = Instant::now();
        while started.elapsed() < timeout {
            if !self.is_alive() {
                return Err(HerdrError::Other(format!(
                    "Hosted {} PTY session '{}' exited before becoming ready",
                    detect::agent_label(self.agent),
                    self.source_id
                )));
            }
            if self.matches_ready(ready_markers) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        Err(HerdrError::Other(format!(
            "Timed out waiting for hosted {} PTY session '{}' to become input-ready.\n\nCaptured screen:\n{}",
            detect::agent_label(self.agent),
            self.source_id,
            self.snapshot_text()
        )))
    }

    pub async fn wait_until_ready_async(
        &self,
        timeout: Duration,
        ready_markers: &[String],
    ) -> Result<(), HerdrError> {
        let started = Instant::now();
        while started.elapsed() < timeout {
            if !self.is_alive() {
                return Err(HerdrError::Other(format!(
                    "Hosted {} PTY session '{}' exited before becoming ready",
                    detect::agent_label(self.agent),
                    self.source_id
                )));
            }
            if self.matches_ready(ready_markers) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        Err(HerdrError::Other(format!(
            "Timed out waiting for hosted {} PTY session '{}' to become input-ready.",
            detect::agent_label(self.agent),
            self.source_id
        )))
    }

    fn matches_ready(&self, ready_markers: &[String]) -> bool {
        let det = self.detection();
        let snap = self.snapshot_text();
        let marker_ready = ready_markers.iter().any(|m| {
            snap.lines().rev().take(24).any(|line| {
                let t = line.trim();
                t == m.as_str() || t.starts_with(m.as_str()) || t.ends_with(m.as_str())
            })
        });
        det.visible_idle || (det.state == AgentState::Idle && marker_ready) || marker_ready
    }

    pub fn submit_prompt(&self, content: &str, submit_enters: usize) -> Result<(), HerdrError> {
        let enter_bytes = "\r".repeat(submit_enters.max(1));
        let rx = self
            .handle
            .queue_user_input_submission(
                Bytes::copy_from_slice(content.as_bytes()),
                Bytes::from(enter_bytes),
                SUBMIT_ENTER_DELAY,
            )
            .map_err(|e| HerdrError::Other(format!("PTY submit queue failed: {e}")))?;
        rx.recv_timeout(Duration::from_secs(15))
            .map_err(|_| HerdrError::Other("Timed out waiting for PTY prompt submission".into()))?
            .map_err(|e| HerdrError::Other(format!("PTY prompt write failed: {e}")))?;
        if let Ok(mut last) = self.last_activity.lock() {
            *last = Instant::now();
        }
        Ok(())
    }

    pub async fn submit_prompt_async(
        self: &Arc<Self>,
        content: String,
        submit_enters: usize,
    ) -> Result<(), HerdrError> {
        let session = Arc::clone(self);
        tokio::task::spawn_blocking(move || session.submit_prompt(&content, submit_enters))
            .await
            .map_err(|e| HerdrError::Other(format!("PTY submit join error: {e}")))?
    }
}

mod registry;
use self::registry::wait_for_pgid_exit;
pub use self::registry::{HostedPtyRegistry, session_key};
