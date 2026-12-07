use super::*;

pub struct HostedPtyRegistry {
    sessions: Mutex<HashMap<String, Arc<HostedPtySession>>>,
    next_pane_id: std::sync::atomic::AtomicU32,
}

impl Default for HostedPtyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl HostedPtyRegistry {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_pane_id: std::sync::atomic::AtomicU32::new(1),
        }
    }

    pub fn global() -> &'static Self {
        static REGISTRY: OnceLock<HostedPtyRegistry> = OnceLock::new();
        REGISTRY.get_or_init(Self::new)
    }

    pub fn get_session(&self, provider: &str, source_id: &str) -> Option<Arc<HostedPtySession>> {
        let key = session_key(provider, source_id);
        let mut map = self.sessions.lock().ok()?;
        let session = map.get(&key)?.clone();
        if session.is_alive() {
            Some(session)
        } else {
            map.remove(&key);
            None
        }
    }

    pub fn has_session(&self, provider: &str, source_id: &str) -> bool {
        self.get_session(provider, source_id).is_some()
    }

    pub fn list_active_sessions(&self) -> Vec<Arc<HostedPtySession>> {
        let Ok(mut map) = self.sessions.lock() else {
            return Vec::new();
        };
        map.retain(|_, session| session.is_alive());
        map.values().cloned().collect()
    }

    pub fn shutdown_session(&self, provider: &str, source_id: &str) -> bool {
        self.shutdown_session_confirmed(provider, source_id)
            .is_some()
    }

    /// Remove and shut down a hosted PTY session, returning `None` if no live
    /// session was registered, `Some(true)` if the process group exited
    /// (`ESRCH`), or `Some(false)` if any member remained alive past the
    /// shutdown deadline.
    pub fn shutdown_session_confirmed(&self, provider: &str, source_id: &str) -> Option<bool> {
        let key = session_key(provider, source_id);
        let removed = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&key));
        removed.map(|session| session.shutdown())
    }

    pub fn shutdown_all(&self) {
        let sessions: Vec<Arc<HostedPtySession>> = self
            .sessions
            .lock()
            .map(|mut map| map.drain().map(|(_, s)| s).collect())
            .unwrap_or_default();
        for session in sessions {
            session.shutdown();
        }
    }

    pub fn get_or_spawn(
        &self,
        provider: &str,
        source_id: &str,
        launch_command: &[String],
        cwd: Option<&Path>,
        env: &BTreeMap<String, String>,
        create_missing: bool,
    ) -> Result<Arc<HostedPtySession>, HerdrError> {
        let key = session_key(provider, source_id);
        {
            let mut map = self
                .sessions
                .lock()
                .map_err(|_| HerdrError::Other("HostedPtyRegistry lock poisoned".into()))?;
            if let Some(existing) = map.get(&key).cloned() {
                if existing.is_alive() {
                    return Ok(existing);
                }
                map.remove(&key);
            }
            if !create_missing {
                return Err(HerdrError::Other(format!(
                    "Refusing to launch {provider} PTY session '{key}': session is not running and create_missing=false"
                )));
            }
        }

        let Some((program, args)) = launch_command.split_first() else {
            return Err(HerdrError::InvalidArgument(format!(
                "Missing launch command for {provider}"
            )));
        };
        let agent = detect::parse_agent_label(provider)
            .or_else(|| detect::parse_agent_label(program))
            .unwrap_or(Agent::Claude);
        let resolved_cwd = cwd
            .filter(|p| p.is_dir())
            .map(Path::to_path_buf)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("/tmp"));

        let mut merged_env = env.clone();
        if let Some(path) = crate::data_root::process_env::effective_subprocess_path() {
            merged_env
                .entry("PATH".to_string())
                .or_insert_with(|| path.to_string_lossy().into_owned());
        }
        let resolved_program =
            resolve_executable(program, merged_env.get("PATH").map(String::as_str));

        let spawned = spawn_pty_process(
            DEFAULT_ROWS,
            DEFAULT_COLS,
            &resolved_program,
            args,
            &resolved_cwd,
            &merged_env,
        )
        .map_err(|e| HerdrError::Other(format!("Failed to spawn {provider} in Herdr PTY: {e}")))?;

        let screen = Arc::new(Mutex::new(ScreenBuffer::new()));
        let screen_for_read = Arc::clone(&screen);
        let output_seq = Arc::new(AtomicU64::new(0));
        let seq_for_read = Arc::clone(&output_seq);
        let (output_tx, _) = watch::channel(0u64);
        let tx_for_read = output_tx.clone();
        let tx_for_exit = output_tx.clone();
        let reader_exited = Arc::new(AtomicBool::new(false));
        let exited_for_cb = Arc::clone(&reader_exited);
        let seq_for_exit = Arc::clone(&output_seq);

        let pane_id = self.next_pane_id.fetch_add(1, Ordering::Relaxed);
        let handle = PtyIoActor::spawn(PtyIoActorConfig {
            pane_id,
            master_fd: spawned.master_fd,
            initially_quiesced: false,
            on_read: Box::new(move |bytes| {
                if let Ok(mut guard) = screen_for_read.lock() {
                    guard.feed(bytes);
                }
                let next = seq_for_read.fetch_add(1, Ordering::AcqRel) + 1;
                let _ = tx_for_read.send(next);
                PtyReadResult {
                    terminal_responses: Vec::new(),
                }
            }),
            on_reader_exit: Some(Box::new(move || {
                exited_for_cb.store(true, Ordering::Release);
                let next = seq_for_exit.fetch_add(1, Ordering::AcqRel) + 1;
                let _ = tx_for_exit.send(next);
            })),
        })
        .map_err(|e| HerdrError::Other(format!("Failed to start Herdr PTY actor: {e}")))?;

        let session = Arc::new(HostedPtySession {
            key: key.clone(),
            agent,
            source_id: source_id.to_string(),
            cwd: resolved_cwd,
            handle,
            child: Mutex::new(spawned.child),
            screen,
            last_activity: Mutex::new(Instant::now()),
            output_seq,
            output_tx,
            reader_exited,
        });

        let mut map = self
            .sessions
            .lock()
            .map_err(|_| HerdrError::Other("HostedPtyRegistry lock poisoned".into()))?;
        map.insert(key, Arc::clone(&session));
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_text(
        &self,
        provider: &str,
        source_id: &str,
        launch_command: &[String],
        cwd: Option<&Path>,
        env: &BTreeMap<String, String>,
        ready_markers: &[String],
        ready_timeout: Duration,
        submit_enters: usize,
        create_missing: bool,
        content: &str,
    ) -> Result<(), HerdrError> {
        if content.trim().is_empty() {
            return Ok(());
        }
        let session = self.get_or_spawn(
            provider,
            source_id,
            launch_command,
            cwd,
            env,
            create_missing,
        )?;
        session.wait_until_ready(ready_timeout.min(READY_TIMEOUT), ready_markers)?;
        session.submit_prompt(content, submit_enters)
    }

    pub fn plan_resume_argv(agent_label: &str, session_id: &str) -> Option<Vec<String>> {
        let source = format!("herdr:{agent_label}");
        let session_ref = AgentSessionRef::id(session_id)?;
        agent_resume::plan(&source, agent_label, &session_ref).map(|plan| plan.argv)
    }
}

pub fn session_key(provider: &str, source_id: &str) -> String {
    format!("herdr-{provider}-{source_id}")
}

fn resolve_executable(program: &str, path_env: Option<&str>) -> PathBuf {
    let candidate = Path::new(program);
    if candidate.components().count() > 1 {
        return candidate.to_path_buf();
    }
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            let full = dir.join(program);
            if full.is_file() {
                return full;
            }
        }
    }
    candidate.to_path_buf()
}

pub(super) fn wait_for_pgid_exit(pgid: libc::pid_t, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let rc = unsafe { libc::killpg(pgid, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::ESRCH) {
                return true;
            }
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}
