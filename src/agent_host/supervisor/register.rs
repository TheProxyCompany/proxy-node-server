use super::*;

impl AgentHost {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, HostError> {
        Self::open_with_hooks(root, Arc::new(NoopSupervisorHooks))
    }

    pub fn open_with_hooks(
        root: impl AsRef<Path>,
        hooks: Arc<dyn SupervisorHooks>,
    ) -> Result<Self, HostError> {
        private_directory(root.as_ref())?;
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lease = options.open(root.as_ref().join("host.lock"))?;
        lease.try_lock().map_err(|_| HostError::Busy)?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
            agents: Arc::new(Mutex::new(HashMap::new())),
            retired_ids: Arc::new(Mutex::new(HashSet::new())),
            handoff_fenced: Arc::new(Mutex::new(HashSet::new())),
            lease: Arc::new(HostLease(lease)),
            closing: Arc::new(AtomicBool::new(false)),
            hooks,
        })
    }

    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    pub async fn register(&self, spec: AgentSpec) -> Result<(), HostError> {
        self.register_instance(spec, None).await
    }

    pub async fn register_spawned(
        &self,
        creator_id: &str,
        spec: AgentSpec,
    ) -> Result<(), HostError> {
        if !valid_id(creator_id) || creator_id == spec.id {
            return Err(HostError::Invalid(
                "a distinct creator id is required".into(),
            ));
        }
        self.register_instance(spec, Some(creator_id.into())).await
    }

    pub async fn register_party_child(
        &self,
        creator_id: &str,
        spec: AgentSpec,
    ) -> Result<(), HostError> {
        self.register_spawned(creator_id, spec).await
    }

    async fn register_instance(
        &self,
        spec: AgentSpec,
        creator: Option<String>,
    ) -> Result<(), HostError> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(HostError::Stopped);
        }
        self.check_active_id(&spec.id)?;

        if spec.display_name.as_ref().is_some_and(|name| {
            name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control)
        }) {
            return Err(HostError::Invalid(
                "agent display name must be bounded and printable".into(),
            ));
        }
        if !valid_id(&spec.id)
            || !spec.command.is_absolute()
            || !spec.state_dir.is_absolute()
            || !spec.agent_dir.is_absolute()
            || !spec.workspace.is_absolute()
        {
            return Err(HostError::Invalid(
                "agent id and absolute configured paths are required".into(),
            ));
        }
        let existing = self.agents.lock().unwrap().get(&spec.id).cloned();
        if let Some(agent) = existing {
            if agent.creator.as_deref() != creator.as_deref() {
                return Err(HostError::Invalid(
                    "an agent cannot change its recorded creator".into(),
                ));
            }
            let mut process = agent.process.lock().await;
            if self.closing.load(Ordering::SeqCst) {
                return Err(HostError::Stopped);
            }
            self.check_active_id(&spec.id)?;
            agent.check_active()?;
            let (same_proc, seat_changed, skills_only_change) = {
                let current = agent.spec.lock().unwrap();
                let changed = current.seat_config != spec.seat_config;
                let skills_only =
                    changed && seat_equal_ignoring_skills(&current.seat_config, &spec.seat_config);
                (same_process(&current, &spec), changed, skills_only)
            };
            if same_proc {
                let id_for_habits = spec.id.clone();
                if seat_changed {
                    write_seat_config(&spec)?;
                }
                *agent.spec.lock().unwrap() = spec;
                if seat_changed && agent.pid.load(Ordering::SeqCst) != 0 {
                    let _ = agent.write(&json!({"type":"reload"})).await;
                }
                drop(process);
                if creator.is_none() && seat_changed && !skills_only_change {
                    self.stop_spawned_habits(&id_for_habits, false).await;
                }
                return Ok(());
            }
            if process.stop.is_none()
                && agent.pid.load(Ordering::SeqCst) == 0
                && agent.acknowledgements.lock().unwrap().is_empty()
            {
                agent.inputs.lock().unwrap().clear();
            }
            if agent.has_pending_work() {
                Self::stop_locked(&agent, &mut process, ShutdownMode::CancelInstance).await?;
                for (_, waiters) in std::mem::take(&mut *agent.acknowledgements.lock().unwrap()) {
                    for waiter in waiters {
                        let _ = waiter
                            .send(Err("agent restarted to apply updated configuration".into()));
                    }
                }
                agent.inputs.lock().unwrap().clear();
            } else {
                Self::stop_locked(&agent, &mut process, ShutdownMode::PreserveShell).await?;
            }
            let id_for_habits = spec.id.clone();
            *agent.spec.lock().unwrap() = spec;
            drop(process);
            if creator.is_none() {
                self.stop_spawned_habits(&id_for_habits, false).await;
            }
            return Ok(());
        }
        let directory = self.root.join(&spec.id);
        private_directory(&directory)?;
        let log_path = directory.join("events.jsonl");
        let log = open_log(&log_path, &spec.id)?;
        if log.retired {
            return Err(HostError::Invalid(
                "agent handle is retired after migration".into(),
            ));
        }
        if log.registered && log.creator_id != creator {
            return Err(HostError::Invalid(
                "an agent cannot change its recorded creator".into(),
            ));
        }
        let state = json!({"status":log.stop_reason.as_deref().unwrap_or("stopped"),"cleanup_confirmed":log.receipt.confirmed,
            "work_stopped":log.work_stopped,"resource_stopped":log.resource_stopped,"work_outcome":log.work_outcome});
        let shutdown_confirmed = if log.receipt.confirmed == Some(true) || !log.started {
            ShutdownMode::CancelInstance as u8
        } else {
            0
        };
        let (updates, _) = watch::channel(log.sequence);
        let id = spec.id.clone();
        let hooks = Arc::clone(&self.hooks);
        let agent = Arc::new(Agent {
            hooks,
            _lease: Arc::clone(&self.lease),
            creator,
            spec: Mutex::new(spec),
            process: AsyncMutex::new(ProcessState {
                stop: None,
                finished: None,
            }),
            generation: AtomicU64::new(0),
            retired: AtomicBool::new(false),
            shutdown_confirmed: AtomicU8::new(shutdown_confirmed),
            pid: AtomicU32::new(0),
            stdin: AsyncMutex::new(None),
            submission: AsyncMutex::new(()),
            inputs: Mutex::new(HashSet::new()),
            input_conversations: Mutex::new(Vec::new()),
            active_children: Mutex::new(HashMap::new()),
            acknowledgements: Mutex::new(HashMap::new()),
            state: Mutex::new(state),
            readiness: Mutex::new(None),
            log: Mutex::new(log),
            log_path,
            updates,
        });
        let mut agents = self.agents.lock().unwrap();
        if self.closing.load(Ordering::SeqCst) {
            return Err(HostError::Stopped);
        }
        self.check_active_id(&id)?;
        if let Some(existing) = agents.get(&id) {
            existing.check_active()?;
            if existing.creator.as_deref() != agent.creator.as_deref()
                || !same_process(&existing.spec.lock().unwrap(), &agent.spec.lock().unwrap())
            {
                return Err(HostError::Busy);
            }
        } else {
            publish(
                &agent,
                json!({"type":"host_instance_registered","instance_id":id,"creator_id":agent.creator}),
            )?;
            agents.insert(id, Arc::clone(&agent));
        }
        Ok(())
    }

    fn check_active_id(&self, id: &str) -> Result<(), HostError> {
        if self.retired_ids.lock().unwrap().contains(id) {
            return Err(HostError::Invalid(
                "agent handle is retired after migration".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn agent(&self, id: &str) -> Result<Arc<Agent>, HostError> {
        self.agents
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| HostError::NotFound(id.into()))
    }

    pub fn registered_agents(&self) -> Vec<String> {
        let mut ids: Vec<_> = self.agents.lock().unwrap().keys().cloned().collect();
        ids.sort();
        ids
    }

    pub fn descriptor(&self, id: &str) -> Result<InstanceDescriptor, HostError> {
        let agent = self.agent(id)?;
        let spec = agent.spec.lock().unwrap();
        let string = |key| spec.seat_config[key].as_str().map(str::to_owned);
        Ok(InstanceDescriptor {
            id: spec.id.clone(),
            creator_id: agent.creator.clone(),
            owner_agent_id: string("agent_id").unwrap_or_else(|| spec.id.clone()),
            conversation_id: string("conversation_id"),
            participant_id: string("participant_id"),
            task_id: string("task_id"),
            agent_dir: spec.agent_dir.clone(),
            state_dir: spec.state_dir.clone(),
            workspace: spec.workspace.clone(),
        })
    }

    pub fn fence_handoff(&self, id: &str) -> Result<HandoffFenceGuard, HostError> {
        let mut fenced = self
            .handoff_fenced
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !fenced.insert(id.to_owned()) {
            return Err(HostError::Busy);
        }
        Ok(HandoffFenceGuard {
            fenced: Arc::clone(&self.handoff_fenced),
            id: id.to_owned(),
        })
    }

    pub(crate) fn is_handoff_fenced(&self, id: &str) -> bool {
        self.handoff_fenced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    pub async fn ensure_started(&self, id: &str) -> Result<(), HostError> {
        self.check_active_id(id)?;
        if self.is_handoff_fenced(id) {
            return Err(HostError::Busy);
        }
        let agent = self.agent(id)?;
        agent.check_active()?;
        if agent.log.lock().unwrap().stop_reason.as_deref() == Some("completed") {
            return Err(HostError::Stopped);
        }
        if agent.process.lock().await.stop.is_some() {
            return Ok(());
        }
        self.ensure_instance_started(id, &agent).await
    }

    async fn ensure_instance_started(&self, id: &str, agent: &Arc<Agent>) -> Result<(), HostError> {
        let mut process = agent.process.lock().await;
        if self.closing.load(Ordering::SeqCst) {
            return Err(HostError::Stopped);
        }
        if self.is_handoff_fenced(id) {
            return Err(HostError::Busy);
        }
        agent.check_active()?;
        if agent.log.lock().unwrap().stop_reason.as_deref() == Some("completed") {
            return Err(HostError::Stopped);
        }
        if process.stop.is_some() {
            return Ok(());
        }
        self.spawn_and_supervise_locked(agent, &mut process)
    }

    pub(super) async fn respawn_if_stopped(
        &self,
        id: &str,
        agent: &Arc<Agent>,
    ) -> Result<(), HostError> {
        let mut process = agent.process.lock().await;
        if self.closing.load(Ordering::SeqCst) {
            return Err(HostError::Stopped);
        }
        if self.is_handoff_fenced(id) {
            return Err(HostError::Busy);
        }
        agent.check_active()?;
        if agent.log.lock().unwrap().stop_reason.as_deref() == Some("completed") {
            return Err(HostError::Stopped);
        }
        if process.stop.is_some() {
            let _ = Self::stop_locked(agent, &mut process, ShutdownMode::PreserveShell).await;
        }
        self.spawn_and_supervise_locked(agent, &mut process)
    }

    fn spawn_and_supervise_locked(
        &self,
        agent: &Arc<Agent>,
        process: &mut ProcessState,
    ) -> Result<(), HostError> {
        let spec = agent.spec.lock().unwrap().clone();
        if agent.log.lock().unwrap().stop_reason.is_some() {
            publish(agent, json!({"type":"host_resumed"}))?;
        }
        *agent.readiness.lock().unwrap() = None;
        let child = match spawn(&spec) {
            Ok(child) => child,
            Err(error) => {
                publish(
                    agent,
                    json!({"type":"host_error","work_stopped":true,"error":"runtime start failed"}),
                )?;
                return Err(error);
            }
        };
        self.supervise_instance(agent, child, process, None);
        Ok(())
    }

    fn supervise_instance(
        &self,
        agent: &Arc<Agent>,
        child: Child,
        process: &mut ProcessState,
        shutdown: Option<ShutdownMode>,
    ) {
        let generation = agent.generation.fetch_add(1, Ordering::SeqCst) + 1;
        agent.mark_starting(child.id().unwrap_or(0));
        let (stop, stopped) = watch::channel(None);
        if shutdown.is_some() {
            let _ = stop.send(shutdown);
        }
        let (finished, completion) = oneshot::channel();
        process.stop = Some(stop);
        process.finished = Some(completion);
        tokio::spawn(supervise(
            Arc::clone(agent),
            child,
            stopped,
            generation,
            finished,
        ));
    }
}
