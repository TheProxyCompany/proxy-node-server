use super::*;

pub struct ActiveInstance {
    pub instance_id: String,
    pub conversation_id: Option<String>,
    pub is_helper: bool,
}

impl AgentHost {
    pub fn has_active_work(&self) -> bool {
        !self.active_instances().is_empty()
    }

    pub fn active_instances(&self) -> Vec<ActiveInstance> {
        let mut work = Vec::new();
        if self.is_closing() {
            return work;
        }
        for id in self.registered_agents() {
            let Ok(agent) = self.agent(&id) else { continue };
            if agent.retired.load(Ordering::Acquire) {
                continue;
            }
            let Ok(desc) = self.descriptor(&id) else {
                continue;
            };
            let (status, conversation) = {
                let state = agent.state.lock().unwrap();
                (
                    state["status"].as_str().unwrap_or_default().to_owned(),
                    state["conversation_id"].as_str().map(str::to_owned),
                )
            };
            let is_helper = desc.creator_id.is_some();
            let running = agent.pid.load(Ordering::Acquire) != 0
                || matches!(status.as_str(), "starting" | "recovering");
            if running && status != "paused" && agent.has_pending_work() {
                let tracked = agent.input_conversations.lock().unwrap();
                let mut conversations: Vec<_> =
                    tracked.iter().filter_map(|(_, cid)| cid.clone()).collect();
                if conversations.is_empty() {
                    conversations.extend(conversation.or_else(|| desc.conversation_id.clone()));
                }
                for cid in conversations
                    .iter()
                    .map(Some)
                    .chain(conversations.is_empty().then_some(None))
                {
                    work.push(ActiveInstance {
                        instance_id: id.clone(),
                        conversation_id: cid.cloned(),
                        is_helper,
                    });
                }
            }
            process_work(
                &desc.state_dir,
                &id,
                desc.conversation_id.as_deref(),
                is_helper,
                &mut work,
            );
        }
        work
    }
}

fn json_file(path: PathBuf) -> Option<Value> {
    serde_json::from_reader(File::open(path).ok()?).ok()
}

fn process_work(
    root: &Path,
    id: &str,
    conversation: Option<&str>,
    helper: bool,
    work: &mut Vec<ActiveInstance>,
) {
    let Ok(entries) = std::fs::read_dir(root.join("processes")) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) || dir.join("result.json").exists() {
            continue;
        }
        // The harness holds this lock from before spawn until the exit receipt is durable.
        let live = File::open(dir.join("job.lock"))
            .is_ok_and(|f| matches!(f.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)));
        let process_alive = || {
            json_file(dir.join("child.json"))
                .and_then(|child| i32::try_from(child["pid"].as_u64()?).ok())
                .filter(|pid| *pid > 1)
                .is_some_and(|pid| unsafe { libc::kill(-pid, 0) == 0 || libc::kill(pid, 0) == 0 })
        };
        if !live && !process_alive() {
            continue;
        }
        let Some(job) = json_file(dir.join("job.json")) else {
            continue;
        };
        let context = job
            .pointer("/metadata/context/conversation_id")
            .and_then(Value::as_str)
            .or(conversation);
        match job["kind"].as_str() {
            Some("shell") => work.push(ActiveInstance {
                instance_id: id.into(),
                conversation_id: context.map(str::to_owned),
                is_helper: helper,
            }),
            Some("agent") => {
                let Some(state) = job["metadata"]["state"].as_str().map(Path::new) else {
                    continue;
                };
                let seat = json_file(state.join("seat.json")).unwrap_or_default();
                let child_id = seat["child_runtime_id"].as_str().unwrap_or(id);
                let child_conversation = seat["child_conversation_id"]
                    .as_str()
                    .or_else(|| {
                        seat["child_runtime_id"]
                            .as_str()
                            .and_then(|_| seat["conversation_id"].as_str())
                    })
                    .or(context);
                if job["metadata"]["mode"] != "peer"
                    || input_state::has_unsettled_input(state).unwrap_or(true)
                {
                    work.push(ActiveInstance {
                        instance_id: child_id.into(),
                        conversation_id: child_conversation.map(str::to_owned),
                        is_helper: true,
                    });
                }
                if state.starts_with(root) && state != root {
                    process_work(state, child_id, child_conversation, true, work);
                }
            }
            _ => (),
        }
    }
}
