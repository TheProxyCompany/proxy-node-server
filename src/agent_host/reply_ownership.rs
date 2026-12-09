use super::{HostEvent, supervisor::HostError};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub struct ReplyOwnership {
    active: HashSet<String>,
    results: HashMap<u64, bool>,
}

impl ReplyOwnership {
    pub fn observe(&mut self, record: &HostEvent) {
        let event = &record.event;
        let id = |key: &str| event[key].as_str().filter(|s| !s.is_empty());
        match event["type"].as_str() {
            Some("accepted") if event["source"] == "party" => {
                if let Some(input) = id("id").or_else(|| id("event_id")) {
                    self.active.insert(input.to_owned());
                }
            }
            Some("steering_admitted") => {
                if let (Some(input), Some(target)) = (id("id"), id("merged_into"))
                    && self.active.remove(input)
                {
                    self.active.insert(target.to_owned());
                }
            }
            Some("input_result")
                if matches!(id("source"), Some("child_message" | "habit_escalation")) =>
            {
                let owned = id("event_id")
                    .or_else(|| id("input_id"))
                    .is_some_and(|id| self.active.contains(id));
                self.results.insert(record.sequence, owned);
            }
            Some("agent_settled" | "observation_recorded") => {
                if let Some(id) = id("event_id").or_else(|| id("id")) {
                    self.active.remove(id);
                }
            }
            _ => {}
        }
    }

    pub fn owns(&self, sequence: u64) -> Result<bool, HostError> {
        self.results.get(&sequence).copied().ok_or_else(|| {
            HostError::Invalid("Escalation result missing from journal index".into())
        })
    }
}
