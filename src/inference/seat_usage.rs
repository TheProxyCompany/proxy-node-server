//! Gateway-side usage and client-observed Credits stream ledger for seats
//! whose harness routes model calls through the local inference gateway.

use once_cell::sync::Lazy;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

const SEAT_TOKEN_PREFIX: &str = "seat-";
const MAX_TRACKED_CREDITS_REQUESTS: usize = 1024;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct SeatUsage {
    seen_requests: HashSet<String>,
    pub settled_requests: std::collections::BTreeMap<String, f64>,
    pub cost_usd: Option<f64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub reasoning_tokens: u64,
    /// Occupancy from the last gateway request in the turn (`input_tokens + output_tokens`),
    /// distinct from the cumulative billing counters above.
    pub context_tokens: Option<u64>,
}

/// Strictly what the local gateway observed on a 2xx Proxy Credits SSE stream.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CreditsStreamObservation {
    InFlight,
    UsageObserved {
        input_tokens: u64,
        output_tokens: u64,
    },
    EndedWithoutUsage {
        output_chars: usize,
    },
    CancelledByClient {
        output_chars: usize,
    },
    StreamReadError {
        output_chars: usize,
    },
}

impl CreditsStreamObservation {
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::InFlight)
    }
}

pub fn supersede_credits_observation(
    current: &CreditsStreamObservation,
    next: CreditsStreamObservation,
) -> CreditsStreamObservation {
    if matches!(current, CreditsStreamObservation::UsageObserved { .. }) {
        return current.clone();
    }
    if matches!(next, CreditsStreamObservation::UsageObserved { .. }) {
        return next;
    }
    if current.is_terminal() {
        return current.clone();
    }
    next
}

struct CreditsObservationEntry {
    participant_id: Option<String>,
    turn_input_id: Option<String>,
    observation: CreditsStreamObservation,
    acknowledged: Option<CreditsStreamObservation>,
}

impl CreditsObservationEntry {
    fn is_pending_for(&self, pid: &str) -> bool {
        self.participant_id.as_deref() == Some(pid)
            && self.acknowledged.as_ref() != Some(&self.observation)
    }

    fn is_evictable(&self) -> bool {
        self.observation.is_terminal()
            && (self.participant_id.is_none()
                || self.acknowledged.as_ref() == Some(&self.observation))
    }
}

#[derive(Default)]
struct CreditsObservationStore {
    order: VecDeque<String>,
    by_request_id: HashMap<String, CreditsObservationEntry>,
    active_turn_by_seat: HashMap<String, String>,
}

impl CreditsObservationStore {
    fn prune_acknowledged_history(&mut self) {
        let mut evictable = self
            .by_request_id
            .values()
            .filter(|e| e.is_evictable())
            .count();
        if evictable <= MAX_TRACKED_CREDITS_REQUESTS {
            return;
        }
        let mut idx = 0;
        while evictable > MAX_TRACKED_CREDITS_REQUESTS && idx < self.order.len() {
            let can_evict = self
                .by_request_id
                .get(&self.order[idx])
                .is_some_and(CreditsObservationEntry::is_evictable);
            if can_evict {
                if let Some(id) = self.order.remove(idx) {
                    self.by_request_id.remove(&id);
                    evictable -= 1;
                }
            } else {
                idx += 1;
            }
        }
    }
}

static LEDGER: Lazy<Mutex<HashMap<String, SeatUsage>>> = Lazy::new(|| Mutex::new(HashMap::new()));
static ERRORS: Lazy<Mutex<HashMap<String, String>>> = Lazy::new(|| Mutex::new(HashMap::new()));
static CREDITS_OBS: Lazy<Mutex<CreditsObservationStore>> =
    Lazy::new(|| Mutex::new(CreditsObservationStore::default()));

/// The bearer token a gateway-routed seat attributes usage with internally.
pub fn seat_token(participant_id: &str) -> String {
    format!("{SEAT_TOKEN_PREFIX}{participant_id}")
}

/// The participant a seat attribution token names, if it is one.
pub fn participant_for_token(bearer_token: &str) -> Option<&str> {
    bearer_token.strip_prefix(SEAT_TOKEN_PREFIX)
}

/// Record a gateway error against a bearer token.
pub fn record_error(bearer_token: &str, message: &str) {
    if !bearer_token.starts_with(SEAT_TOKEN_PREFIX) {
        return;
    }
    if let Ok(mut errors) = ERRORS.lock() {
        errors.insert(bearer_token.to_string(), message.to_string());
    }
}

/// Take and clear the last gateway error for a seat.
pub fn drain_error(participant_id: &str) -> Option<String> {
    ERRORS.lock().ok()?.remove(&seat_token(participant_id))
}

/// Record one gateway response's usage against a bearer token.
pub fn record(bearer_token: &str, usage: &super::responses_wire::ResponseUsage) {
    if !bearer_token.starts_with(SEAT_TOKEN_PREFIX) {
        return;
    }
    if let Ok(mut ledger) = LEDGER.lock() {
        let entry = ledger.entry(bearer_token.to_string()).or_default();
        if let Some(id) = usage.request_id.as_ref().filter(|id| !id.is_empty()) {
            if let Some(cost) = usage
                .billed_cost_usd
                .filter(|cost| cost.is_finite() && *cost >= 0.0)
            {
                entry.settled_requests.entry(id.clone()).or_insert(cost);
            }
            if !entry.seen_requests.insert(id.clone()) {
                return;
            }
        }
        let input_tokens = u64::from(usage.input_tokens);
        let output_tokens = u64::from(usage.output_tokens);
        if let Some(cost) = usage
            .cost_usd
            .filter(|cost| cost.is_finite() && *cost >= 0.0)
        {
            entry.cost_usd = Some(entry.cost_usd.unwrap_or(0.0) + cost);
        }
        entry.input_tokens += input_tokens;
        entry.output_tokens += output_tokens;
        entry.cached_input_tokens += usage
            .input_tokens_details
            .as_ref()
            .map_or(0, |details| u64::from(details.cached_tokens));
        entry.reasoning_tokens += usage
            .output_tokens_details
            .as_ref()
            .map_or(0, |details| u64::from(details.reasoning_tokens));
        if input_tokens > 0 || output_tokens > 0 {
            entry.context_tokens = Some(input_tokens.saturating_add(output_tokens));
        }
    }
}

/// Bind or clear the active turn input ID for a seat so every Credits request
/// admitted during that turn is permanently stamped with its originating turn ID.
pub fn set_active_turn(participant_id: &str, turn_input_id: Option<&str>) {
    let mut store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    match turn_input_id {
        Some(id) => {
            store
                .active_turn_by_seat
                .insert(participant_id.to_owned(), id.to_owned());
        }
        None => {
            store.active_turn_by_seat.remove(participant_id);
        }
    }
}

/// Read the active turn input ID for a seat at request admission time.
pub fn current_active_turn(participant_id: &str) -> Option<String> {
    let store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    store.active_turn_by_seat.get(participant_id).cloned()
}

/// Record or monotonically advance the client-observed stream state for a 2xx
/// Proxy Credits request ID with an immutable origin turn. Pending unacknowledged
/// entries are never evicted; only acknowledged terminal entries are bounded to
/// `MAX_TRACKED_CREDITS_REQUESTS`.
pub fn record_credits_observation_with_turn(
    bearer_token: Option<&str>,
    request_id: &str,
    origin_turn: Option<&str>,
    observation: CreditsStreamObservation,
) {
    let mut store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    let pid = bearer_token
        .and_then(participant_for_token)
        .map(str::to_owned);
    let fallback_turn = origin_turn.map(str::to_owned).or_else(|| {
        pid.as_deref()
            .and_then(|p| store.active_turn_by_seat.get(p).cloned())
    });
    if let Some(entry) = store.by_request_id.get_mut(request_id) {
        if entry.participant_id.is_none() && pid.is_some() {
            entry.participant_id = pid;
        }
        if entry.turn_input_id.is_none() {
            entry.turn_input_id = fallback_turn;
        }
        entry.observation = supersede_credits_observation(&entry.observation, observation);
    } else {
        store.order.push_back(request_id.to_string());
        store.by_request_id.insert(
            request_id.to_owned(),
            CreditsObservationEntry {
                participant_id: pid,
                turn_input_id: fallback_turn,
                observation,
                acknowledged: None,
            },
        );
    }
    store.prune_acknowledged_history();
}

pub fn record_credits_observation(
    bearer_token: Option<&str>,
    request_id: &str,
    observation: CreditsStreamObservation,
) {
    record_credits_observation_with_turn(bearer_token, request_id, None, observation);
}

/// Inspect the latest client-observed state for a Proxy Credits request ID.
pub fn credits_request_observation(request_id: &str) -> Option<CreditsStreamObservation> {
    CREDITS_OBS
        .lock()
        .ok()?
        .by_request_id
        .get(request_id)
        .map(|entry| entry.observation.clone())
}

/// Snapshot the observations still waiting to be written for this seat,
/// preserving each observation's immutable originating turn input ID.
pub fn peek_credits_observations_with_turns(
    participant_id: &str,
) -> Vec<(String, Option<String>, CreditsStreamObservation)> {
    let store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    store
        .order
        .iter()
        .filter_map(|id| {
            let entry = store.by_request_id.get(id)?;
            entry.is_pending_for(participant_id).then(|| {
                (
                    id.clone(),
                    entry.turn_input_id.clone(),
                    entry.observation.clone(),
                )
            })
        })
        .collect()
}

/// Snapshot the observations still waiting to be written for this seat.
pub fn peek_credits_observations(participant_id: &str) -> Vec<(String, CreditsStreamObservation)> {
    peek_credits_observations_with_turns(participant_id)
        .into_iter()
        .map(|(id, _, obs)| (id, obs))
        .collect()
}

/// Acknowledge only the versions written, leaving concurrent terminal upgrades pending,
/// then prune acknowledged terminal history to `MAX_TRACKED_CREDITS_REQUESTS`.
pub fn commit_credits_observations(
    participant_id: &str,
    written: &[(String, CreditsStreamObservation)],
) {
    let mut store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    for (id, written_state) in written {
        if let Some(entry) = store.by_request_id.get_mut(id)
            && entry.participant_id.as_deref() == Some(participant_id)
            && &entry.observation == written_state
        {
            entry.acknowledged = Some(written_state.clone());
        }
    }
    store.prune_acknowledged_history();
}

pub fn snapshot(participant_id: &str) -> Option<SeatUsage> {
    LEDGER
        .lock()
        .ok()?
        .get(&seat_token(participant_id))
        .cloned()
}

/// Take and clear the accumulated usage for a seat.
pub fn drain(participant_id: &str) -> Option<SeatUsage> {
    LEDGER.lock().ok()?.remove(&seat_token(participant_id))
}
