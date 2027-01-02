//! Gateway-side usage and client-observed Credits stream ledger for seats
//! whose harness routes model calls through the local inference gateway.

use super::routing_types::RouteFailure;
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
    errors: HashMap<String, SeatGatewayError>,
    usage: HashMap<String, SeatUsage>,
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

/// The last model call the gateway failed for a seat, with the routes that failed in the order tried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatGatewayError {
    pub message: String,
    pub routes: Vec<RouteFailure>,
}

/// Record a gateway error against a bearer token.
pub fn record_error(bearer_token: &str, message: &str) {
    record_route_error(bearer_token, message, &[]);
}

/// Record a gateway error and the routes that failed against a bearer token.
pub fn record_route_error(bearer_token: &str, message: &str, routes: &[RouteFailure]) {
    let origin_turn = participant_for_token(bearer_token).and_then(current_active_turn);
    record_route_error_with_turn(bearer_token, origin_turn.as_deref(), message, routes);
}

/// Record a gateway error stamped with the seat turn that admitted the request.
/// If the request was admitted under a specific turn and the seat has since moved on
/// to another turn (or finished its turn), the stale failure is dropped so it cannot
/// overwrite a newer turn's error slot.
pub fn record_route_error_with_turn(
    bearer_token: &str,
    origin_turn: Option<&str>,
    message: &str,
    routes: &[RouteFailure],
) {
    let Some(pid) = participant_for_token(bearer_token) else {
        return;
    };
    let mut store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    if store.active_turn_by_seat.get(pid).map(String::as_str) == origin_turn {
        store.errors.insert(
            pid.to_owned(),
            SeatGatewayError {
                message: message.to_string(),
                routes: routes.to_vec(),
            },
        );
    }
}

/// Clear accumulated gateway usage and route errors for a seat.
pub fn clear_seat_usage(participant_id: &str) {
    let mut store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    store.usage.remove(participant_id);
    store.errors.remove(participant_id);
}

/// Take and clear the last gateway error for a seat.
pub fn drain_error(participant_id: &str) -> Option<SeatGatewayError> {
    CREDITS_OBS.lock().ok()?.errors.remove(participant_id)
}

/// Record one gateway response's usage against a bearer token.
pub fn record(bearer_token: &str, usage: &super::responses_wire::ResponseUsage) {
    let origin_turn = participant_for_token(bearer_token).and_then(current_active_turn);
    record_with_turn(bearer_token, origin_turn.as_deref(), usage);
}

/// Record one gateway response's usage stamped with the seat turn that admitted the request.
pub fn record_with_turn(
    bearer_token: &str,
    origin_turn: Option<&str>,
    usage: &super::responses_wire::ResponseUsage,
) {
    let Some(pid) = participant_for_token(bearer_token) else {
        return;
    };
    let mut store = CREDITS_OBS.lock().unwrap_or_else(|err| err.into_inner());
    if store.active_turn_by_seat.get(pid).map(String::as_str) == origin_turn {
        store.errors.remove(pid);
        let entry = store.usage.entry(pid.to_owned()).or_default();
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
            let prev = store
                .active_turn_by_seat
                .insert(participant_id.to_owned(), id.to_owned());
            if prev.as_deref() != Some(id) {
                store.errors.remove(participant_id);
            }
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
    CREDITS_OBS.lock().ok()?.usage.get(participant_id).cloned()
}

/// Take and clear the accumulated usage for a seat.
pub fn drain(participant_id: &str) -> Option<SeatUsage> {
    CREDITS_OBS.lock().ok()?.usage.remove(participant_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_route_error_from_prior_turn_cannot_overwrite_next_turn() {
        let seat = "test-seat-turn-isolation";
        let token = seat_token(seat);

        set_active_turn(seat, Some("turn-a"));
        let turn_a = current_active_turn(seat);
        assert_eq!(turn_a.as_deref(), Some("turn-a"));

        // Turn A settles, Turn B starts and clears the seat ledger.
        set_active_turn(seat, None);
        set_active_turn(seat, Some("turn-b"));
        clear_seat_usage(seat);
        let turn_b = current_active_turn(seat);

        let b_route = RouteFailure {
            provider: "openrouter".into(),
            kind: Some("api_error".into()),
            status: Some(502),
            error_type: None,
            code: None,
        };
        record_route_error_with_turn(
            &token,
            turn_b.as_deref(),
            "openrouter 502",
            std::slice::from_ref(&b_route),
        );

        // Turn A's orphaned HTTP call returns late with a Proxy Credits 402.
        let late_a_route = RouteFailure {
            provider: "proxy-credits".into(),
            kind: Some("insufficient_quota".into()),
            status: Some(402),
            error_type: Some("proxy_billing_error".into()),
            code: Some("insufficient_credits".into()),
        };
        record_route_error_with_turn(
            &token,
            turn_a.as_deref(),
            "late turn A 402",
            &[late_a_route],
        );

        // Turn B must still drain its own OpenRouter 502, never Turn A's 402.
        let drained = drain_error(seat).expect("turn B error remains intact");
        assert_eq!(drained.message, "openrouter 502");
        assert_eq!(drained.routes, vec![b_route]);

        // After Turn B finishes, a late Turn B error is also dropped.
        set_active_turn(seat, None);
        record_route_error_with_turn(&token, turn_b.as_deref(), "late turn B", &[]);
        assert_eq!(drain_error(seat), None);
    }
}
