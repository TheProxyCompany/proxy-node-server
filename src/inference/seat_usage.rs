//! Gateway-side usage ledger for seats whose harness cannot report usage.
//!
//! Harnesses like OpenCode route their model calls through the local
//! inference gateway but return no usage through their own protocol, so
//! their turns historically recorded zero tokens and zero cost. Each such
//! seat authenticates to the gateway with a `seat-<participant_id>` bearer
//! token; the gateway records every response's usage here, and the party
//! harness drains the seat's total when the turn completes and stamps it on
//! the turn's item like any other transport's stats.

use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::Mutex;

const SEAT_TOKEN_PREFIX: &str = "seat-";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SeatUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub reasoning_tokens: u64,
    /// Occupancy from the last gateway request in the turn (`input_tokens + output_tokens`),
    /// distinct from the cumulative billing counters above.
    pub context_tokens: Option<u64>,
}

static LEDGER: Lazy<Mutex<HashMap<String, SeatUsage>>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Last gateway error per seat token. A gateway-routed harness swallows HTTP
/// errors from its model calls, so the seat's turn otherwise ends looking
/// merely empty; the party harness drains this at turn end and surfaces it.
static ERRORS: Lazy<Mutex<HashMap<String, String>>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// The bearer token a gateway-routed seat authenticates with.
pub fn seat_token(participant_id: &str) -> String {
    format!("{SEAT_TOKEN_PREFIX}{participant_id}")
}

/// The participant a seat token authenticates, if it is one.
pub fn participant_for_token(bearer_token: &str) -> Option<&str> {
    bearer_token.strip_prefix(SEAT_TOKEN_PREFIX)
}

/// Record a gateway error against a bearer token. Tokens without the seat
/// prefix are ordinary clients and record nothing.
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

/// Record one gateway response's usage against a bearer token. Tokens
/// without the seat prefix are ordinary clients and record nothing.
pub fn record(
    bearer_token: &str,
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
    reasoning_tokens: u64,
) {
    if !bearer_token.starts_with(SEAT_TOKEN_PREFIX) {
        return;
    }
    if let Ok(mut ledger) = LEDGER.lock() {
        let entry = ledger.entry(bearer_token.to_string()).or_default();
        entry.input_tokens += input_tokens;
        entry.output_tokens += output_tokens;
        entry.cached_input_tokens += cached_input_tokens;
        entry.reasoning_tokens += reasoning_tokens;
        if input_tokens > 0 || output_tokens > 0 {
            entry.context_tokens = Some(input_tokens.saturating_add(output_tokens));
        }
    }
}

/// Take and clear the accumulated usage for a seat. Called at turn start
/// (discarding leftovers from an aborted turn) and at turn completion.
pub fn drain(participant_id: &str) -> Option<SeatUsage> {
    LEDGER.lock().ok()?.remove(&seat_token(participant_id))
}
