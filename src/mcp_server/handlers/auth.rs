use std::sync::Arc;

use axum::http::{HeaderMap, header};
use rand_core::{OsRng, RngCore};

use crate::mcp_protocol::{MCP_PROTOCOL_VERSION, ToolCaller, ToolGrant};
use crate::net::gate::{AddressCaller, TunnelPrincipal};
use crate::oauth::{ask_proof::party_scope_of, life_map::LifeMapScope};

use super::super::{
    HARNESS_TOOL_POLICY_HEADER, HARNESS_TOOL_POLICY_SEAT, HARNESS_TOOL_POLICY_WRITER,
    McpServerState,
};

pub(super) const POLICY_HEADER: &str = HARNESS_TOOL_POLICY_HEADER;

pub(super) fn log_request_metadata(method: &str, path: &str, headers: &HeaderMap) {
    let content_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown");
    tracing::trace!(method, path, content_length, "MCP request");
}

pub(super) fn mint_session_id(session_prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("{}{}", session_prefix, hex::encode(bytes))
}

fn is_valid_mcp_date_version(version: &str) -> bool {
    let version = version.trim();
    let bytes = version.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && version >= "2024-11-05"
}

pub(super) fn clamp_supported_protocol_version(version: &str) -> Option<String> {
    let version = version.trim();
    if !is_valid_mcp_date_version(version) {
        return None;
    }
    if version <= MCP_PROTOCOL_VERSION {
        Some(version.to_string())
    } else {
        Some(MCP_PROTOCOL_VERSION.to_string())
    }
}

pub(super) fn header_string(
    headers: &HeaderMap,
    name: impl header::AsHeaderName,
) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

pub(super) fn request_session_id_from_headers(
    headers: &HeaderMap,
    session_prefix: &str,
) -> Option<String> {
    headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.starts_with(session_prefix))
        .map(str::to_string)
}

pub(crate) async fn store_session_participant(
    state: &Arc<McpServerState>,
    session_id: &str,
    participant_id: &str,
) {
    state
        .session_participants
        .write()
        .await
        .insert(session_id.to_string(), participant_id.to_string());
}

pub(super) async fn lookup_session_participant(
    state: &Arc<McpServerState>,
    session_id: &str,
) -> Option<String> {
    state
        .session_participants
        .read()
        .await
        .get(session_id)
        .cloned()
}

pub(super) async fn remove_session_participant(state: &Arc<McpServerState>, session_id: &str) {
    state.session_participants.write().await.remove(session_id);
}

fn tunnel_grant(principal: Option<&TunnelPrincipal>) -> ToolGrant {
    match principal {
        None | Some(TunnelPrincipal::Account) => ToolGrant::Full,
        Some(TunnelPrincipal::OAuth { scope }) => match scope.as_deref() {
            scope
                if party_scope_of(scope).is_some()
                    || !matches!(LifeMapScope::read(scope), Ok(None)) =>
            {
                ToolGrant::Nothing
            }
            _ => ToolGrant::Seat,
        },
    }
}

pub(super) fn requested_grant_from_headers(headers: &HeaderMap) -> ToolGrant {
    let mut values = headers.get_all(POLICY_HEADER).iter();
    let Some(first) = values.next() else {
        return ToolGrant::Full;
    };
    if values.next().is_some() {
        tracing::warn!("Duplicate MCP tool policy header; denying tools");
        return ToolGrant::Nothing;
    }
    match first.to_str().ok().map(str::trim) {
        Some(HARNESS_TOOL_POLICY_SEAT) => ToolGrant::Seat,
        Some(HARNESS_TOOL_POLICY_WRITER) => ToolGrant::Writer,
        other => {
            tracing::warn!(
                policy = ?other,
                "MCP tool policy header not recognized; denying tools"
            );
            ToolGrant::Nothing
        }
    }
}

fn combined_grant(tunnel: ToolGrant, participant: ToolGrant, requested: ToolGrant) -> ToolGrant {
    tunnel.narrowed_to(participant).narrowed_to(requested)
}

pub(super) async fn caller_grant(
    state: &Arc<McpServerState>,
    tunnel_principal: Option<&TunnelPrincipal>,
    participant_id: Option<&str>,
    requested: ToolGrant,
) -> ToolGrant {
    let participant = match participant_id {
        Some(participant_id) => {
            let surface = Arc::clone(&state.surface);
            let participant_id = participant_id.to_string();
            tokio::task::spawn_blocking(move || surface.participant_grant(&participant_id))
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "participant grant lookup failed; granting seat surface");
                    ToolGrant::Seat
                })
        }
        None => ToolGrant::Full,
    };
    combined_grant(tunnel_grant(tunnel_principal), participant, requested)
}

pub(super) async fn resolve_participant_from_agent(
    state: &Arc<McpServerState>,
    session_id: Option<&str>,
    agent_id: Option<&str>,
    refresh_from_pid_event: bool,
) -> Result<Option<String>, String> {
    let Some(agent_id) = agent_id else {
        return Ok(None);
    };
    let Some(agent) = state
        .resolver
        .resolve_runtime_agent(agent_id, refresh_from_pid_event)
    else {
        return Ok(None);
    };
    match state.surface.participant_for_runtime_agent(&agent)? {
        Some(resolved_participant_id) => {
            if let Some(session_id) = session_id {
                store_session_participant(state, session_id, &resolved_participant_id).await;
            }
            Ok(Some(resolved_participant_id))
        }
        None => Ok(None),
    }
}

pub(super) fn tool_caller(
    address: Option<AddressCaller>,
    grant: ToolGrant,
    agent_id: Option<&str>,
    participant_id: Option<&str>,
    allows_unattributed_owner: bool,
) -> ToolCaller {
    match address {
        Some(address) => ToolCaller::Address {
            owner_proven: address.owner_proven,
        },
        None if !allows_unattributed_owner
            || grant != ToolGrant::Full
            || agent_id.is_some()
            || participant_id.is_some() =>
        {
            ToolCaller::Agent
        }
        None => ToolCaller::Owner,
    }
}
