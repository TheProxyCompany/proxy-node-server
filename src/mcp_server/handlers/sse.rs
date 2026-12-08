use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, Request},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream;
use tokio::sync::{broadcast, watch};

use crate::mcp_protocol::MCP_PROTOCOL_VERSION;

use super::super::McpServerState;
use super::auth::{
    log_request_metadata, remove_session_participant, request_session_id_from_headers,
};

enum SsePhase {
    Initial,
    Running,
}

fn sse_stream_response(
    state: Arc<McpServerState>,
    headers: &HeaderMap,
    initial_endpoint: Option<String>,
) -> Response {
    let stream_session_id = request_session_id_from_headers(headers, state.session_prefix);
    let rx = state.event_tx.subscribe();
    let shutdown = state.shutdown.clone();

    let sse_stream = stream::unfold(
        (
            SsePhase::Initial,
            initial_endpoint,
            rx,
            shutdown,
            state,
            stream_session_id,
        ),
        |(phase, mut endpoint, rx, shutdown, state, stream_session_id)| async move {
            match phase {
                SsePhase::Initial => {
                    if let Some(endpoint_url) = endpoint.take() {
                        let ev = Ok::<Event, Infallible>(
                            Event::default().event("endpoint").data(endpoint_url),
                        );
                        return Some((
                            ev,
                            (
                                SsePhase::Running,
                                None,
                                rx,
                                shutdown,
                                state,
                                stream_session_id,
                            ),
                        ));
                    }
                    sse_next_event(rx, shutdown, state, stream_session_id).await
                }
                SsePhase::Running => sse_next_event(rx, shutdown, state, stream_session_id).await,
            }
        },
    );

    let mut response = IntoResponse::into_response(
        Sse::new(sse_stream).keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        ),
    );
    response.headers_mut().insert(
        "MCP-Protocol-Version",
        HeaderValue::from_static(MCP_PROTOCOL_VERSION),
    );
    response
}

async fn sse_next_event(
    mut rx: broadcast::Receiver<String>,
    mut shutdown: watch::Receiver<bool>,
    state: Arc<McpServerState>,
    stream_session_id: Option<String>,
) -> Option<(
    Result<Event, Infallible>,
    (
        SsePhase,
        Option<String>,
        broadcast::Receiver<String>,
        watch::Receiver<bool>,
        Arc<McpServerState>,
        Option<String>,
    ),
)> {
    loop {
        if *shutdown.borrow() {
            if let Some(session_id) = stream_session_id.as_deref() {
                remove_session_participant(&state, session_id).await;
            }
            return None;
        }
        let event = tokio::select! {
            _ = shutdown.changed() => {
                if let Some(session_id) = stream_session_id.as_deref() {
                    remove_session_participant(&state, session_id).await;
                }
                return None;
            }
            event = rx.recv() => event,
        };
        match event {
            Ok(data) => {
                if data.contains("tools/list_changed") {
                    tracing::trace!("SSE: emitting tools/list_changed to connected client");
                }
                let ev = Ok::<Event, Infallible>(Event::default().event("message").data(data));
                return Some((
                    ev,
                    (
                        SsePhase::Running,
                        None,
                        rx,
                        shutdown,
                        state,
                        stream_session_id,
                    ),
                ));
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => {
                if let Some(session_id) = stream_session_id.as_deref() {
                    remove_session_participant(&state, session_id).await;
                }
                return None;
            }
        }
    }
}

pub async fn get_message_handler(
    State(state): State<Arc<McpServerState>>,
    req: Request<Body>,
) -> Response {
    log_request_metadata("GET", &state.mcp_endpoint_path, req.headers());
    sse_stream_response(state, req.headers(), None)
}

pub async fn sse_handler(State(state): State<Arc<McpServerState>>, req: Request<Body>) -> Response {
    log_request_metadata("GET", &state.sse_endpoint_path, req.headers());
    let endpoint_url = format!("http://localhost:{}{}", state.port, state.mcp_endpoint_path);
    sse_stream_response(state, req.headers(), Some(endpoint_url))
}
