//! Axum HTTP router and inspectable webmail surface for `<username>@proxy.ing`.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::json;

use super::{
    InboundEmailPayload, MailDraft, MailError, MailMessagePatch, MailStore, SendEmailRequest,
    build_raw_rfc5322, humanize_slug, store::random_hex_id,
};
use crate::address_web::escape_html;
use crate::net::gate::{
    EDGE_MAIL_DELIVERY_SECRET_ENV, EDGE_MAIL_DELIVERY_STATE_HEADER, EdgeMailDeliveryFailure,
    EdgeMailDeliveryVerdict, verify_edge_mail_delivery,
};

const WEBMAIL_HTML: &str = include_str!("webmail.html");

/// Pluggable async outbound email dispatcher (e.g., forwarding signed RFC-5322
/// MIME payloads to the `.proxy.ing` Cloudflare Email Worker `/v1/mail/send`).
#[async_trait::async_trait]
pub trait OutboundMailer: Send + Sync + 'static {
    async fn send_raw_mime(
        &self,
        from: &str,
        to: &[String],
        raw_rfc5322: &str,
        req: &SendEmailRequest,
    ) -> Result<(), MailError>;
}

#[derive(Clone)]
struct MailRouterState {
    store: Arc<dyn MailStore>,
    mailer: Option<Arc<dyn OutboundMailer>>,
    edge_secret: EdgeMailDeliverySecretSource,
}

#[derive(Debug, Default, Deserialize)]
struct ListMessagesQuery {
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    unread_only: Option<bool>,
    #[serde(default)]
    limit: Option<usize>,
}

/// Where the origin finds the shared edge mail delivery secret.
///
/// [`Self::FromEnv`] is the default: the secret is read from
/// `EDGE_MAIL_DELIVERY_SECRET` on each inbound delivery, so provisioning it needs
/// no restart and a holder that starts before the secret exists is not stuck
/// unverified. [`Self::Fixed`] is for a host that injects the secret from a
/// vault or config file, and for tests.
#[derive(Clone, Debug)]
pub enum EdgeMailDeliverySecretSource {
    FromEnv,
    Fixed(Option<String>),
}

impl EdgeMailDeliverySecretSource {
    /// The secret in force right now, with surrounding whitespace removed the
    /// same way the edge worker trims it.
    pub fn current(&self) -> Option<String> {
        let raw = match self {
            Self::FromEnv => std::env::var(EDGE_MAIL_DELIVERY_SECRET_ENV).ok(),
            Self::Fixed(secret) => secret.clone(),
        };
        raw.map(|secret| secret.trim().to_string())
            .filter(|secret| !secret.is_empty())
    }
}

/// Build the JSON API router for a `<username>@proxy.ing` mailbox.
///
/// Mount under `/client/v1/proxy-ing/mail` and `/v1/mail`.
pub fn mail_router(store: Arc<dyn MailStore>, mailer: Option<Arc<dyn OutboundMailer>>) -> Router {
    mail_router_with_edge_secret(store, mailer, EdgeMailDeliverySecretSource::FromEnv)
}

/// Build the mail API router with an explicit source for the edge mail delivery
/// secret instead of the environment.
pub fn mail_router_with_edge_secret(
    store: Arc<dyn MailStore>,
    mailer: Option<Arc<dyn OutboundMailer>>,
    edge_secret: EdgeMailDeliverySecretSource,
) -> Router {
    let state = MailRouterState {
        store,
        mailer,
        edge_secret,
    };
    Router::new()
        .route("/account", get(get_account))
        .route("/folders", get(get_folders))
        .route("/messages", get(list_messages))
        .route(
            "/messages/{id}",
            get(get_message).post(patch_message).patch(patch_message),
        )
        .route("/inbound", post(post_inbound))
        .route("/drafts", get(list_drafts).post(save_draft))
        .route("/drafts/{id}", delete(delete_draft))
        .route("/send", post(post_send))
        .with_state(state)
}

/// Build the inspectable open-source HTML webmail router serving
/// `src/mail/webmail.html` at `/`, `/inbox`, `/client/inbox`, `/p/_mail`, and
/// `/client/p/_mail`.
pub fn webmail_router(store: Arc<dyn MailStore>) -> Router {
    Router::new()
        .route("/", get(render_webmail))
        .route("/inbox", get(render_webmail))
        .route("/client/inbox", get(render_webmail))
        .route("/p/_mail", get(render_webmail))
        .route("/client/p/_mail", get(render_webmail))
        .with_state(store)
}

async fn render_webmail(State(store): State<Arc<dyn MailStore>>) -> Response {
    let username = store.username();
    let address = store.account_address();
    let display_name = humanize_slug(&username);
    let rendered = WEBMAIL_HTML
        .replace("{{username}}", &escape_html(&username))
        .replace("{{email_address}}", &escape_html(&address))
        .replace("{{display_name}}", &escape_html(&display_name));
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        ],
        Html(rendered),
    )
        .into_response()
}

async fn get_account(State(state): State<MailRouterState>) -> Response {
    match state.store.account_status(state.mailer.is_some()) {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(err) => mail_error_response(err),
    }
}

async fn get_folders(State(state): State<MailRouterState>) -> Response {
    match state.store.folder_counts() {
        Ok(folders) => (StatusCode::OK, Json(folders)).into_response(),
        Err(err) => mail_error_response(err),
    }
}

async fn list_messages(
    State(state): State<MailRouterState>,
    Query(query): Query<ListMessagesQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(100);
    let unread_only = query.unread_only.unwrap_or(false);
    match state.store.list_messages(
        query.folder.as_deref(),
        query.q.as_deref(),
        unread_only,
        limit,
    ) {
        Ok(messages) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "address": state.store.account_address(),
                "messages": messages,
            })),
        )
            .into_response(),
        Err(err) => mail_error_response(err),
    }
}

async fn get_message(State(state): State<MailRouterState>, Path(id): Path<String>) -> Response {
    match state.store.get_message(&id) {
        Ok(Some(msg)) => (StatusCode::OK, Json(msg)).into_response(),
        Ok(None) => mail_error_response(MailError::NotFound(id)),
        Err(err) => mail_error_response(err),
    }
}

async fn patch_message(
    State(state): State<MailRouterState>,
    Path(id): Path<String>,
    Json(patch): Json<MailMessagePatch>,
) -> Response {
    match state.store.update_message_flags(&id, patch) {
        Ok(msg) => (StatusCode::OK, Json(msg)).into_response(),
        Err(err) => mail_error_response(err),
    }
}

/// Accept an inbound edge mail delivery only when it carries a fresh signature
/// over exactly this body and this mailbox.
///
/// The body is read as raw bytes before any deserialization so the HMAC covers
/// the bytes the edge worker signed, not a re-serialization of them.
async fn post_inbound(
    State(state): State<MailRouterState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let username = state.store.username();
    let secret = state.edge_secret.current();
    let verdict = verify_edge_mail_delivery(secret.as_deref(), &headers, &username, &body, None);

    match verdict {
        EdgeMailDeliveryVerdict::Verified => {}
        EdgeMailDeliveryVerdict::SecretUnconfigured => {
            tracing::error!(
                mailbox = %username,
                secret_env = EDGE_MAIL_DELIVERY_SECRET_ENV,
                "edge mail delivery accepted WITHOUT signature verification: \
                 EDGE_MAIL_DELIVERY_SECRET is not configured on this origin. \
                 Any caller who knows this inbound path can inject mail until it is."
            );
        }
        EdgeMailDeliveryVerdict::Rejected(failure) => {
            return edge_delivery_rejected(verdict, failure);
        }
    }

    let payload: InboundEmailPayload = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("invalid inbound payload: {err}") })),
            )
                .into_response();
        }
    };

    // The signature proves the edge signed for this mailbox; it does not prove
    // the envelope inside is addressed here. Refuse a body that names another
    // mailbox on the same proxy.ing domain, so a signature captured for one
    // recipient cannot be replayed onto a body for another.
    if let Some(addressed) = inbox_username_of_recipient(&payload.recipient)
        && addressed != username
    {
        return edge_delivery_rejected(
            EdgeMailDeliveryVerdict::Rejected(EdgeMailDeliveryFailure::RecipientMismatch),
            EdgeMailDeliveryFailure::RecipientMismatch,
        );
    }

    match state.store.ingest_inbound(payload) {
        Ok(msg) => (
            StatusCode::CREATED,
            [(EDGE_MAIL_DELIVERY_STATE_HEADER, verdict.state_str())],
            Json(msg),
        )
            .into_response(),
        Err(err) => mail_error_response(err),
    }
}

/// Fail closed: a delivery that is not correctly signed is never stored.
fn edge_delivery_rejected(
    verdict: EdgeMailDeliveryVerdict,
    failure: EdgeMailDeliveryFailure,
) -> Response {
    tracing::warn!(
        reason = failure.as_str(),
        "rejected inbound edge mail delivery: signature check failed"
    );
    (
        StatusCode::UNAUTHORIZED,
        [(EDGE_MAIL_DELIVERY_STATE_HEADER, verdict.state_str())],
        Json(json!({
            "ok": false,
            "error": "edge_mail_delivery_rejected",
            "reason": failure.as_str(),
        })),
    )
        .into_response()
}

/// Mailbox a `proxy.ing` address is routed to, mirroring `parseRecipientAddress`
/// on the edge worker: `user@proxy.ing` and `<agent>@<user>.proxy.ing` both
/// resolve to `user`. Addresses on any other domain return `None` so a custom
/// domain is never mistaken for a mismatch.
fn inbox_username_of_recipient(raw_recipient: &str) -> Option<String> {
    const PROXY_ING_HOST: &str = "proxy.ing";
    let inner = raw_recipient
        .split_once('<')
        .and_then(|(_, rest)| rest.split_once('>'))
        .map(|(address, _)| address)
        .unwrap_or(raw_recipient);
    let address = inner.trim().to_ascii_lowercase();
    let (local_part, domain_part) = address.rsplit_once('@')?;
    if local_part.is_empty() || domain_part.is_empty() {
        return None;
    }
    let is_valid_username = |name: &str| {
        let bytes = name.as_bytes();
        bytes.len() >= 3
            && bytes.len() <= 30
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
    };
    if domain_part == PROXY_ING_HOST {
        let base_user = local_part.split('+').next().unwrap_or(local_part);
        return is_valid_username(base_user).then(|| base_user.to_string());
    }
    let subdomain = domain_part.strip_suffix(&format!(".{PROXY_ING_HOST}"))?;
    is_valid_username(subdomain).then(|| subdomain.to_string())
}

async fn list_drafts(State(state): State<MailRouterState>) -> Response {
    match state.store.list_drafts() {
        Ok(drafts) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "drafts": drafts,
            })),
        )
            .into_response(),
        Err(err) => mail_error_response(err),
    }
}

async fn save_draft(
    State(state): State<MailRouterState>,
    Json(draft): Json<MailDraft>,
) -> Response {
    match state.store.save_draft(draft) {
        Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
        Err(err) => mail_error_response(err),
    }
}

async fn delete_draft(State(state): State<MailRouterState>, Path(id): Path<String>) -> Response {
    match state.store.delete_draft(&id) {
        Ok(deleted) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "deleted": deleted,
            })),
        )
            .into_response(),
        Err(err) => mail_error_response(err),
    }
}

async fn post_send(
    State(state): State<MailRouterState>,
    Json(req): Json<SendEmailRequest>,
) -> Response {
    if req.to.is_empty() {
        return mail_error_response(MailError::InvalidInput(
            "at least one recipient in 'to' is required".to_string(),
        ));
    }
    let from_addr = state.store.account_address();
    let username = state.store.username();
    let default_name = humanize_slug(&username);
    let from_name = req.from_name.as_deref().unwrap_or(&default_name);
    let message_id_header = format!("<msg-{}@proxy.ing>", random_hex_id());
    let raw_mime = build_raw_rfc5322(&from_addr, Some(from_name), &req, &message_id_header);

    if let Some(mailer) = &state.mailer
        && let Err(err) = mailer
            .send_raw_mime(&from_addr, &req.to, &raw_mime, &req)
            .await
    {
        return mail_error_response(err);
    }

    match state.store.record_sent_message(&req, message_id_header) {
        Ok(sent) => {
            if let Some(draft_id) = &req.draft_id {
                let _ = state.store.delete_draft(draft_id);
            }
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "message": sent,
                    "raw_rfc5322": raw_mime,
                })),
            )
                .into_response()
        }
        Err(err) => mail_error_response(err),
    }
}

fn mail_error_response(err: MailError) -> Response {
    let status = match err {
        MailError::NotFound(_) => StatusCode::NOT_FOUND,
        MailError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        MailError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        MailError::Delivery(_) => StatusCode::BAD_GATEWAY,
    };
    (
        status,
        Json(json!({
            "ok": false,
            "error": err.to_string(),
        })),
    )
        .into_response()
}
