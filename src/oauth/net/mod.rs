//! The OAuth routes (feature `pull-http`): [`router`] mounted under `/oauth`,
//! and [`well_known_router`] mounted under `/.well-known`.

mod page;
#[cfg(test)]
mod tests;
mod tokens;
mod well_known;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Serialize;

use super::cimd::{CIMD_CACHE_TTL_SECS, fetch_cimd, is_cimd_client_id};
use super::{
    AuthorizeRequest, Consent, Progress, Refusal, Registered, Registration, Server, Store,
    redirect_origin,
};

pub use page::scope_words;
pub use well_known::{well_known_router, well_known_router_with_signer};

use page::{page, waiting_page};
use tokens::{revoke, token, userinfo};

const SOURCE_HEADER: &str = "cf-connecting-ip";

/// Seconds since the epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Callback returning the node's own public address (`https://<name>.proxy.ing`
/// or `http://127.0.0.1:<port>`).
pub type Issuer = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Audit sink receiving registration and rate-limit events.
pub type Audit = Arc<dyn Fn(&str) + Send + Sync>;

/// A no-op [`Audit`] sink.
pub fn silent() -> Audit {
    Arc::new(|_| {})
}

pub(super) struct At<S: Store, C: Consent> {
    pub(super) server: Arc<Server<S, C>>,
    pub(super) issuer: Issuer,
    pub(super) audit: Audit,
}

impl<S: Store, C: Consent> Clone for At<S, C> {
    fn clone(&self) -> Self {
        Self {
            server: Arc::clone(&self.server),
            issuer: Arc::clone(&self.issuer),
            audit: Arc::clone(&self.audit),
        }
    }
}

/// `/register`, `/authorize`, `/ask/{id}`, `/token`, `/revoke`, `/userinfo`:
/// mount under `/oauth`.
pub fn router<S, C>(server: Arc<Server<S, C>>, issuer: Issuer, audit: Audit) -> Router
where
    S: Store + 'static,
    C: Consent + 'static,
{
    Router::new()
        .route("/register", post(register::<S, C>).options(preflight))
        .route("/authorize", get(authorize::<S, C>))
        .route("/ask/{id}", get(ask::<S, C>))
        .route("/token", post(token::<S, C>).options(preflight))
        .route("/revoke", post(revoke::<S, C>).options(preflight))
        .route("/userinfo", get(userinfo::<S, C>).options(preflight))
        .with_state(At {
            server,
            issuer,
            audit,
        })
}

fn source_of(headers: &HeaderMap) -> String {
    headers
        .get(SOURCE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "this machine".to_string())
}

fn slowed(window_secs: u64, description: &str) -> Response {
    let mut response = json(
        StatusCode::TOO_MANY_REQUESTS,
        &serde_json::json!({ "error": "too_many_requests", "error_description": description }),
    );
    if let Ok(value) = window_secs.to_string().parse() {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

pub(super) fn address(issuer: &Issuer) -> Result<String, Box<Response>> {
    issuer()
        .map(|issuer| issuer.trim_end_matches('/').to_string())
        .filter(|issuer| !issuer.is_empty())
        .ok_or_else(|| {
            Box::new(json(
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!({ "error": "server_error", "error_description": "This node has no address yet." }),
            ))
        })
}

pub(super) fn cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        "access-control-allow-origin",
        "*".parse().expect("static header"),
    );
    headers.insert(
        "access-control-allow-methods",
        "GET, POST, OPTIONS".parse().expect("static header"),
    );
    headers.insert(
        "access-control-allow-headers",
        "Content-Type, Authorization, MCP-Protocol-Version"
            .parse()
            .expect("static header"),
    );
    response
}

pub(super) fn json<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    cors(
        (
            status,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
    )
}

pub(super) async fn preflight() -> Response {
    cors(StatusCode::NO_CONTENT.into_response())
}

pub(super) fn failed(error: super::OAuthError) -> Response {
    json(
        StatusCode::INTERNAL_SERVER_ERROR,
        &serde_json::json!({ "error": "server_error", "error_description": error.to_string() }),
    )
}

pub(super) async fn blocking<S, C, T>(
    server: Arc<Server<S, C>>,
    run: impl FnOnce(&Server<S, C>) -> T + Send + 'static,
) -> Result<T, Box<Response>>
where
    S: Store + 'static,
    C: Consent + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || run(&server))
        .await
        .map_err(|error| {
            Box::new(json(
                StatusCode::INTERNAL_SERVER_ERROR,
                &serde_json::json!({ "error": "server_error", "error_description": error.to_string() }),
            ))
        })
}

async fn register<S, C>(
    State(At { server, audit, .. }): State<At<S, C>>,
    headers: HeaderMap,
    body: Result<axum::Json<Registration>, axum::extract::rejection::JsonRejection>,
) -> Response
where
    S: Store + 'static,
    C: Consent + 'static,
{
    let source = source_of(&headers);
    let at = now();
    if !server.may_register(&source, at) {
        audit(&format!(
            "oauth: {source} was slowed: {} registrations in {} seconds",
            super::REGISTER_LIMIT.0,
            super::REGISTER_LIMIT.1
        ));
        return slowed(
            super::REGISTER_LIMIT.1,
            "Too many registrations from where you are; try again later.",
        );
    }
    let registration = match body {
        Ok(axum::Json(registration)) => registration,
        Err(rejection) => {
            return json(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": "invalid_client_metadata", "error_description": rejection.body_text() }),
            );
        }
    };
    match blocking(server, move |server| server.register(registration, at)).await {
        Ok(Ok(Ok(client))) => {
            let origins: Vec<String> = client
                .redirect_uris
                .iter()
                .map(|uri| redirect_origin(uri))
                .collect();
            audit(&format!(
                "oauth: {source} registered {:?} ({}), sent back to {}",
                client.name,
                client.id,
                origins.join(", ")
            ));
            json(StatusCode::CREATED, &Registered::from(client))
        }
        Ok(Ok(Err(refusal))) => {
            audit(&format!(
                "oauth: {source} was refused a registration: {}",
                refusal.error_description
            ));
            json(StatusCode::BAD_REQUEST, &refusal)
        }
        Ok(Err(error)) => failed(error),
        Err(response) => *response,
    }
}

async fn authorize<S, C>(
    State(At {
        server,
        issuer,
        audit,
    }): State<At<S, C>>,
    headers: HeaderMap,
    Query(request): Query<AuthorizeRequest>,
) -> Response
where
    S: Store + 'static,
    C: Consent + 'static,
{
    let issuer = match address(&issuer) {
        Ok(issuer) => issuer,
        Err(response) => return *response,
    };
    let source = source_of(&headers);
    let at = now();
    if !server.may_ask(&source, at) {
        audit(&format!(
            "oauth: {source} was slowed: {} asks in {} seconds",
            super::AUTHORIZE_LIMIT.0,
            super::AUTHORIZE_LIMIT.1
        ));
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            Html(page(
                &issuer,
                "Too many asks",
                "Too many asks to connect have come from where you are. Wait a few minutes and start again from where you were.",
                None,
            )),
        )
            .into_response();
        if let Ok(value) = super::AUTHORIZE_LIMIT.1.to_string().parse() {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return response;
    }
    let wants_json = asks_for_json(&headers);
    if let Some(cid) = request
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|id| is_cimd_client_id(id))
        .map(str::to_string)
    {
        let lookup_cid = cid.clone();
        let cached = match blocking(Arc::clone(&server), move |server| {
            server.store().client(&lookup_cid)
        })
        .await
        {
            Ok(Ok(client)) => client,
            Ok(Err(error)) => return failed(error),
            Err(response) => return *response,
        };
        let needs_fetch = match cached {
            None => true,
            Some(client) => at.saturating_sub(client.registered_at) >= CIMD_CACHE_TTL_SECS,
        };
        if needs_fetch {
            match fetch_cimd(&cid, at).await {
                Ok(client) => {
                    let name = client.name.clone();
                    let origins: Vec<String> = client
                        .redirect_uris
                        .iter()
                        .map(|uri| redirect_origin(uri))
                        .collect();
                    match blocking(Arc::clone(&server), move |server| {
                        server.store().put_client(&client)
                    })
                    .await
                    {
                        Ok(Ok(())) => {
                            audit(&format!(
                                "oauth: {source} resolved CIMD client {:?} ({cid}), sent back to {}",
                                name,
                                origins.join(", ")
                            ));
                        }
                        Ok(Err(error)) => return failed(error),
                        Err(response) => return *response,
                    }
                }
                Err(error) => {
                    audit(&format!(
                        "oauth: {source} CIMD resolution failed for {cid}: {error}"
                    ));
                    let message = format!("Could not load client metadata from {cid}: {error}");
                    if wants_json {
                        return json(
                            StatusCode::BAD_REQUEST,
                            &serde_json::json!({
                                "error": "invalid_client_metadata",
                                "error_description": message,
                            }),
                        );
                    }
                    return (
                        StatusCode::BAD_REQUEST,
                        Html(page(&issuer, "This ask cannot go on", &message, None)),
                    )
                        .into_response();
                }
            }
        }
    }
    let asked_at = issuer.clone();
    match blocking(server, move |server| {
        server.authorize(request, &asked_at, at)
    })
    .await
    {
        Ok(Ok(Ok(ask))) if wants_json => json(
            StatusCode::OK,
            &Asked {
                ask: ask.id.clone(),
                client_name: ask.client_name.clone(),
                origin: redirect_origin(&ask.redirect_uri),
                scope: ask.scope.clone().unwrap_or_default(),
                poll: format!("ask/{}", ask.id),
            },
        ),
        Ok(Ok(Ok(ask))) => waiting_page(&issuer, &ask),
        Ok(Ok(Err(Refusal::Redirect(url)))) => Redirect::to(&url).into_response(),
        Ok(Ok(Err(Refusal::Page { status, message }))) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            (
                status,
                Html(page(&issuer, "This ask cannot go on", &message, None)),
            )
                .into_response()
        }
        Ok(Err(error)) => failed(error),
        Err(response) => *response,
    }
}

fn asks_for_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| {
            accept.split(',').any(|part| {
                part.trim().split(';').next().unwrap_or("").trim() == "application/json"
            })
        })
}

#[derive(Serialize)]
struct Asked {
    ask: String,
    client_name: String,
    origin: String,
    scope: String,
    poll: String,
}

#[derive(Serialize)]
struct AskProgress {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect: Option<String>,
}

async fn ask<S, C>(State(At { server, .. }): State<At<S, C>>, Path(id): Path<String>) -> Response
where
    S: Store + 'static,
    C: Consent + 'static,
{
    let at = now();
    match blocking(server, move |server| server.progress(&id, at)).await {
        Ok(Ok(Progress::Waiting)) => json(
            StatusCode::OK,
            &AskProgress {
                status: "waiting",
                redirect: None,
            },
        ),
        Ok(Ok(Progress::Redirect(url))) => json(
            StatusCode::OK,
            &AskProgress {
                status: "let_in",
                redirect: Some(url),
            },
        ),
        Ok(Ok(Progress::Denied(url))) => json(
            StatusCode::OK,
            &AskProgress {
                status: "refused",
                redirect: Some(url),
            },
        ),
        Ok(Ok(Progress::Redeemed)) => json(
            StatusCode::OK,
            &AskProgress {
                status: "redeemed",
                redirect: None,
            },
        ),
        Ok(Ok(Progress::Gone)) => json(
            StatusCode::NOT_FOUND,
            &AskProgress {
                status: "gone",
                redirect: None,
            },
        ),
        Ok(Err(error)) => failed(error),
        Err(response) => *response,
    }
}
