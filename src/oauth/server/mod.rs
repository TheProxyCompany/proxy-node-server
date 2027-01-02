//! Authorization [`Server`] state machine and OAuth wire types.

mod wire;

use std::sync::Arc;

use crate::identity::DeviceIdentity;

use super::oidc;
use super::store::{Consent, Store};
use super::{
    ASK_TTL_SECS, AUTHORIZE_LIMIT, Answer, Ask, CODE_TTL_SECS, Client, DEFAULT_SCOPE, Limiter,
    OAuthError, REGISTER_LIMIT, TOKEN_TTL_SECS, TOUCH_EVERY_SECS, Token,
    code_challenge_is_well_formed, expires_at_for, hash_token, normalize_scope, pkce_matches,
    random_hex, redirect_uri_is_allowed, redirect_with, scope_has_openid,
};

pub use wire::{
    AuthorizeRequest, Issued, Progress, Refusal, Registered, Registration, RegistrationRefusal,
    ResourceMetadata, ServerMetadata, TokenRefusal, TokenRequest, insufficient_scope,
    resource_metadata, server_metadata, www_authenticate,
};

/// Authorization server state machine over a [`Store`] and [`Consent`].
pub struct Server<S: Store, C: Consent> {
    store: S,
    consent: C,
    signer: Option<Arc<DeviceIdentity>>,
    registers: Limiter,
    asks: Limiter,
}

impl<S: Store, C: Consent> Server<S, C> {
    pub fn new(store: S, consent: C) -> Self {
        Self {
            store,
            consent,
            signer: None,
            registers: Limiter::new(REGISTER_LIMIT.0, REGISTER_LIMIT.1),
            asks: Limiter::new(AUTHORIZE_LIMIT.0, AUTHORIZE_LIMIT.1),
        }
    }

    /// Attach a [`DeviceIdentity`] signer for minting ES256 OIDC `id_token`
    /// JWTs and serving `/.well-known/jwks.json`.
    pub fn with_signer(mut self, signer: Arc<DeviceIdentity>) -> Self {
        self.signer = Some(signer);
        self
    }

    pub fn signer(&self) -> Option<&Arc<DeviceIdentity>> {
        self.signer.as_ref()
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn consent(&self) -> &C {
        &self.consent
    }

    pub fn may_register(&self, source: &str, now: u64) -> bool {
        self.registers.allow(source, now)
    }

    pub fn may_ask(&self, source: &str, now: u64) -> bool {
        self.asks.allow(source, now)
    }

    pub fn register(
        &self,
        registration: Registration,
        now: u64,
    ) -> Result<Result<Client, RegistrationRefusal>, OAuthError> {
        let name = registration
            .client_name
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty());
        let Some(name) = name else {
            return Ok(Err(RegistrationRefusal {
                error: "invalid_client_metadata",
                error_description:
                    "client_name is required: the person is asked whether to let it in by that name"
                        .to_string(),
            }));
        };
        if name.chars().count() > 80 {
            return Ok(Err(RegistrationRefusal {
                error: "invalid_client_metadata",
                error_description: "client_name is at most 80 characters".to_string(),
            }));
        }
        if registration.redirect_uris.is_empty() {
            return Ok(Err(RegistrationRefusal {
                error: "invalid_redirect_uri",
                error_description: "redirect_uris is required".to_string(),
            }));
        }
        for uri in &registration.redirect_uris {
            if !redirect_uri_is_allowed(uri) {
                return Ok(Err(RegistrationRefusal {
                    error: "invalid_redirect_uri",
                    error_description: format!(
                        "{uri} is not an https URL or an http URL on the loopback, or it has a fragment"
                    ),
                }));
            }
        }
        let client = Client {
            id: random_hex(16),
            name,
            redirect_uris: registration.redirect_uris,
            registered_at: now,
        };
        self.store.put_client(&client)?;
        Ok(Ok(client))
    }

    pub fn authorize(
        &self,
        request: AuthorizeRequest,
        issuer: &str,
        now: u64,
    ) -> Result<Result<Ask, Refusal>, OAuthError> {
        let issuer = issuer.trim_end_matches('/');
        let page = |message: &str| {
            Ok(Err(Refusal::Page {
                status: 400,
                message: message.to_string(),
            }))
        };
        let Some(client_id) = request
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            return page("The request names no client_id.");
        };
        let Some(client) = self.store.client(client_id)? else {
            return page("No client with that client_id has registered here.");
        };
        let Some(redirect_uri) = request
            .redirect_uri
            .as_deref()
            .map(str::trim)
            .filter(|uri| !uri.is_empty())
        else {
            return page("The request names no redirect_uri.");
        };
        if !client
            .redirect_uris
            .iter()
            .any(|known| known == redirect_uri)
        {
            return page("The redirect_uri is not one the client registered.");
        }
        let refuse = |error: &str, description: &str| {
            Ok(Err(Refusal::Redirect(redirect_with(
                redirect_uri,
                &[
                    ("error", error),
                    ("error_description", description),
                    ("state", request.state.as_deref().unwrap_or("")),
                    ("iss", issuer),
                ],
            ))))
        };
        if request.response_type.as_deref().map(str::trim) != Some("code") {
            return refuse(
                "unsupported_response_type",
                "Only response_type=code is supported.",
            );
        }
        if request
            .code_challenge_method
            .as_deref()
            .map(str::trim)
            .unwrap_or("S256")
            != "S256"
        {
            return refuse(
                "invalid_request",
                "Only code_challenge_method=S256 is supported.",
            );
        }
        let Some(code_challenge) = request
            .code_challenge
            .as_deref()
            .map(str::trim)
            .filter(|c| code_challenge_is_well_formed(c))
        else {
            return refuse(
                "invalid_request",
                "PKCE is required: send a code_challenge of 43 to 128 unreserved characters.",
            );
        };
        let scope = match normalize_scope(request.scope.as_deref()) {
            Ok(scope) => scope,
            Err(why) => return refuse("invalid_scope", &why),
        };
        let ask = Ask {
            id: random_hex(16),
            client_id: client.id,
            client_name: client.name,
            issuer: issuer.to_string(),
            redirect_uri: redirect_uri.to_string(),
            scope: Some(scope),
            state: request.state.filter(|state| !state.is_empty()),
            nonce: request
                .nonce
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty()),
            code_challenge: code_challenge.to_string(),
            asked_at: now,
            code: None,
            code_issued_at: None,
            code_used: false,
        };
        self.store.put_ask(&ask)?;
        self.consent.ask(&ask)?;
        Ok(Ok(ask))
    }

    pub fn progress(&self, ask_id: &str, now: u64) -> Result<Progress, OAuthError> {
        let Some(ask) = self.store.ask(ask_id)? else {
            return Ok(Progress::Gone);
        };
        if ask.code_used {
            return Ok(if ask_is_durable(&ask) || code_is_fresh(&ask, now) {
                Progress::Redeemed
            } else {
                Progress::Gone
            });
        }
        if let Some(code) = ask.code.as_deref() {
            return Ok(if code_is_fresh(&ask, now) {
                Progress::Redirect(approved_redirect(&ask, code))
            } else {
                Progress::Gone
            });
        }
        if !ask_is_durable(&ask) && now.saturating_sub(ask.asked_at) > ASK_TTL_SECS {
            return Ok(Progress::Gone);
        }
        match self.consent.answer(&ask)? {
            Answer::Pending => Ok(Progress::Waiting),
            Answer::Denied => Ok(Progress::Denied(redirect_with(
                &ask.redirect_uri,
                &[
                    ("error", "access_denied"),
                    ("error_description", "The person did not let the client in."),
                    ("state", ask.state.as_deref().unwrap_or("")),
                    ("iss", &ask.issuer),
                ],
            ))),
            Answer::Approved => {
                let Some(ask) = self.store.mint_code(&ask.id, &random_hex(24), now)? else {
                    return Ok(Progress::Gone);
                };
                Ok(match ask.code.as_deref() {
                    Some(code) if code_is_fresh(&ask, now) => {
                        Progress::Redirect(approved_redirect(&ask, code))
                    }
                    _ => Progress::Gone,
                })
            }
        }
    }

    pub fn token(
        &self,
        request: TokenRequest,
        now: u64,
    ) -> Result<Result<Issued, TokenRefusal>, OAuthError> {
        if request.grant_type.as_deref().map(str::trim) != Some("authorization_code") {
            return Ok(Err(TokenRefusal::new(
                "unsupported_grant_type",
                "Only grant_type=authorization_code is supported.",
            )));
        }
        let Some(code) = request
            .code
            .as_deref()
            .map(str::trim)
            .filter(|code| !code.is_empty())
        else {
            return Ok(Err(TokenRefusal::new(
                "invalid_request",
                "code is required.",
            )));
        };
        let Some(verifier) = request
            .code_verifier
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return Ok(Err(TokenRefusal::new(
                "invalid_request",
                "code_verifier is required.",
            )));
        };
        let Some(ask) = self.store.redeem_code(code)? else {
            return Ok(Err(TokenRefusal::new(
                "invalid_grant",
                "The code is not one this server issued, or it was already redeemed.",
            )));
        };
        if !code_is_fresh(&ask, now) {
            return Ok(Err(TokenRefusal::new(
                "invalid_grant",
                "The code is older than ten minutes.",
            )));
        }
        if request.client_id.as_deref().map(str::trim) != Some(ask.client_id.as_str()) {
            return Ok(Err(TokenRefusal::new(
                "invalid_client",
                "The client_id is not the one that asked.",
            )));
        }
        if request.redirect_uri.as_deref().map(str::trim) != Some(ask.redirect_uri.as_str()) {
            return Ok(Err(TokenRefusal::new(
                "invalid_grant",
                "The redirect_uri is not the one the ask was made with.",
            )));
        }
        if !pkce_matches(verifier, &ask.code_challenge) {
            return Ok(Err(TokenRefusal::new(
                "invalid_grant",
                "The code_verifier does not match the code_challenge.",
            )));
        }
        let secret = random_hex(32);
        let scope = ask.scope.unwrap_or_else(|| DEFAULT_SCOPE.to_string());
        let id_token = if scope_has_openid(Some(&scope)) {
            let Some(signer) = &self.signer else {
                return Ok(Err(TokenRefusal::new(
                    "server_error",
                    "This server has no OIDC signing key configured.",
                )));
            };
            Some(oidc::mint_id_token(
                signer,
                &ask.issuer,
                &ask.client_id,
                Some(&scope),
                ask.nonce.as_deref(),
                now,
            ))
        } else {
            None
        };
        let token = Token {
            id: random_hex(16),
            client_id: ask.client_id,
            client_name: ask.client_name,
            hash: hash_token(&secret),
            scope: Some(scope.clone()),
            issued_at: now,
            expires_at: expires_at_for(&scope, now),
            last_used_at: None,
            revoked_at: None,
        };
        self.store.put_token(&token)?;
        Ok(Ok(Issued {
            access_token: secret,
            token_type: "Bearer",
            expires_in: token.runs_out().then_some(TOKEN_TTL_SECS),
            scope,
            id_token,
        }))
    }

    pub fn revoke(&self, bearer: &str, now: u64) -> Result<(), OAuthError> {
        if let Some(token) = self.store.token_by_hash(&hash_token(bearer.trim()))? {
            self.store.revoke_token(&token.id, now)?;
        }
        Ok(())
    }

    pub fn admit(&self, bearer: &str, now: u64) -> Result<Option<Token>, OAuthError> {
        let bearer = bearer.trim();
        if bearer.is_empty() {
            return Ok(None);
        }
        let Some(mut token) = self.store.token_by_hash(&hash_token(bearer))? else {
            return Ok(None);
        };
        if !token.is_live_at(now) {
            return Ok(None);
        }
        if token
            .last_used_at
            .is_none_or(|used| now.saturating_sub(used) >= TOUCH_EVERY_SECS)
        {
            token.last_used_at = Some(now);
            self.store.touch_token(&token.id, now)?;
        }
        Ok(Some(token))
    }

    /// Returns `true` only when `bearer` matches an existing token row whose
    /// `revoked_at` was explicitly set by the user. Unknown tokens or storage
    /// misses return `false` so transient/boot 401s are distinguishable from
    /// explicit revocation.
    pub fn is_revoked_token(&self, bearer: &str) -> Result<bool, OAuthError> {
        let bearer = bearer.trim();
        if bearer.is_empty() {
            return Ok(false);
        }
        Ok(self
            .store
            .token_by_hash(&hash_token(bearer))?
            .is_some_and(|token| token.revoked_at.is_some()))
    }
}

/// Shared Party invites (`party:<id>;...` with no general family scopes) stay
/// durable until the invitee approves or declines the Move, or the inviter
/// revokes the invite. Neither the pending ask nor its minted authorization
/// code expires on a wall-clock TTL while either Mac sleeps or is offline.
fn ask_is_durable(ask: &Ask) -> bool {
    ask.scope.as_deref().is_some_and(|scope| {
        crate::oauth::scope_is_purpose_only(scope)
            && crate::oauth::ask_proof::party_scope_of(Some(scope)).is_some()
    })
}

fn code_is_fresh(ask: &Ask, now: u64) -> bool {
    ask.code_issued_at
        .is_some_and(|issued| ask_is_durable(ask) || now.saturating_sub(issued) <= CODE_TTL_SECS)
}

fn approved_redirect(ask: &Ask, code: &str) -> String {
    redirect_with(
        &ask.redirect_uri,
        &[
            ("code", code),
            ("state", ask.state.as_deref().unwrap_or("")),
            ("iss", &ask.issuer),
            ("client_id", &ask.client_id),
        ],
    )
}
