mod tokens;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use super::*;

pub(super) const NOW: u64 = 1_800_000_000;
pub(super) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub(super) const ISSUER: &str = "https://jckwind.proxy.ing";

pub(super) fn challenge_of(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub(super) fn server(answer: Answer) -> Server<MemoryStore, Always> {
    Server::new(MemoryStore::new(), Always(answer))
}

pub(super) fn registered(server: &Server<MemoryStore, Always>) -> Client {
    server
        .register(
            Registration {
                client_name: Some("Claude".to_string()),
                redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".to_string()],
            },
            NOW,
        )
        .unwrap()
        .unwrap()
}

pub(super) fn asked(server: &Server<MemoryStore, Always>, client: &Client) -> Ask {
    server
        .authorize(
            AuthorizeRequest {
                response_type: Some("code".to_string()),
                client_id: Some(client.id.clone()),
                redirect_uri: Some(client.redirect_uris[0].clone()),
                scope: None,
                state: Some("xyz".to_string()),
                nonce: None,
                code_challenge: Some(challenge_of(VERIFIER)),
                code_challenge_method: Some("S256".to_string()),
            },
            ISSUER,
            NOW,
        )
        .unwrap()
        .unwrap()
}

pub(super) fn code_in(redirect: &str) -> String {
    redirect
        .split(['?', '&'])
        .find_map(|pair| pair.strip_prefix("code="))
        .unwrap()
        .to_string()
}

pub(super) fn redeem(
    server: &Server<MemoryStore, Always>,
    client: &Client,
    code: &str,
    verifier: &str,
    at: u64,
) -> Result<Issued, TokenRefusal> {
    server
        .token(
            TokenRequest {
                grant_type: Some("authorization_code".to_string()),
                code: Some(code.to_string()),
                redirect_uri: Some(client.redirect_uris[0].clone()),
                client_id: Some(client.id.clone()),
                code_verifier: Some(verifier.to_string()),
            },
            at,
        )
        .unwrap()
}

#[test]
fn pkce_s256_matches_the_rfc_7636_example() {
    assert_eq!(
        challenge_of(VERIFIER),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    assert!(pkce_matches(
        VERIFIER,
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    ));
    assert!(!pkce_matches(
        "not-the-verifier-but-long-enough-to-be-well-formed-ok",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    ));
    assert!(!pkce_matches(
        "short",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    ));
}

#[test]
fn registration_needs_a_name_and_an_allowed_redirect() {
    let server = server(Answer::Pending);
    let nameless = server
        .register(
            Registration {
                client_name: None,
                redirect_uris: vec!["https://a.example/cb".to_string()],
            },
            NOW,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(nameless.error, "invalid_client_metadata");
    let elsewhere = server
        .register(
            Registration {
                client_name: Some("X".to_string()),
                redirect_uris: vec!["http://evil.example/cb".to_string()],
            },
            NOW,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(elsewhere.error, "invalid_redirect_uri");
    let client = registered(&server);
    assert_eq!(client.name, "Claude");
    assert_eq!(server.store().client(&client.id).unwrap().unwrap(), client);
    let shown = Registered::from(client);
    assert_eq!(shown.token_endpoint_auth_method, "none");
    assert_eq!(shown.grant_types, ["authorization_code"]);
}

#[test]
fn an_unknown_client_or_redirect_is_a_page_and_never_a_redirect() {
    let server = server(Answer::Pending);
    let client = registered(&server);
    let unknown = server
        .authorize(
            AuthorizeRequest {
                client_id: Some("nope".to_string()),
                redirect_uri: Some("https://evil.example/".to_string()),
                ..Default::default()
            },
            ISSUER,
            NOW,
        )
        .unwrap()
        .unwrap_err();
    assert!(matches!(unknown, Refusal::Page { status: 400, .. }));
    let elsewhere = server
        .authorize(
            AuthorizeRequest {
                client_id: Some(client.id.clone()),
                redirect_uri: Some("https://evil.example/".to_string()),
                ..Default::default()
            },
            ISSUER,
            NOW,
        )
        .unwrap()
        .unwrap_err();
    assert!(matches!(elsewhere, Refusal::Page { .. }));
}

#[test]
fn a_known_client_without_pkce_is_refused_on_its_redirect_with_its_state() {
    let server = server(Answer::Pending);
    let client = registered(&server);
    let refused = server
        .authorize(
            AuthorizeRequest {
                response_type: Some("code".to_string()),
                client_id: Some(client.id.clone()),
                redirect_uri: Some(client.redirect_uris[0].clone()),
                state: Some("s 1".to_string()),
                ..Default::default()
            },
            ISSUER,
            NOW,
        )
        .unwrap()
        .unwrap_err();
    let Refusal::Redirect(url) = refused else {
        panic!("{refused:?}")
    };
    assert!(
        url.starts_with("https://claude.ai/api/mcp/auth_callback?error=invalid_request&"),
        "{url}"
    );
    assert!(
        url.contains("&state=s%201&iss=https%3A%2F%2Fjckwind.proxy.ing"),
        "{url}"
    );
    let plain = server
        .authorize(
            AuthorizeRequest {
                response_type: Some("code".to_string()),
                client_id: Some(client.id.clone()),
                redirect_uri: Some(client.redirect_uris[0].clone()),
                code_challenge: Some(challenge_of(VERIFIER)),
                code_challenge_method: Some("plain".to_string()),
                ..Default::default()
            },
            ISSUER,
            NOW,
        )
        .unwrap()
        .unwrap_err();
    assert!(matches!(plain, Refusal::Redirect(url) if url.contains("error=invalid_request")));
}

fn let_in(server: &Server<MemoryStore, Always>, client: &Client) -> (Ask, String) {
    let ask = asked(server, client);
    let Progress::Redirect(redirect) = server.progress(&ask.id, NOW).unwrap() else {
        panic!()
    };
    (ask, code_in(&redirect))
}

#[test]
fn a_code_is_bound_to_the_verifier_the_client_and_the_redirect_and_ten_minutes() {
    let server = server(Answer::Approved);
    let client = registered(&server);

    let (_, code) = let_in(&server, &client);
    let wrong_verifier = redeem(
        &server,
        &client,
        &code,
        "wrong-verifier-that-is-long-enough-to-be-well-formed-x",
        NOW + 1,
    )
    .unwrap_err();
    assert_eq!(wrong_verifier.error, "invalid_grant");
    assert_eq!(
        redeem(&server, &client, &code, VERIFIER, NOW + 2)
            .unwrap_err()
            .error,
        "invalid_grant"
    );

    let (_, code) = let_in(&server, &client);
    let other = Client {
        id: "other".to_string(),
        ..client.clone()
    };
    let wrong_client = redeem(&server, &other, &code, VERIFIER, NOW + 1).unwrap_err();
    assert_eq!(wrong_client.error, "invalid_client");
    assert_eq!(wrong_client.status(), 401);

    let (_, code) = let_in(&server, &client);
    let elsewhere = Client {
        redirect_uris: vec!["https://claude.ai/other".to_string()],
        ..client.clone()
    };
    assert_eq!(
        redeem(&server, &elsewhere, &code, VERIFIER, NOW + 1)
            .unwrap_err()
            .error,
        "invalid_grant"
    );

    let (ask, code) = let_in(&server, &client);
    let late = redeem(&server, &client, &code, VERIFIER, NOW + CODE_TTL_SECS + 1).unwrap_err();
    assert_eq!(late.error, "invalid_grant");
    assert_eq!(
        server.progress(&ask.id, NOW + CODE_TTL_SECS + 1).unwrap(),
        Progress::Gone
    );
}

#[test]
fn two_redemptions_in_flight_together_mint_one_token() {
    let server = server(Answer::Approved);
    let client = registered(&server);
    let (_, code) = let_in(&server, &client);
    let outcomes: Vec<Result<Issued, TokenRefusal>> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| redeem(&server, &client, &code, VERIFIER, NOW + 1)))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert!(
        outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
            .all(|refusal| refusal.error == "invalid_grant")
    );
    assert_eq!(server.store().live_tokens(NOW).unwrap().len(), 1);
}

#[test]
fn two_polls_that_both_see_the_yes_are_sent_to_one_code() {
    let server = server(Answer::Approved);
    let client = registered(&server);
    let ask = asked(&server, &client);
    let redirects: Vec<Progress> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| server.progress(&ask.id, NOW + 1).unwrap()))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    let Progress::Redirect(first) = &redirects[0] else {
        panic!("{redirects:?}")
    };
    assert!(redirects.iter().all(|progress| progress == &redirects[0]));
    let held = server.store().ask(&ask.id).unwrap().unwrap();
    assert_eq!(held.code.as_deref(), Some(code_in(first).as_str()));
    assert!(redeem(&server, &client, &code_in(first), VERIFIER, NOW + 2).is_ok());
}

#[test]
fn nobody_answering_is_waiting_then_gone_and_no_is_access_denied() {
    let waiting = server(Answer::Pending);
    let client = registered(&waiting);
    let ask = asked(&waiting, &client);
    assert_eq!(
        waiting.progress(&ask.id, NOW + 60).unwrap(),
        Progress::Waiting
    );
    assert_eq!(
        waiting.progress(&ask.id, NOW + ASK_TTL_SECS + 1).unwrap(),
        Progress::Gone
    );
    assert_eq!(waiting.progress("nope", NOW).unwrap(), Progress::Gone);

    let denied = server(Answer::Denied);
    let client = registered(&denied);
    let ask = asked(&denied, &client);
    let Progress::Denied(url) = denied.progress(&ask.id, NOW).unwrap() else {
        panic!()
    };
    assert!(url.contains("error=access_denied"), "{url}");
    assert!(
        url.contains("&state=xyz&iss=https%3A%2F%2Fjckwind.proxy.ing"),
        "{url}"
    );
}
