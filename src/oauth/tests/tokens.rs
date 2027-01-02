use super::*;

#[test]
fn a_revoked_token_is_not_admitted_and_is_no_longer_a_connection() {
    let server = server(Answer::Approved);
    let client = registered(&server);
    let ask = asked(&server, &client);
    let Progress::Redirect(redirect) = server.progress(&ask.id, NOW).unwrap() else {
        panic!()
    };
    let issued = redeem(&server, &client, &code_in(&redirect), VERIFIER, NOW).unwrap();
    let token = server.admit(&issued.access_token, NOW).unwrap().unwrap();

    assert_eq!(
        server
            .admit(&issued.access_token, NOW + 30)
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(NOW)
    );
    assert_eq!(
        server
            .admit(&issued.access_token, NOW + 61)
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(NOW + 61)
    );

    server.revoke(&issued.access_token, NOW + 100).unwrap();
    assert_eq!(server.admit(&issued.access_token, NOW + 101).unwrap(), None);
    assert!(server.store().live_tokens(NOW).unwrap().is_empty());
    assert_eq!(
        server.store().token(&token.id).unwrap().unwrap().revoked_at,
        Some(NOW + 100)
    );
    server.revoke("nothing", NOW).unwrap();
    assert!(!server.store().revoke_token("nothing", NOW).unwrap());
    assert!(server.store().revoke_token(&token.id, NOW + 200).unwrap());
    assert_eq!(
        server.store().token(&token.id).unwrap().unwrap().revoked_at,
        Some(NOW + 100)
    );
    assert_eq!(server.admit("", NOW).unwrap(), None);
}

#[test]
fn a_request_in_flight_across_a_revoke_cannot_restore_the_connection() {
    let server = server(Answer::Approved);
    let client = registered(&server);
    let ask = asked(&server, &client);
    let Progress::Redirect(redirect) = server.progress(&ask.id, NOW).unwrap() else {
        panic!()
    };
    let issued = redeem(&server, &client, &code_in(&redirect), VERIFIER, NOW).unwrap();

    let in_flight = server
        .store()
        .token_by_hash(&hash_token(&issued.access_token))
        .unwrap()
        .unwrap();
    assert!(in_flight.is_live());
    server.revoke(&issued.access_token, NOW + 10).unwrap();
    server.store().touch_token(&in_flight.id, NOW + 11).unwrap();
    let mut stale = in_flight.clone();
    stale.last_used_at = Some(NOW + 11);
    assert!(server.store().put_token(&stale).is_err());

    assert_eq!(server.admit(&issued.access_token, NOW + 12).unwrap(), None);
    assert!(server.store().live_tokens(NOW).unwrap().is_empty());
    let held = server.store().token(&in_flight.id).unwrap().unwrap();
    assert_eq!(held.revoked_at, Some(NOW + 10));
    assert_eq!(held.last_used_at, None, "a revoked token is not touched");
    server.store().touch_token("nothing", NOW).unwrap();
}

#[test]
fn a_token_opens_its_scope_for_thirty_days_and_then_the_client_asks_again() {
    let server = server(Answer::Approved);
    let client = registered(&server);
    let ask = server
        .authorize(
            AuthorizeRequest {
                response_type: Some("code".to_string()),
                client_id: Some(client.id.clone()),
                redirect_uri: Some(client.redirect_uris[0].clone()),
                scope: Some("inference threads".to_string()),
                state: None,
                nonce: None,
                code_challenge: Some(challenge_of(VERIFIER)),
                code_challenge_method: Some("S256".to_string()),
            },
            ISSUER,
            NOW,
        )
        .unwrap()
        .unwrap();
    let Progress::Redirect(redirect) = server.progress(&ask.id, NOW).unwrap() else {
        panic!()
    };
    let issued = redeem(&server, &client, &code_in(&redirect), VERIFIER, NOW).unwrap();
    assert_eq!(issued.scope, "threads inference");
    assert_eq!(issued.expires_in, Some(TOKEN_TTL_SECS));
    assert_eq!(TOKEN_TTL_SECS, 30 * 24 * 60 * 60);

    let token = server
        .admit(&issued.access_token, NOW + 1)
        .unwrap()
        .unwrap();
    assert_eq!(token.expires_at, NOW + TOKEN_TTL_SECS);
    assert_eq!(token.families(), vec!["threads", "inference"]);
    assert!(token.opens("inference"));
    assert!(!token.opens("mail"));
    assert!(
        server
            .admit(&issued.access_token, NOW + TOKEN_TTL_SECS - 1)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        server
            .store()
            .live_tokens(NOW + TOKEN_TTL_SECS - 1)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        server
            .admit(&issued.access_token, NOW + TOKEN_TTL_SECS)
            .unwrap(),
        None
    );
    assert!(
        server
            .store()
            .live_tokens(NOW + TOKEN_TTL_SECS)
            .unwrap()
            .is_empty()
    );
    let held = server.store().token(&token.id).unwrap().unwrap();
    assert!(held.is_live(), "run out is not taken back");
    assert!(!held.is_live_at(NOW + TOKEN_TTL_SECS));
    assert_eq!(held.last_used_at, Some(NOW + TOKEN_TTL_SECS - 1));
}

#[test]
fn a_source_is_slowed_after_its_share_of_registrations_and_asks() {
    let server = server(Answer::Pending);
    for _ in 0..REGISTER_LIMIT.0 {
        assert!(server.may_register("203.0.113.9", NOW));
    }
    assert!(!server.may_register("203.0.113.9", NOW + 1));
    assert!(server.may_register("203.0.113.10", NOW + 1));
    assert!(server.may_register("203.0.113.9", NOW + REGISTER_LIMIT.1));
    for _ in 0..AUTHORIZE_LIMIT.0 {
        assert!(server.may_ask("203.0.113.9", NOW));
    }
    assert!(!server.may_ask("203.0.113.9", NOW + 1));
    assert!(server.may_ask("loopback", NOW + 1));

    let limiter = Limiter::new(1, 10);
    for source in 0..4096 {
        assert!(limiter.allow(&source.to_string(), NOW));
    }
    assert!(!limiter.allow("0", NOW + 5));
    assert!(limiter.allow("new", NOW + 20));
    assert_eq!(limiter.windows.lock().unwrap().len(), 1);
}
