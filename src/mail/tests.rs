//! Unit and integration tests for `src/mail/` (MIME parser/builder,
//! `MemoryMailStore`, `FileMailStore`, HTTP `mail_router`, `webmail_router`, and
//! `net::gate` mail route helpers).

use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{
    EdgeMailDeliverySecretSource, FileMailStore, InboundEmailPayload, MailDraft, MailError,
    MailMessagePatch, MailStore, MemoryMailStore, OutboundMailer, SendEmailRequest,
    build_raw_rfc5322, mail_router_with_edge_secret, parse_raw_rfc5322, webmail_router,
};
use crate::net::gate::{
    EDGE_MAIL_DELIVERY_HEADER, family_of, is_edge_mail_inbound_request, is_public_pages_request,
};

struct RecordingMailer {
    sent: Mutex<Vec<(String, Vec<String>, String)>>,
}

impl RecordingMailer {
    fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl OutboundMailer for RecordingMailer {
    async fn send_raw_mime(
        &self,
        from: &str,
        to: &[String],
        raw_rfc5322: &str,
        _req: &SendEmailRequest,
    ) -> Result<(), MailError> {
        self.sent
            .lock()
            .unwrap()
            .push((from.to_string(), to.to_vec(), raw_rfc5322.to_string()));
        Ok(())
    }
}

async fn serve_test_app(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    format!("http://{addr}")
}

async fn send_req(
    base_url: &str,
    method: reqwest::Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let client = reqwest::Client::new();
    let mut builder = client.request(method, format!("{base_url}{uri}"));
    if let Some(v) = body {
        builder = builder
            .header("content-type", "application/json")
            .body(v.to_string());
    }
    let resp = builder.send().await.expect("send request");
    let status = StatusCode::from_u16(resp.status().as_u16()).expect("status");
    let text = resp.text().await.expect("body text");
    let json = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, json, text)
}

#[test]
fn parse_and_build_rfc5322_roundtrip_and_multipart() {
    let req = SendEmailRequest {
        from_name: Some("Eden".to_string()),
        to: vec!["alex@proxy.ing".to_string()],
        cc: Some(vec!["team@proxy.ing".to_string()]),
        bcc: None,
        reply_to: Some("eden@proxy.ing".to_string()),
        subject: "Launch checklist".to_string(),
        text_body: "Plain text body for the checklist.".to_string(),
        html_body: Some("<p>HTML <strong>checklist</strong> body.</p>".to_string()),
        in_reply_to: Some("<parent-1@proxy.ing>".to_string()),
        references: Some(vec![
            "<root-0@proxy.ing>".to_string(),
            "<parent-1@proxy.ing>".to_string(),
        ]),
        draft_id: None,
    };
    let raw = build_raw_rfc5322("eden@proxy.ing", Some("Eden"), &req, "<msg-42@proxy.ing>");
    let parsed = parse_raw_rfc5322(raw.as_bytes());
    assert_eq!(parsed.from, "eden@proxy.ing");
    assert_eq!(parsed.from_name.as_deref(), Some("Eden"));
    assert_eq!(parsed.to, vec!["alex@proxy.ing".to_string()]);
    assert_eq!(parsed.cc, vec!["team@proxy.ing".to_string()]);
    assert_eq!(parsed.reply_to.as_deref(), Some("eden@proxy.ing"));
    assert_eq!(parsed.subject, "Launch checklist");
    assert_eq!(parsed.message_id.as_deref(), Some("<msg-42@proxy.ing>"));
    assert_eq!(parsed.in_reply_to.as_deref(), Some("<parent-1@proxy.ing>"));
    assert_eq!(parsed.references.len(), 2);
    assert_eq!(parsed.text_body, "Plain text body for the checklist.");
    assert_eq!(
        parsed.html_body.as_deref(),
        Some("<p>HTML <strong>checklist</strong> body.</p>")
    );
}

#[test]
fn parse_rfc5322_decodes_quoted_printable_and_base64_attachments() {
    let raw = concat!(
        "From: \"Jack Wind\" <jack@proxy.ing>\r\n",
        "To: eden@proxy.ing\r\n",
        "Subject: Open Source Email\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n",
        "--b1\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
        "Hello=20Proxy=20World!\r\n",
        "--b1\r\n",
        "Content-Type: text/plain; name=\"note.txt\"\r\n",
        "Content-Disposition: attachment; filename=\"note.txt\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "cHJveHktaW5n\r\n",
        "--b1--\r\n"
    );
    let parsed = parse_raw_rfc5322(raw.as_bytes());
    assert_eq!(parsed.from, "jack@proxy.ing");
    assert_eq!(parsed.from_name.as_deref(), Some("Jack Wind"));
    assert_eq!(parsed.text_body, "Hello Proxy World!");
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].filename, "note.txt");
    assert_eq!(parsed.attachments[0].size_bytes, 9);
}

#[test]
fn file_mail_store_persists_messages_drafts_and_reads_domain_username() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("proxy-ing-domains.json"),
        r#"[{"username":"jappleseed","isEnabled":true}]"#,
    )
    .expect("write domains");

    let store = FileMailStore::new(dir.path(), "fallback");
    assert_eq!(store.username(), "jappleseed");
    assert_eq!(store.account_address(), "jappleseed@proxy.ing");

    let inbound = store
        .ingest_inbound(InboundEmailPayload {
            recipient: "jappleseed@proxy.ing".to_string(),
            sender: "alice@example.com".to_string(),
            sender_name: Some("Alice".to_string()),
            subject: Some("Welcome to proxy.ing".to_string()),
            text_body: Some("Inspectable open-source webmail.".to_string()),
            ..Default::default()
        })
        .expect("ingest inbound");
    assert!(inbound.unread);
    assert_eq!(inbound.folder, "inbox");

    let draft = store
        .save_draft(MailDraft {
            id: String::new(),
            account_address: String::new(),
            to: vec!["bob@example.com".to_string()],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "Draft subject".to_string(),
            text_body: "Draft body".to_string(),
            html_body: None,
            in_reply_to: None,
            updated_at: String::new(),
        })
        .expect("save draft");

    // Re-open store from disk to verify persistence
    let reopened = FileMailStore::new(dir.path(), "fallback");
    let listed = reopened
        .list_messages(Some("inbox"), Some("open-source"), true, 50)
        .expect("list messages");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, inbound.id);

    let updated = reopened
        .update_message_flags(
            &inbound.id,
            MailMessagePatch {
                unread: Some(false),
                starred: Some(true),
                folder: Some("archive".to_string()),
            },
        )
        .expect("update flags");
    assert!(!updated.unread);
    assert!(updated.starred);
    assert_eq!(updated.folder, "archive");

    let drafts = reopened.list_drafts().expect("list drafts");
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].id, draft.id);
    assert!(reopened.delete_draft(&draft.id).expect("delete draft"));
    assert!(reopened.list_drafts().expect("list drafts").is_empty());
}

#[tokio::test]
async fn mail_and_webmail_routers_handle_full_lifecycle() {
    let store = Arc::new(MemoryMailStore::new("eden"));
    let mailer = Arc::new(RecordingMailer::new());
    // Fixed(None) pins the rollout state so this lifecycle test does not depend
    // on whether the developer running it happens to export the shared secret.
    let api = mail_router_with_edge_secret(
        store.clone(),
        Some(mailer.clone() as Arc<dyn OutboundMailer>),
        EdgeMailDeliverySecretSource::Fixed(None),
    );
    let api_base = serve_test_app(api).await;

    let raw_mime = concat!(
        "From: \"Satoshi\" <satoshi@gmx.com>\r\n",
        "To: eden@proxy.ing\r\n",
        "Subject: P2P Cash\r\n",
        "Message-ID: <p2p-1@gmx.com>\r\n\r\n",
        "Checking out eden@proxy.ing."
    );
    let (status, created, _) = send_req(
        &api_base,
        reqwest::Method::POST,
        "/inbound",
        Some(serde_json::json!({
            "recipient": "eden@proxy.ing",
            "sender": "satoshi@gmx.com",
            "raw_rfc5322_base64": STANDARD.encode(raw_mime.as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let msg_id = created["id"].as_str().expect("msg id").to_string();
    assert_eq!(created["subject"], "P2P Cash");

    let (status, account, _) = send_req(&api_base, reqwest::Method::GET, "/account", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(account["address"], "eden@proxy.ing");
    assert_eq!(account["outbound_ready"], true);

    let (status, list_res, _) = send_req(
        &api_base,
        reqwest::Method::GET,
        "/messages?folder=inbox&unread_only=true",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_res["messages"].as_array().unwrap().len(), 1);

    let (status, patched, _) = send_req(
        &api_base,
        reqwest::Method::PATCH,
        &format!("/messages/{msg_id}"),
        Some(serde_json::json!({ "unread": false, "starred": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["unread"], false);
    assert_eq!(patched["starred"], true);

    let (status, sent_res, _) = send_req(
        &api_base,
        reqwest::Method::POST,
        "/send",
        Some(serde_json::json!({
            "to": ["satoshi@gmx.com"],
            "subject": "Re: P2P Cash",
            "text_body": "Received loud and clear.",
            "in_reply_to": "<p2p-1@gmx.com>"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sent_res["ok"], true);
    assert_eq!(sent_res["message"]["folder"], "sent");
    assert_eq!(mailer.sent.lock().unwrap().len(), 1);

    let web_base = serve_test_app(webmail_router(store)).await;
    let (status, _, html) = send_req(&web_base, reqwest::Method::GET, "/inbox", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("eden@proxy.ing"));
    assert!(html.contains("SPF/DKIM Verified"));
}

#[test]
fn gate_recognizes_public_inbox_edge_inbound_and_mail_family() {
    assert!(is_public_pages_request(&Method::GET, "/inbox"));
    assert!(is_public_pages_request(&Method::GET, "/client/inbox"));
    assert!(is_public_pages_request(&Method::GET, "/p/_mail"));
    assert!(is_public_pages_request(&Method::GET, "/p/_profile.json"));

    let mut headers = HeaderMap::new();
    headers.insert(EDGE_MAIL_DELIVERY_HEADER, HeaderValue::from_static("1"));
    assert!(is_edge_mail_inbound_request(
        &Method::POST,
        "/client/v1/proxy-ing/mail/inbound",
        &headers
    ));
    assert!(is_edge_mail_inbound_request(
        &Method::POST,
        "/v1/mail/inbound",
        &headers
    ));
    assert!(!is_edge_mail_inbound_request(
        &Method::GET,
        "/v1/mail/inbound",
        &headers
    ));

    assert_eq!(
        family_of(&Method::GET, "/client/v1/proxy-ing/mail/messages"),
        Some("mail")
    );
    assert_eq!(family_of(&Method::POST, "/v1/mail/send"), Some("mail"));
}

// ---------------------------------------------------------------------------
// Edge mail delivery signature (origin half of
// `proxy-web-services/cloudflare/workers/_shared/edge-mail-signature.ts`).
//
// These tests sign the way the edge worker signs, with their own HMAC and their
// own copy of the canonical string, so a drift on either side fails here instead
// of in production.
// ---------------------------------------------------------------------------

const EDGE_INBOUND_URI: &str = "/inbound";
/// Stand-in for the provisioned secret. Never a real one.
const TEST_EDGE_MAIL_SECRET: &str = "test-only-edge-mail-delivery-secret";

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

fn edge_delivery_canonical(timestamp: &str, username: &str, body: &str) -> String {
    format!("v1\n{timestamp}\n{username}\n{body}")
}

fn edge_delivery_signature(secret: &str, timestamp: &str, username: &str, body: &str) -> String {
    use hmac::Mac as _;
    let mut mac =
        hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).expect("hmac takes any key");
    mac.update(edge_delivery_canonical(timestamp, username, body).as_bytes());
    let mut hex = String::new();
    for byte in mac.finalize().into_bytes() {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("v1={hex}")
}

fn edge_delivery_headers(timestamp: u64, signature: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            crate::net::gate::EDGE_MAIL_DELIVERY_TIMESTAMP_HEADER,
            timestamp.to_string(),
        ),
        (
            crate::net::gate::EDGE_MAIL_DELIVERY_SIGNATURE_HEADER,
            signature.to_string(),
        ),
    ]
}

fn signed_edge_headers(secret: &str, username: &str, body: &str) -> Vec<(&'static str, String)> {
    let timestamp = unix_now();
    let signature = edge_delivery_signature(secret, &timestamp.to_string(), username, body);
    edge_delivery_headers(timestamp, &signature)
}

fn edge_inbound_body(recipient: &str) -> String {
    serde_json::json!({
        "recipient": recipient,
        "sender": "satoshi@gmx.com",
        "subject": "P2P Cash",
        "text_body": "Checking out proxy.ing.",
        "received_at": "2026-12-29T00:00:00Z",
    })
    .to_string()
}

/// POST a delivery exactly as the edge worker does, with the raw body bytes that
/// were signed, and report the origin's delivery-state stamp beside the reply.
async fn post_edge_delivery(
    base_url: &str,
    body: &str,
    headers: &[(&str, String)],
) -> (StatusCode, Option<String>, Value) {
    let client = reqwest::Client::new();
    let mut builder = client
        .post(format!("{base_url}{EDGE_INBOUND_URI}"))
        .header("content-type", "application/json")
        .body(body.to_string());
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let resp = builder.send().await.expect("send delivery");
    let status = StatusCode::from_u16(resp.status().as_u16()).expect("status");
    let state = resp
        .headers()
        .get(crate::net::gate::EDGE_MAIL_DELIVERY_STATE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let text = resp.text().await.expect("body text");
    (
        status,
        state,
        serde_json::from_str(&text).unwrap_or(Value::Null),
    )
}

async fn serve_mailbox_with_secret(
    username: &str,
    secret: Option<&str>,
) -> (String, Arc<MemoryMailStore>) {
    let store = Arc::new(MemoryMailStore::new(username));
    let base = serve_test_app(mail_router_with_edge_secret(
        store.clone(),
        None,
        EdgeMailDeliverySecretSource::Fixed(secret.map(str::to_string)),
    ))
    .await;
    (base, store)
}

/// Known answer produced by the real thing: `edge-mail-signature.ts` at
/// b033757, run under node with `crypto.subtle`, secret "vector-secret", no
/// trailing newline anywhere. If the two sides ever drift this fails first.
#[test]
fn edge_delivery_canonical_string_matches_the_edge_helper_byte_for_byte() {
    let secret = "vector-secret";
    let timestamp = "1767225600";
    let username = "eden";
    let body = r#"{"recipient":"eden@proxy.ing","sender":"satoshi@gmx.com","subject":"P2P Cash"}"#;

    let canonical =
        crate::net::gate::edge_mail_delivery_canonical(timestamp, username, body.as_bytes());
    assert_eq!(
        String::from_utf8(canonical).expect("utf8"),
        format!("v1\n{timestamp}\n{username}\n{body}")
    );
    assert_eq!(
        crate::net::gate::edge_mail_delivery_signature(
            secret,
            timestamp,
            username,
            body.as_bytes()
        ),
        "af9fd4de4a7656d6bf98ae47e2c498dcb6cf07fc0146d099d0c9bfee2ca5e04d"
    );
}

#[tokio::test]
async fn edge_delivery_with_valid_signature_is_accepted() {
    let (base, store) = serve_mailbox_with_secret("eden", Some(TEST_EDGE_MAIL_SECRET)).await;
    let body = edge_inbound_body("eden@proxy.ing");
    let headers = signed_edge_headers(TEST_EDGE_MAIL_SECRET, "eden", &body);

    let (status, state, created) = post_edge_delivery(&base, &body, &headers).await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "signed delivery must be stored"
    );
    assert_eq!(
        state.as_deref(),
        Some("verified"),
        "origin must report the check it ran"
    );
    assert_eq!(created["subject"], "P2P Cash");
    assert_eq!(
        store
            .list_messages(None, None, false, 10)
            .expect("list")
            .len(),
        1
    );
}

#[tokio::test]
async fn edge_delivery_without_signature_is_rejected() {
    let (base, store) = serve_mailbox_with_secret("eden", Some(TEST_EDGE_MAIL_SECRET)).await;
    let body = edge_inbound_body("eden@proxy.ing");

    let (status, state, reply) = post_edge_delivery(&base, &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unsigned delivery must fail closed"
    );
    assert_eq!(state.as_deref(), Some("rejected"));
    assert_eq!(reply["reason"], "missing_timestamp");

    let legacy_only = vec![(crate::net::gate::EDGE_MAIL_DELIVERY_HEADER, "1".to_string())];
    let (status, _, reply) = post_edge_delivery(&base, &body, &legacy_only).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the legacy trust flag on its own must not authorize a delivery"
    );
    assert_eq!(reply["reason"], "missing_timestamp");

    let timestamp_only = vec![(
        crate::net::gate::EDGE_MAIL_DELIVERY_TIMESTAMP_HEADER,
        unix_now().to_string(),
    )];
    let (status, _, reply) = post_edge_delivery(&base, &body, &timestamp_only).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply["reason"], "missing_signature");

    assert!(
        store
            .list_messages(None, None, false, 10)
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn edge_delivery_with_stale_timestamp_in_either_direction_is_rejected() {
    let (base, store) = serve_mailbox_with_secret("eden", Some(TEST_EDGE_MAIL_SECRET)).await;
    let body = edge_inbound_body("eden@proxy.ing");
    let now = unix_now();

    for drift in [-301_i64, 301] {
        let timestamp = (now as i64 + drift) as u64;
        let signature =
            edge_delivery_signature(TEST_EDGE_MAIL_SECRET, &timestamp.to_string(), "eden", &body);
        let headers = edge_delivery_headers(timestamp, &signature);
        let (status, state, reply) = post_edge_delivery(&base, &body, &headers).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a timestamp {drift}s from now must be rejected"
        );
        assert_eq!(state.as_deref(), Some("rejected"));
        assert_eq!(reply["reason"], "stale_timestamp");
    }

    // Two seconds inside the window still lands, so only the boundary is refused.
    let inside = (now as i64 - 298) as u64;
    let signature =
        edge_delivery_signature(TEST_EDGE_MAIL_SECRET, &inside.to_string(), "eden", &body);
    let headers = edge_delivery_headers(inside, &signature);
    let (status, _, _) = post_edge_delivery(&base, &body, &headers).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        store
            .list_messages(None, None, false, 10)
            .expect("list")
            .len(),
        1
    );
}

#[tokio::test]
async fn edge_delivery_with_tampered_body_is_rejected() {
    let (base, store) = serve_mailbox_with_secret("eden", Some(TEST_EDGE_MAIL_SECRET)).await;
    let signed_body = edge_inbound_body("eden@proxy.ing");
    let headers = signed_edge_headers(TEST_EDGE_MAIL_SECRET, "eden", &signed_body);

    let tampered = signed_body.replace("P2P Cash", "P2P Cash, wire the funds");
    assert_ne!(signed_body, tampered);
    let (status, _, reply) = post_edge_delivery(&base, &tampered, &headers).await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a changed body must not verify"
    );
    assert_eq!(reply["reason"], "bad_signature");
    assert!(
        store
            .list_messages(None, None, false, 10)
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn edge_delivery_signature_does_not_authorize_another_recipient() {
    let (base, store) = serve_mailbox_with_secret("eden", Some(TEST_EDGE_MAIL_SECRET)).await;
    let body = edge_inbound_body("eden@proxy.ing");

    // Signature minted for ivy's mailbox, replayed at eden's origin.
    let ivy_headers = signed_edge_headers(TEST_EDGE_MAIL_SECRET, "ivy", &body);
    let (status, _, reply) = post_edge_delivery(&base, &body, &ivy_headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply["reason"], "bad_signature");

    // Correct signature for eden's mailbox over a body addressed to ivy.
    let swapped_body = edge_inbound_body("ivy@proxy.ing");
    let eden_headers = signed_edge_headers(TEST_EDGE_MAIL_SECRET, "eden", &swapped_body);
    let (status, _, reply) = post_edge_delivery(&base, &swapped_body, &eden_headers).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a signature for this mailbox must not carry mail for another"
    );
    assert_eq!(reply["reason"], "recipient_mismatch");

    assert!(
        store
            .list_messages(None, None, false, 10)
            .expect("list")
            .is_empty()
    );
}

/// Rollout state: no shared secret on this origin yet. Mail must keep flowing,
/// but never silently: every delivery is stamped and logged as unverified, and a
/// bad signature is caught the moment the secret is provisioned.
#[tokio::test]
async fn edge_delivery_without_configured_secret_is_stamped_not_silent() {
    let (base, store) = serve_mailbox_with_secret("eden", None).await;
    let body = edge_inbound_body("eden@proxy.ing");

    let (status, state, _) = post_edge_delivery(&base, &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "an unconfigured secret must not black-hole inbound mail during rollout"
    );
    assert_eq!(
        state.as_deref(),
        Some("secret-unconfigured"),
        "the origin must stamp the unverified state instead of accepting silently"
    );
    assert_eq!(
        store
            .list_messages(None, None, false, 10)
            .expect("list")
            .len(),
        1
    );

    // A signature for the wrong mailbox is still reported as unverified, so the
    // stamp never claims verification it did not do.
    let ivy_headers = signed_edge_headers(TEST_EDGE_MAIL_SECRET, "ivy", &body);
    let (_, state, _) = post_edge_delivery(&base, &body, &ivy_headers).await;
    assert_eq!(state.as_deref(), Some("secret-unconfigured"));
}
