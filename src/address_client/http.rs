use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::identity::encode_hex;

fn http() -> Result<reqwest::Client, ClientError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|error| ClientError::Transport(error.to_string()))
}

fn request(
    method: reqwest::Method,
    base_url: &str,
    path: &str,
) -> Result<reqwest::RequestBuilder, ClientError> {
    let base = base_url.trim_end_matches('/');
    let mut builder = http()?.request(method, format!("{base}{path}"));
    if is_loopback(base) {
        builder = builder.header("cf-connecting-ip", "127.0.0.1");
    }
    Ok(builder)
}

fn no_answer(error: reqwest::Error) -> ClientError {
    if error.is_builder() {
        ClientError::Transport(error.to_string())
    } else {
        ClientError::Unreachable(error.to_string())
    }
}

async fn send(builder: reqwest::RequestBuilder) -> Result<(u16, String), ClientError> {
    let response = builder.send().await.map_err(no_answer)?;
    let status = response.status().as_u16();
    let body = response.text().await.map_err(no_answer)?;
    Ok((status, body))
}

fn parse_json(body: &str) -> Result<Value, ClientError> {
    serde_json::from_str(body)
        .map_err(|error| ClientError::Transport(format!("unreadable answer: {error}")))
}

fn refused(status: u16, body: &str) -> ClientError {
    ClientError::Refused {
        status,
        body: body.chars().take(READ_AT_MOST).collect(),
    }
}

fn client_data(status: u16, body: &str) -> Result<Value, ClientError> {
    if status == 401 {
        return Err(ClientError::Unauthorized);
    }
    if !(200..300).contains(&status) {
        return Err(refused(status, body));
    }
    let answer = parse_json(body)?;
    if answer.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(ClientError::Refused {
            status,
            body: answer
                .get("error")
                .map(Value::to_string)
                .unwrap_or_else(|| body.chars().take(READ_AT_MOST).collect()),
        });
    }
    Ok(answer.get("data").cloned().unwrap_or(Value::Null))
}

fn bearer(builder: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    builder.header("authorization", format!("Bearer {token}"))
}

fn generate_pkce_pair() -> (String, String, String) {
    let mut verifier_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut verifier_bytes);
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let mut state_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut state_bytes);
    let state = encode_hex(&state_bytes);
    (verifier, challenge, state)
}

pub async fn register(
    base_url: &str,
    client_name: &str,
    redirect_uri: &str,
) -> Result<String, ClientError> {
    let payload = json!({
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let (status, body) = send(
        request(reqwest::Method::POST, base_url, "/oauth/register")?
            .header("accept", "application/json")
            .json(&payload),
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(refused(status, &body));
    }
    parse_json(&body)?
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|client_id| !client_id.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ClientError::Transport("registration answered no client_id".into()))
}

pub async fn ask(
    base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
) -> Result<Asked, ClientError> {
    ask_signed(base_url, client_id, redirect_uri, scope, &|_| None).await
}

pub async fn ask_signed(
    base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    prove: &(dyn Fn(&str) -> Option<String> + Send + Sync),
) -> Result<Asked, ClientError> {
    let (verifier, challenge, state) = generate_pkce_pair();
    let final_scope = match prove(&challenge) {
        Some(word) => format!("{scope} {word}"),
        None => scope.to_string(),
    };
    let enc = |s: &str| utf8_percent_encode(s, UNRESERVED).to_string();
    let path = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        enc(client_id),
        enc(redirect_uri),
        enc(&final_scope),
        enc(&state),
        enc(&challenge),
    );
    let (status, body) =
        send(request(reqwest::Method::GET, base_url, &path)?.header("accept", "application/json"))
            .await?;
    if status != 200 {
        return Err(refused(status, &body));
    }
    let ask_id = parse_json(&body)?
        .get("ask")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ClientError::Transport("the authorize answer named no ask".into()))?;
    Ok(Asked {
        ask_id,
        verifier,
        state,
    })
}

pub async fn poll(base_url: &str, ask_id: &str) -> Result<AskProgress, ClientError> {
    let encoded = utf8_percent_encode(ask_id, UNRESERVED);
    let (status, body) = send(request(
        reqwest::Method::GET,
        base_url,
        &format!("/oauth/ask/{encoded}"),
    )?)
    .await?;
    if status == 404 {
        return Ok(AskProgress::Gone);
    }
    if status != 200 {
        return Err(refused(status, &body));
    }
    let answer = parse_json(&body)?;
    let redirect = answer
        .get("redirect")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok(match answer.get("status").and_then(Value::as_str) {
        Some("waiting") => AskProgress::Waiting,
        Some("let_in") => AskProgress::LetIn(redirect),
        Some("refused") => AskProgress::Refused,
        Some("gone") => AskProgress::Gone,
        other => {
            return Err(ClientError::Transport(format!(
                "the ask answered an unknown status {other:?}"
            )));
        }
    })
}

pub async fn redeem(
    base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Result<IssuedToken, ClientError> {
    let body_form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        utf8_percent_encode(code, UNRESERVED),
        utf8_percent_encode(redirect_uri, UNRESERVED),
        utf8_percent_encode(client_id, UNRESERVED),
        utf8_percent_encode(verifier, UNRESERVED),
    );
    let (status, body) = send(
        request(reqwest::Method::POST, base_url, "/oauth/token")?
            .header("accept", "application/json")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body_form),
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(refused(status, &body));
    }
    let answer = parse_json(&body)?;
    let access_token = answer
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ClientError::Transport("the token answer carried no bearer".into()))?;
    Ok(IssuedToken {
        access_token,
        scope: answer
            .get("scope")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

pub async fn revoke(base_url: &str, token: &str) -> Result<(), ClientError> {
    let body_form = format!("token={}", utf8_percent_encode(token, UNRESERVED));
    let (status, body) = send(
        request(reqwest::Method::POST, base_url, "/oauth/revoke")?
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body_form),
    )
    .await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(refused(status, &body))
    }
}

pub async fn create_thread(
    base_url: &str,
    token: &str,
    title: &str,
    party_title: &str,
    agent: &str,
    message: &str,
    attachments: &[RemoteAttachment],
) -> Result<String, ClientError> {
    let mut payload = json!({
        "title": title,
        "party_title": party_title,
        "kind": "direct",
        "participant": {"agent_id": agent},
        "message": message,
        "worksite": "none",
    });
    if !attachments.is_empty() {
        payload["attachments"] = attachments_payload(attachments);
    }
    let (status, body) = send(bearer(
        request(reqwest::Method::POST, base_url, "/client/v1/threads")?.json(&payload),
        token,
    ))
    .await?;
    client_data(status, &body)?
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ClientError::Transport("the new thread has no id".into()))
}

pub async fn send_message(
    base_url: &str,
    token: &str,
    thread_id: &str,
    content: &str,
    party_title: Option<&str>,
    attachments: &[RemoteAttachment],
) -> Result<(), ClientError> {
    let mut payload = json!({"content": content});
    if !attachments.is_empty() {
        payload["attachments"] = attachments_payload(attachments);
    }
    if let Some(title) = party_title {
        payload["party_title"] = json!(title);
    }
    let encoded = utf8_percent_encode(thread_id, UNRESERVED);
    let (status, body) = send(bearer(
        request(
            reqwest::Method::POST,
            base_url,
            &format!("/client/v1/threads/{encoded}/messages"),
        )?
        .json(&payload),
        token,
    ))
    .await?;
    client_data(status, &body).map(|_| ())
}

pub async fn send_passive_message(
    base_url: &str,
    token: &str,
    thread_id: &str,
    author_display_name: &str,
    role: &str,
    content: &str,
) -> Result<(), ClientError> {
    let payload = json!({
        "passive": true,
        "passive_content": content,
        "author_display_name": author_display_name,
        "role": role,
    });
    let encoded = utf8_percent_encode(thread_id, UNRESERVED);
    let (status, body) = send(bearer(
        request(
            reqwest::Method::POST,
            base_url,
            &format!("/client/v1/threads/{encoded}/messages"),
        )?
        .json(&payload),
        token,
    ))
    .await?;
    client_data(status, &body).map(|_| ())
}

pub async fn queue_idle(base_url: &str, token: &str, thread_id: &str) -> Result<bool, ClientError> {
    let encoded = utf8_percent_encode(thread_id, UNRESERVED);
    let (status, body) = send(bearer(
        request(
            reqwest::Method::GET,
            base_url,
            &format!("/client/v1/threads/{encoded}/queue-idle"),
        )?,
        token,
    ))
    .await?;
    Ok(client_data(status, &body)?
        .get("idle")
        .and_then(Value::as_bool)
        .unwrap_or(false))
}

pub async fn messages_page_after(
    base_url: &str,
    token: &str,
    thread_id: &str,
    after: i64,
    after_id: Option<&str>,
) -> Result<RemoteMessagesPage, ClientError> {
    let encoded = utf8_percent_encode(thread_id, UNRESERVED);
    let path = format!("/client/v1/threads/{encoded}/messages?after={after}&limit=500");
    let builder = request(reqwest::Method::GET, base_url, &path)?;
    let (status, body) = send(bearer(builder.query(&[("after_id", after_id)]), token)).await?;
    serde_json::from_value(client_data(status, &body)?)
        .map_err(|error| ClientError::Transport(format!("unreadable message page: {error}")))
}

pub async fn messages_after(
    base_url: &str,
    token: &str,
    thread_id: &str,
    mut after: i64,
) -> Result<Vec<RemoteItem>, ClientError> {
    let mut after_id = None;
    let mut items = Vec::new();
    loop {
        let page =
            messages_page_after(base_url, token, thread_id, after, after_id.as_deref()).await?;
        items.extend(page.items);
        if !page.has_more {
            return Ok(items);
        }
        if page.next_cursor_id.as_deref().is_none_or(str::is_empty)
            || (page.next_cursor, page.next_cursor_id.as_deref()) <= (after, after_id.as_deref())
        {
            return Err(ClientError::Transport(
                "message page has no advancing continuation cursor".into(),
            ));
        }
        after = page.next_cursor;
        after_id = page.next_cursor_id;
    }
}

pub async fn agent_avatar(
    base_url: &str,
    token: &str,
    agent: &str,
) -> Result<Option<Avatar>, ClientError> {
    let encoded = utf8_percent_encode(agent, UNRESERVED);
    let response = bearer(
        request(
            reqwest::Method::GET,
            base_url,
            &format!("/client/v1/agents/{encoded}/avatar"),
        )?,
        token,
    )
    .send()
    .await
    .map_err(no_answer)?;
    let status = response.status().as_u16();
    if status == 401 {
        return Err(ClientError::Unauthorized);
    }
    if matches!(status, 403 | 404) {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        let body = response.text().await.unwrap_or_default();
        return Err(refused(status, &body));
    }
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().to_ascii_lowercase())
    };
    let extension = match header("content-type")
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
    {
        Some("image/png") => "png",
        Some("image/jpeg") => "jpg",
        Some("image/gif") => "gif",
        Some("image/webp") => "webp",
        _ => return Ok(None),
    };
    let tintable = header(AVATAR_TINTABLE_HEADER).as_deref() == Some("true");
    if response
        .content_length()
        .is_some_and(|length| length > MAX_AVATAR_BYTES as u64)
    {
        return Ok(None);
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(no_answer)? {
        if bytes.len() + chunk.len() > MAX_AVATAR_BYTES {
            return Ok(None);
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(Avatar {
        bytes,
        extension,
        tintable,
    }))
}
