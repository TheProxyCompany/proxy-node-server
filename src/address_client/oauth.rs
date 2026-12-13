use super::{ClientError, parse_json, refused, request, send};
use crate::identity::encode_hex;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub ask_id: String,
    pub verifier: String,
    pub state: String,
    pub scope: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskProgress {
    Waiting,
    LetIn(String),
    Refused,
    Gone,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Redirect {
    pub code: String,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub client_id: Option<String>,
}

impl Redirect {
    pub fn parse(url: &str) -> Option<Self> {
        let query = url.split_once('?')?.1;
        let query = query.split('#').next().unwrap_or("");
        let mut redirect = Redirect::default();
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode_str(value).decode_utf8().ok()?.into_owned();
            match name {
                "code" => redirect.code = value,
                "state" => redirect.state = Some(value),
                "iss" => redirect.iss = Some(value),
                "client_id" => redirect.client_id = Some(value),
                _ => {}
            }
        }
        (!redirect.code.is_empty()).then_some(redirect)
    }
}

#[derive(Clone, Debug)]
pub struct IssuedToken {
    pub access_token: String,
    pub scope: Option<String>,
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
    let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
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
        scope: final_scope,
    })
}

pub async fn poll(base_url: &str, ask_id: &str) -> Result<AskProgress, ClientError> {
    let encoded = utf8_percent_encode(ask_id, NON_ALPHANUMERIC);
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
        utf8_percent_encode(code, NON_ALPHANUMERIC),
        utf8_percent_encode(redirect_uri, NON_ALPHANUMERIC),
        utf8_percent_encode(client_id, NON_ALPHANUMERIC),
        utf8_percent_encode(verifier, NON_ALPHANUMERIC),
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
    let body_form = format!("token={}", utf8_percent_encode(token, NON_ALPHANUMERIC));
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
