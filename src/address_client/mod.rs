//! Client for speaking to another person's `<name>.proxy.ing` address over OAuth 2.1 + PKCE
//! and the `/client/v1/*` thread/agent routes.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

mod http;
pub use http::*;

#[derive(Debug, Deserialize)]
pub struct RemoteMessagesPage {
    pub items: Vec<RemoteItem>,
    #[serde(default)]
    pub next_cursor: i64,
    pub next_cursor_id: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

pub const AVATAR_TINTABLE_HEADER: &str = "x-proxy-avatar-tintable";
pub const ACCENT_COLOR_HEADER: &str = "x-proxy-accent-color";
pub const TOKEN_REVOKED_HEADER: &str = "x-proxy-token-revoked";
pub const MAX_AVATAR_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SEAT_AVATARS_PER_REQUEST: usize = 16;
pub const MAX_SEAT_AVATARS_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const NO_SUCH_CLIENT: &str = "No client with that client_id has registered here";
const READ_AT_MOST: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("the address explicitly revoked this connection")]
    Revoked,
    #[error("the address no longer admits this connection")]
    Unauthorized,
    #[error("{status} from the address: {body}")]
    Refused { status: u16, body: String },
    #[error("{0}")]
    Unreachable(String),
    #[error("{0}")]
    Transport(String),
}

fn edge_offline(status: u16) -> bool {
    matches!(status, 502..=504 | 520..=530)
}

impl ClientError {
    pub fn is_unreachable(&self) -> bool {
        match self {
            Self::Unreachable(_) => true,
            Self::Refused { status, .. } => edge_offline(*status),
            Self::Revoked | Self::Unauthorized | Self::Transport(_) => false,
        }
    }

    pub fn is_missing_route(&self) -> bool {
        matches!(self, Self::Refused { status: 404, .. })
    }

    pub fn is_refusal(&self) -> bool {
        match self {
            Self::Refused { status, .. } => {
                (400..500).contains(status) && !matches!(status, 408 | 429)
            }
            Self::Revoked | Self::Unauthorized => true,
            Self::Unreachable(_) | Self::Transport(_) => false,
        }
    }

    pub fn is_unknown_client(&self) -> bool {
        matches!(self, Self::Refused { status: 400, body } if body.contains(NO_SUCH_CLIENT))
    }

    pub fn plainly(&self) -> String {
        match self {
            Self::Refused { status, body } => match readable(body) {
                Some(said) => format!("the address answered {status}: {said}"),
                None => format!("the address answered {status}"),
            },
            other => other.to_string(),
        }
    }
}

fn readable(body: &str) -> Option<String> {
    let body = body
        .char_indices()
        .nth(READ_AT_MOST)
        .map_or(body, |(end, _)| &body[..end]);
    let body = body.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if body.is_empty() {
        return None;
    }
    let said = if body.starts_with('<') {
        page_words(body)?
    } else if let Ok(Value::Object(answer)) = serde_json::from_str::<Value>(body) {
        let said = ["error_description", "error", "message"]
            .iter()
            .find_map(|key| answer.get(*key).and_then(Value::as_str))?;
        one_line(said)
    } else {
        one_line(body)
    };
    (!said.is_empty()).then(|| said.chars().take(160).collect())
}

fn page_words(page: &str) -> Option<String> {
    let (heading, rest) = element_text(page, "h1").or_else(|| element_text(page, "title"))?;
    let message = element_text(rest, "p")
        .map(|(message, _)| message)
        .unwrap_or_default();
    let said = match (heading.is_empty(), message.is_empty()) {
        (_, true) => heading,
        (true, false) => message,
        (false, false) => format!("{}. {message}", heading.trim_end_matches('.')),
    };
    (!said.is_empty()).then_some(said)
}

fn element_text<'a>(html: &'a str, tag: &str) -> Option<(String, &'a str)> {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut from = 0;
    let inner = loop {
        let after = from + lower[from..].find(&open)? + open.len();
        if lower[after..].starts_with(|c: char| c == '>' || c.is_ascii_whitespace()) {
            break after + lower[after..].find('>')? + 1;
        }
        from = after;
    };
    let end = inner + lower[inner..].find(&close)?;
    Some((words(&html[inner..end]), &html[end + close.len()..]))
}

fn words(fragment: &str) -> String {
    let mut text = String::with_capacity(fragment.len());
    let mut in_tag = false;
    for c in fragment.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                text.push(' ');
            }
            _ if in_tag => {}
            _ => text.push(c),
        }
    }
    one_line(
        &text
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&"),
    )
}

fn one_line(text: &str) -> String {
    let kept: String = text
        .chars()
        .filter(|&c| !is_direction_mark(c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    kept.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_direction_mark(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub ask_id: String,
    pub verifier: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskProgress {
    Waiting,
    LetIn(String),
    Refused,
    Redeemed,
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

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RemoteAttachment {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(
        default,
        rename = "data_base64",
        deserialize_with = "decode_attachment_data"
    )]
    pub data: Vec<u8>,
}

fn decode_attachment_data<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let encoded = Option::<String>::deserialize(deserializer)?;
    encoded.map_or_else(
        || Ok(Vec::new()),
        |encoded| STANDARD.decode(encoded).map_err(serde::de::Error::custom),
    )
}

pub(crate) fn attachments_payload(attachments: &[RemoteAttachment]) -> Value {
    Value::Array(
        attachments
            .iter()
            .map(|attachment| {
                json!({
                    "kind": attachment.kind,
                    "mime_type": attachment.mime_type,
                    "filename": attachment.filename,
                    "data_base64": STANDARD.encode(&attachment.data),
                })
            })
            .collect(),
    )
}

#[derive(Clone, Debug, Deserialize)]
pub struct RemoteItem {
    #[serde(default)]
    pub id: Option<String>,
    pub sequence_number: i64,
    #[serde(default)]
    pub role: Option<String>,
    pub item_type: String,
    #[serde(default)]
    pub author_id: Option<String>,
    #[serde(default)]
    pub author_display_name: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub metadata: Option<String>,
    #[serde(default)]
    pub attachments: Vec<RemoteAttachment>,
}

impl RemoteItem {
    pub fn is_assistant_message(&self) -> bool {
        self.role.as_deref() == Some("assistant") && self.item_type == "message"
    }

    pub fn is_user_message(&self) -> bool {
        self.role.as_deref() == Some("user") && self.item_type == "message"
    }

    pub fn is_passive_mirror(&self) -> bool {
        self.metadata_json()
            .and_then(|v| v.get("passive_mirror").and_then(serde_json::Value::as_bool))
            == Some(true)
    }

    pub fn is_error_item(&self) -> bool {
        if self.item_type == "error" {
            return true;
        }
        self.metadata_json().is_some_and(|v| {
            v.get("system_kind").and_then(serde_json::Value::as_str) == Some("error")
        })
    }

    pub fn source_message_id(&self) -> Option<String> {
        self.metadata_json()
            .and_then(|v| {
                v.get("source_message_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .filter(|s| !s.is_empty())
    }

    fn metadata_json(&self) -> Option<serde_json::Value> {
        self.metadata
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Avatar {
    pub bytes: Vec<u8>,
    pub extension: &'static str,
    pub tintable: bool,
    pub accent_color: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteSeatAvatar {
    pub address: String,
    pub agent: String,
    pub name: String,
    pub data_base64: Option<String>,
    pub extension: Option<String>,
    pub tintable: bool,
    pub clear: bool,
}

pub(crate) fn seat_avatars_payload(seat_avatars: &[RemoteSeatAvatar]) -> Value {
    Value::Array(
        seat_avatars
            .iter()
            .map(|seat| {
                let mut item = json!({
                    "address": seat.address,
                    "agent": seat.agent,
                    "name": seat.name,
                    "tintable": seat.tintable,
                    "clear": seat.clear,
                });
                if let Some(data) = seat.data_base64.as_deref() {
                    item["data_base64"] = json!(data);
                }
                if let Some(ext) = seat.extension.as_deref() {
                    item["extension"] = json!(ext);
                }
                item
            })
            .collect(),
    )
}

pub fn is_loopback(base_url: &str) -> bool {
    let Some(rest) = base_url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let host = authority
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
        .map_or(authority, |(host, _)| host);
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

pub fn base_url_is_allowed(base_url: &str, address: &str) -> bool {
    if base_url.contains(char::is_whitespace) || base_url.contains('#') {
        return false;
    }
    if base_url == format!("https://{address}.proxy.ing") {
        return true;
    }
    is_loopback(base_url) && !base_url.trim_start_matches("http://").contains('/')
}

#[cfg(test)]
#[path = "../address_client_tests.rs"]
mod tests;
