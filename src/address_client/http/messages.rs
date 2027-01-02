use super::*;

pub struct ThreadCreateRequest<'a> {
    pub title: &'a str,
    pub party_title: &'a str,
    pub agent: &'a str,
    pub message: &'a str,
    pub attachments: &'a [RemoteAttachment],
    pub part_roles: &'a [&'a str],
    pub seat_avatars: &'a [RemoteSeatAvatar],
}

pub struct PassiveMessageRequest<'a> {
    pub thread_id: &'a str,
    pub author_display_name: &'a str,
    pub role: &'a str,
    pub content: &'a str,
    pub attachments: &'a [RemoteAttachment],
    pub sender_address: Option<&'a str>,
    pub party_message_id: Option<&'a str>,
}

fn attach_part_roles(payload: &mut Value, part_roles: &[&str]) {
    if !part_roles
        .iter()
        .any(|role| role.eq_ignore_ascii_case("assistant") || role.eq_ignore_ascii_case("agent"))
    {
        return;
    }
    payload["part_roles"] = json!(part_roles);
    if part_roles.len() == 1 {
        payload["role"] = json!(part_roles[0]);
    }
}

pub async fn create_thread(
    base_url: &str,
    token: &str,
    req: ThreadCreateRequest<'_>,
) -> Result<String, ClientError> {
    let mut payload = json!({
        "title": req.title,
        "party_title": req.party_title,
        "kind": "direct",
        "participant": {"agent_id": req.agent},
        "message": req.message,
        "worksite": "none",
    });
    attach_part_roles(&mut payload, req.part_roles);
    if !req.attachments.is_empty() {
        payload["attachments"] = attachments_payload(req.attachments);
    }
    if !req.seat_avatars.is_empty() {
        payload["seat_avatars"] = seat_avatars_payload(req.seat_avatars);
    }
    let (status, headers, body) = send_with_headers(bearer(
        request(reqwest::Method::POST, base_url, "/client/v1/threads")?.json(&payload),
        token,
    ))
    .await?;
    client_data_with_headers(status, &headers, &body)?
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ClientError::Transport("the new thread has no id".into()))
}

#[allow(clippy::too_many_arguments)]
pub async fn send_message(
    base_url: &str,
    token: &str,
    thread_id: &str,
    content: &str,
    party_title: Option<&str>,
    attachments: &[RemoteAttachment],
    part_roles: &[&str],
    seat_avatars: &[RemoteSeatAvatar],
) -> Result<(), ClientError> {
    let mut payload = json!({"content": content});
    attach_part_roles(&mut payload, part_roles);
    if !attachments.is_empty() {
        payload["attachments"] = attachments_payload(attachments);
    }
    if let Some(title) = party_title {
        payload["party_title"] = json!(title);
    }
    if !seat_avatars.is_empty() {
        payload["seat_avatars"] = seat_avatars_payload(seat_avatars);
    }
    post_message(base_url, token, thread_id, &payload).await
}

pub async fn send_passive_message(
    base_url: &str,
    token: &str,
    req: PassiveMessageRequest<'_>,
) -> Result<(), ClientError> {
    let mut payload = json!({
        "passive": true,
        "passive_content": req.content,
        "author_display_name": req.author_display_name,
        "role": req.role,
    });
    if req.role.eq_ignore_ascii_case("assistant") || req.role.eq_ignore_ascii_case("agent") {
        payload["author_kind"] = json!("agent");
    }
    if let Some(addr) = req.sender_address.map(str::trim).filter(|s| !s.is_empty()) {
        payload["sender_address"] = json!(addr);
    }
    if let Some(message_id) = req
        .party_message_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["party_message_id"] = json!(message_id);
    }
    if !req.attachments.is_empty() {
        payload["attachments"] = attachments_payload(req.attachments);
    }
    post_message(base_url, token, req.thread_id, &payload).await
}

async fn post_message(
    base_url: &str,
    token: &str,
    thread_id: &str,
    payload: &Value,
) -> Result<(), ClientError> {
    let encoded = utf8_percent_encode(thread_id, UNRESERVED);
    let (status, headers, body) = send_with_headers(bearer(
        request(
            reqwest::Method::POST,
            base_url,
            &format!("/client/v1/threads/{encoded}/messages"),
        )?
        .json(payload),
        token,
    ))
    .await?;
    client_data_with_headers(status, &headers, &body).map(|_| ())
}
