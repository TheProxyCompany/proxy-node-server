use super::*;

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
    title: &str,
    party_title: &str,
    agent: &str,
    message: &str,
    attachments: &[RemoteAttachment],
    part_roles: &[&str],
) -> Result<String, ClientError> {
    let mut payload = json!({
        "title": title,
        "party_title": party_title,
        "kind": "direct",
        "participant": {"agent_id": agent},
        "message": message,
        "worksite": "none",
    });
    attach_part_roles(&mut payload, part_roles);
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
    part_roles: &[&str],
) -> Result<(), ClientError> {
    let mut payload = json!({"content": content});
    attach_part_roles(&mut payload, part_roles);
    if !attachments.is_empty() {
        payload["attachments"] = attachments_payload(attachments);
    }
    if let Some(title) = party_title {
        payload["party_title"] = json!(title);
    }
    post_message(base_url, token, thread_id, &payload).await
}

pub async fn send_passive_message(
    base_url: &str,
    token: &str,
    thread_id: &str,
    author_display_name: &str,
    role: &str,
    content: &str,
    attachments: &[RemoteAttachment],
    sender_address: Option<&str>,
    party_message_id: Option<&str>,
) -> Result<(), ClientError> {
    let mut payload = json!({
        "passive": true,
        "passive_content": content,
        "author_display_name": author_display_name,
        "role": role,
    });
    if role.eq_ignore_ascii_case("assistant") || role.eq_ignore_ascii_case("agent") {
        payload["author_kind"] = json!("agent");
    }
    if let Some(addr) = sender_address.map(str::trim).filter(|s| !s.is_empty()) {
        payload["sender_address"] = json!(addr);
    }
    if let Some(message_id) = party_message_id.map(str::trim).filter(|s| !s.is_empty()) {
        payload["party_message_id"] = json!(message_id);
    }
    if !attachments.is_empty() {
        payload["attachments"] = attachments_payload(attachments);
    }
    post_message(base_url, token, thread_id, &payload).await
}

async fn post_message(
    base_url: &str,
    token: &str,
    thread_id: &str,
    payload: &Value,
) -> Result<(), ClientError> {
    let encoded = utf8_percent_encode(thread_id, UNRESERVED);
    let (status, body) = send(bearer(
        request(
            reqwest::Method::POST,
            base_url,
            &format!("/client/v1/threads/{encoded}/messages"),
        )?
        .json(payload),
        token,
    ))
    .await?;
    client_data(status, &body).map(|_| ())
}
