//! Direct OAuth refresh and store persistence for local Codex credentials (file + macOS Keychain).
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::{
    CodexCredentialsStoreMode, CodexOAuthToken, allow_keychain_for, decode_jwt_payload,
    parse_codex_auth_json, read_codex_credentials_store_mode, resolve_codex_home,
    select_auto_store_prefers_keychain,
};

const DEFAULT_CODEX_OAUTH_ISSUER: &str = "https://auth.openai.com";
const DEFAULT_CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

enum ActiveAuthStore {
    File(PathBuf),
    #[cfg(target_os = "macos")]
    Keychain,
}

fn validate_oauth_issuer(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    if !host.eq_ignore_ascii_case("auth.openai.com") {
        return None;
    }
    Some(trimmed.to_string())
}

fn format_rfc3339_utc_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn atomic_write_auth_json(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .ok_or_else(|| "Codex auth.json has no parent directory".to_string())?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".auth.json.tmp.{pid}.{nanos}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to persist refreshed Codex auth.json: {err}"
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn parse_keychain_account_from_metadata(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let Some((_, rest)) = line.split_once("\"acct\"<blob>=") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(quoted) = rest.strip_prefix('"')
            && let Some(end) = quoted.rfind('"')
        {
            return Some(quoted[..end].to_string());
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn read_macos_keychain_codex_auth_account() -> Result<String, String> {
    let output = std::process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", "Codex Auth"])
        .output()
        .map_err(|_| "Failed to query macOS Keychain for Codex Auth account".to_string())?;
    if !output.status.success() {
        return Err("macOS Keychain Codex Auth item not found".to_string());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_keychain_account_from_metadata(&stdout)
        .filter(|a| !a.is_empty() && !a.contains('\n') && !a.contains('\r'))
        .ok_or_else(|| "Unable to determine macOS Keychain Codex Auth account name".to_string())
}

#[cfg(target_os = "macos")]
fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(target_os = "macos")]
fn write_macos_keychain_codex_auth(bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let account = read_macos_keychain_codex_auth_account()?;
    let escaped_account = account.replace('\\', "\\\\").replace('"', "\\\"");
    let hex_payload = encode_hex_lower(bytes);
    let script = format!(
        "add-generic-password -U -s \"Codex Auth\" -a \"{escaped_account}\" -X {hex_payload}\n"
    );
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("Failed to launch macOS security tool: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|err| format!("Failed to send Keychain update to security tool: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("Failed waiting for macOS security tool: {err}"))?;
    if !output.status.success() {
        return Err("Failed to persist refreshed Codex credentials to macOS Keychain".to_string());
    }
    Ok(())
}

fn load_active_auth_document(
    codex_home: Option<&Path>,
) -> Result<(ActiveAuthStore, Value), String> {
    let dir = resolve_codex_home(codex_home)
        .ok_or_else(|| "Unable to resolve CODEX_HOME for OAuth refresh".to_string())?;
    let mode = read_codex_credentials_store_mode(&dir);
    let auth_path = dir.join("auth.json");
    let allow_keychain = allow_keychain_for(codex_home);

    let read_file_raw = || std::fs::read(&auth_path).ok();
    let parse_doc = |raw: Vec<u8>, label: &str| -> Result<Value, String> {
        serde_json::from_slice(&raw).map_err(|_| format!("Local Codex {label} is malformed"))
    };

    match mode {
        CodexCredentialsStoreMode::Ephemeral => {
            Err("Local Codex credentials store is ephemeral and cannot be refreshed".to_string())
        }
        CodexCredentialsStoreMode::File => {
            let raw = read_file_raw().ok_or_else(|| {
                "Local Codex auth.json is unavailable for OAuth refresh".to_string()
            })?;
            Ok((
                ActiveAuthStore::File(auth_path),
                parse_doc(raw, "auth.json")?,
            ))
        }
        CodexCredentialsStoreMode::Keyring => {
            if !allow_keychain {
                return Err(
                    "macOS Keychain Codex Auth is disabled for non-default CODEX_HOME".to_string(),
                );
            }
            #[cfg(target_os = "macos")]
            {
                let raw = super::read_macos_keychain_codex_auth_raw().ok_or_else(|| {
                    "macOS Keychain Codex Auth is unavailable for OAuth refresh".to_string()
                })?;
                Ok((
                    ActiveAuthStore::Keychain,
                    parse_doc(raw, "Keychain Codex Auth")?,
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                Err("Keyring Codex OAuth refresh is only supported on macOS".to_string())
            }
        }
        CodexCredentialsStoreMode::Auto => {
            let file_entry = read_file_raw().map(|r| {
                let tok = parse_codex_auth_json(&r);
                (r, tok)
            });
            #[cfg(target_os = "macos")]
            let kc_entry = allow_keychain
                .then(super::read_macos_keychain_codex_auth_raw)
                .flatten()
                .map(|r| {
                    let tok = parse_codex_auth_json(&r);
                    (r, tok)
                });
            #[cfg(not(target_os = "macos"))]
            let kc_entry: Option<(Vec<u8>, Option<CodexOAuthToken>)> = {
                let _ = allow_keychain;
                None
            };

            match (file_entry, kc_entry) {
                (Some((fr, Some(ft))), Some((kr, Some(kt)))) => {
                    if select_auto_store_prefers_keychain(&ft, &kt) {
                        #[cfg(target_os = "macos")]
                        {
                            return Ok((
                                ActiveAuthStore::Keychain,
                                parse_doc(kr, "Keychain Codex Auth")?,
                            ));
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            let _ = kr;
                        }
                    }
                    Ok((
                        ActiveAuthStore::File(auth_path),
                        parse_doc(fr, "auth.json")?,
                    ))
                }
                (Some((fr, Some(_))), _) => Ok((
                    ActiveAuthStore::File(auth_path),
                    parse_doc(fr, "auth.json")?,
                )),
                (_, Some((kr, Some(_)))) => {
                    #[cfg(target_os = "macos")]
                    {
                        Ok((
                            ActiveAuthStore::Keychain,
                            parse_doc(kr, "Keychain Codex Auth")?,
                        ))
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let _ = kr;
                        Err("Local Codex credentials are unavailable for OAuth refresh".to_string())
                    }
                }
                (Some((fr, None)), _) => Ok((
                    ActiveAuthStore::File(auth_path),
                    parse_doc(fr, "auth.json")?,
                )),
                (None, Some((kr, None))) => {
                    #[cfg(target_os = "macos")]
                    {
                        Ok((
                            ActiveAuthStore::Keychain,
                            parse_doc(kr, "Keychain Codex Auth")?,
                        ))
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let _ = kr;
                        Err("Local Codex credentials are unavailable for OAuth refresh".to_string())
                    }
                }
                (None, None) => {
                    Err("Local Codex credentials are unavailable for OAuth refresh".to_string())
                }
            }
        }
    }
}

/// Refresh the local Codex OAuth access token directly against OpenAI's OAuth
/// token endpoint and persist the updated credentials back to `auth.json` or macOS Keychain.
pub async fn refresh_local_codex_oauth_token(
    http: &reqwest::Client,
    codex_home: Option<&Path>,
) -> Result<CodexOAuthToken, String> {
    let (store, mut doc) = load_active_auth_document(codex_home)?;

    let (refresh_token, issuer, client_id) = {
        let tokens = doc
            .get("tokens")
            .and_then(Value::as_object)
            .ok_or_else(|| "Local Codex credentials have no tokens object".to_string())?;
        let refresh_token = tokens
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Local Codex credentials have no refresh_token".to_string())?
            .to_string();
        let provenance = tokens.get("oauth_provenance").and_then(Value::as_object);
        let issuer = provenance
            .and_then(|p| p.get("issuer"))
            .and_then(Value::as_str)
            .and_then(validate_oauth_issuer)
            .unwrap_or_else(|| DEFAULT_CODEX_OAUTH_ISSUER.to_string());
        let jwt_client_id = tokens
            .get("access_token")
            .and_then(Value::as_str)
            .and_then(decode_jwt_payload)
            .and_then(|v| {
                v.get("client_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
        let client_id = provenance
            .and_then(|p| p.get("client_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(jwt_client_id)
            .unwrap_or_else(|| DEFAULT_CODEX_OAUTH_CLIENT_ID.to_string());
        (refresh_token, issuer, client_id)
    };

    let token_url = format!("{issuer}/oauth/token");
    let body = serde_json::json!({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
    });
    let response = http
        .post(&token_url)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|_| "Codex OAuth token refresh request failed".to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "Codex OAuth token refresh rejected with HTTP {}",
            status.as_u16()
        ));
    }
    let payload: Value = response
        .json()
        .await
        .map_err(|_| "Codex OAuth token refresh returned invalid JSON".to_string())?;
    let new_access = payload
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Codex OAuth token refresh response missing access_token".to_string())?
        .to_string();
    let new_refresh = payload
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let new_id = payload
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(tokens) = doc.get_mut("tokens").and_then(Value::as_object_mut) {
        tokens.insert("access_token".to_string(), Value::String(new_access));
        if let Some(rt) = new_refresh {
            tokens.insert("refresh_token".to_string(), Value::String(rt));
        }
        if let Some(id_tok) = new_id {
            tokens.insert("id_token".to_string(), Value::String(id_tok));
        }
    }
    if let Some(root_obj) = doc.as_object_mut() {
        root_obj.insert(
            "last_refresh".to_string(),
            Value::String(format_rfc3339_utc_now()),
        );
    }

    let serialized = match store {
        ActiveAuthStore::File(auth_path) => {
            let bytes = serde_json::to_vec_pretty(&doc)
                .map_err(|_| "Failed to serialize refreshed Codex auth.json".to_string())?;
            atomic_write_auth_json(&auth_path, &bytes)?;
            bytes
        }
        #[cfg(target_os = "macos")]
        ActiveAuthStore::Keychain => {
            let bytes = serde_json::to_vec(&doc)
                .map_err(|_| "Failed to serialize refreshed Codex Keychain payload".to_string())?;
            write_macos_keychain_codex_auth(&bytes)?;
            bytes
        }
    };

    parse_codex_auth_json(&serialized)
        .ok_or_else(|| "Refreshed Codex credentials could not be parsed".to_string())
}
