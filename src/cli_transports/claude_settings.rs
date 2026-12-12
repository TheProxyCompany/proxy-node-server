//! Claude Code settings mirror -- reads and writes the user's real
//! `~/.claude/settings.json` permissions, the same file the harness reads.
//!
//! Follows the setup.rs discipline: parse the whole file, mutate only the
//! keys we own, preserve everything else, write back atomically.

use crate::sqlite::SqliteError;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

/// Permission modes Claude Code accepts for `permissions.defaultMode`.
pub const PERMISSION_MODES: [&str; 6] = [
    "acceptEdits",
    "auto",
    "bypassPermissions",
    "default",
    "dontAsk",
    "plan",
];

/// Server-level allow rule covering every tool on Proxy's MCP server.
pub const PROXY_SERVER_RULE: &str = "mcp__proxy";

#[derive(Debug, Serialize)]
pub struct ClaudeSettingsSummary {
    pub default_mode: Option<String>,
    pub allow_count: usize,
    pub deny_count: usize,
    pub proxy_grant: bool,
    pub stale_rules: Vec<String>,
}

pub struct ClaudeSettings {
    /// `~/.claude/settings.json` -- permissions and defaultMode.
    settings_path: PathBuf,
    /// `~/.claude.json` -- Claude Code's MCP config; `mcpServers` keys (top
    /// level and per project) are the configured server names.
    mcp_config_path: PathBuf,
}

impl ClaudeSettings {
    pub fn new() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
        Self {
            settings_path: home.join(".claude").join("settings.json"),
            mcp_config_path: home.join(".claude.json"),
        }
    }

    #[cfg(test)]
    pub fn with_paths(settings_path: PathBuf, mcp_config_path: PathBuf) -> Self {
        Self {
            settings_path,
            mcp_config_path,
        }
    }

    pub fn read_summary(&self) -> Result<ClaudeSettingsSummary, SqliteError> {
        let settings = self.load()?;
        let permissions = settings.get("permissions");
        let allow = permissions
            .and_then(|p| p.get("allow"))
            .and_then(Value::as_array);
        let deny_count = permissions
            .and_then(|p| p.get("deny"))
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        let default_mode = permissions
            .and_then(|p| p.get("defaultMode"))
            .and_then(Value::as_str)
            .map(str::to_string);

        let configured = self.configured_server_names();
        let mut proxy_grant = false;
        let mut stale_rules = Vec::new();
        if let Some(rules) = allow {
            for rule in rules.iter().filter_map(Value::as_str) {
                if rule == PROXY_SERVER_RULE {
                    proxy_grant = true;
                }
                if is_stale(rule, configured.as_ref()) {
                    stale_rules.push(rule.to_string());
                }
            }
        }

        Ok(ClaudeSettingsSummary {
            default_mode,
            allow_count: allow.map(Vec::len).unwrap_or(0),
            deny_count,
            proxy_grant,
            stale_rules,
        })
    }

    pub fn set_default_mode(&self, mode: &str) -> Result<(), SqliteError> {
        if !PERMISSION_MODES.contains(&mode) {
            return Err(SqliteError::Other(format!(
                "Invalid Claude Code permission mode '{}'. Expected one of: {}",
                mode,
                PERMISSION_MODES.join(", ")
            )));
        }

        let mut settings = self.load()?;
        permissions_object(&mut settings)?.insert("defaultMode".to_string(), json!(mode));
        self.store(&settings)
    }

    pub fn set_proxy_grant(&self, enabled: bool) -> Result<(), SqliteError> {
        let mut settings = self.load()?;
        let allow = allow_array(&mut settings)?;
        let present = allow
            .iter()
            .any(|rule| rule.as_str() == Some(PROXY_SERVER_RULE));

        if enabled && !present {
            allow.push(json!(PROXY_SERVER_RULE));
        } else if !enabled {
            allow.retain(|rule| rule.as_str() != Some(PROXY_SERVER_RULE));
        }
        self.store(&settings)
    }

    /// Remove allow rules that reference MCP servers absent from the user's
    /// MCP config. Returns the removed rules.
    pub fn sweep_stale(&self) -> Result<Vec<String>, SqliteError> {
        let mut settings = self.load()?;
        let configured = self.configured_server_names();
        let mut removed = Vec::new();

        if let Some(allow) = settings
            .get_mut("permissions")
            .and_then(|p| p.get_mut("allow"))
            .and_then(Value::as_array_mut)
        {
            allow.retain(|rule| match rule.as_str() {
                Some(text) if is_stale(text, configured.as_ref()) => {
                    removed.push(text.to_string());
                    false
                }
                _ => true,
            });
        }

        if !removed.is_empty() {
            self.store(&settings)?;
        }
        Ok(removed)
    }

    fn load(&self) -> Result<Value, SqliteError> {
        if !self.settings_path.exists() {
            return Ok(json!({}));
        }
        let content = fs::read_to_string(&self.settings_path)
            .map_err(|e| SqliteError::Other(format!("Failed to read settings.json: {}", e)))?;
        serde_json::from_str(&content)
            .map_err(|e| SqliteError::Other(format!("Failed to parse settings.json: {}", e)))
    }

    fn store(&self, settings: &Value) -> Result<(), SqliteError> {
        let dir = self
            .settings_path
            .parent()
            .ok_or_else(|| SqliteError::Other("Invalid settings path".to_string()))?;
        fs::create_dir_all(dir).map_err(|e| {
            SqliteError::Other(format!("Failed to create .claude directory: {}", e))
        })?;

        let content = serde_json::to_string_pretty(settings)
            .map_err(|e| SqliteError::Other(format!("Failed to serialize settings: {}", e)))?;
        let tmp_path = self.settings_path.with_extension("json.gc-tmp");
        fs::write(&tmp_path, content)
            .map_err(|e| SqliteError::Other(format!("Failed to write settings.json: {}", e)))?;
        fs::rename(&tmp_path, &self.settings_path)
            .map_err(|e| SqliteError::Other(format!("Failed to replace settings.json: {}", e)))
    }

    /// Server names configured in `~/.claude.json`, or `None` when the file
    /// is missing or unreadable (stale detection then falls back to the
    /// known-dead `eden` server only).
    fn configured_server_names(&self) -> Option<HashSet<String>> {
        let content = fs::read_to_string(&self.mcp_config_path).ok()?;
        let config: Value = serde_json::from_str(&content).ok()?;

        let mut names = HashSet::new();
        if let Some(servers) = config.get("mcpServers").and_then(Value::as_object) {
            names.extend(servers.keys().cloned());
        }
        if let Some(projects) = config.get("projects").and_then(Value::as_object) {
            for project in projects.values() {
                if let Some(servers) = project.get("mcpServers").and_then(Value::as_object) {
                    names.extend(servers.keys().cloned());
                }
            }
        }
        Some(names)
    }
}

impl Default for ClaudeSettings {
    fn default() -> Self {
        Self::new()
    }
}

/// A rule is stale when it targets an MCP server that is not configured.
/// Plugin-provided servers (`mcp__plugin_...`) live outside `~/.claude.json`
/// and are never flagged.
fn is_stale(rule: &str, configured: Option<&HashSet<String>>) -> bool {
    let Some(rest) = rule.strip_prefix("mcp__") else {
        return false;
    };
    let server = rest.split("__").next().unwrap_or(rest);
    match configured {
        Some(names) => !server.starts_with("plugin_") && !names.contains(server),
        None => server == "eden",
    }
}

fn permissions_object(
    settings: &mut Value,
) -> Result<&mut serde_json::Map<String, Value>, SqliteError> {
    settings
        .as_object_mut()
        .ok_or_else(|| SqliteError::Other("settings.json root is not an object".to_string()))?
        .entry("permissions")
        .or_insert(json!({}))
        .as_object_mut()
        .ok_or_else(|| SqliteError::Other("settings.json permissions is not an object".to_string()))
}

fn allow_array(settings: &mut Value) -> Result<&mut Vec<Value>, SqliteError> {
    permissions_object(settings)?
        .entry("allow")
        .or_insert(json!([]))
        .as_array_mut()
        .ok_or_else(|| {
            SqliteError::Other("settings.json permissions.allow is not an array".to_string())
        })
}
