// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Safe regular-file JSON parsing, hook command matching, and MCP endpoint/command scrubbing.

use std::borrow::Cow;
use std::path::Path;

use serde_json::Value;

use grdr_model::McpServerEntry;
use grdr_ports::LocalFsPort;

const MAX_CONFIG_READ_BYTES: u64 = 1_048_576;
const MAX_JSON_INSPECT_DEPTH: usize = 64;
const SECRET_TOKEN_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
];
const SECRET_ASSIGNMENTS: &[&str] = &["token=", "password=", "secret=", "api_key=", "key="];
const SYSTEM_PATH_PREFIXES: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/opt/",
    "/lib/",
    "/etc/",
    "/applications/",
    "/system/",
    "c:/program files/",
    "c:/program files (x86)/",
    "c:/windows/",
];

struct PendingTomlMcp {
    name: String,
    command: Option<String>,
    url: Option<String>,
    pinned: bool,
}

pub(crate) fn read_json(path: &Path, fs: &dyn LocalFsPort) -> Result<Value, String> {
    let raw = fs.read_bounded_regular_string(path, MAX_CONFIG_READ_BYTES)?;
    serde_json::from_str(&raw).map_err(|e| {
        format!(
            "invalid JSON at line {}, column {} ({:?})",
            e.line(),
            e.column(),
            e.classify()
        )
    })
}

pub(crate) fn json_contains_hook_command(val: &Value, root_key: &str, hook_command: &str) -> bool {
    let key = if root_key.is_empty() {
        "hooks"
    } else {
        root_key
    };
    let Some(hooks) = val.get(key) else {
        return false;
    };
    json_value_contains_hook_command(hooks, hook_command)
}

pub(crate) fn json_value_contains_hook_command(val: &Value, expected_cmd: &str) -> bool {
    let expected_bin = expected_basename_normalized(expected_cmd);
    if expected_bin.is_empty() {
        return false;
    }
    let mut stack = vec![(val, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_INSPECT_DEPTH {
            continue;
        }
        match node {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth.saturating_add(1)));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if matches!(k.as_str(), "command" | "cmd" | "script") {
                        if let Some(text) = v.as_str()
                            && !text.contains("://")
                            && command_basename_normalized(text) == expected_bin
                        {
                            return true;
                        }
                        if k == "command"
                            && let Some(items) = v.as_array()
                            && let Some(text) = items.first().and_then(Value::as_str)
                            && !text.contains("://")
                            && command_basename_normalized(text) == expected_bin
                        {
                            return true;
                        }
                    }
                    if v.is_object() || v.is_array() {
                        stack.push((v, depth.saturating_add(1)));
                    }
                }
            }
            _ => {}
        }
    }
    false
}

pub(crate) fn extract_mcp_servers_by_key(
    val: &Value,
    preferred_key: &str,
    source_agent: &str,
    config_path: &Path,
    out: &mut Vec<McpServerEntry>,
) {
    let servers = if !preferred_key.is_empty() {
        val.get(preferred_key)
    } else {
        None
    }
    .or_else(|| val.get("mcpServers"))
    .or_else(|| val.get("servers"))
    .or_else(|| val.get("mcp"))
    .or_else(|| val.get("context_servers"))
    .and_then(Value::as_object);
    let Some(map) = servers else {
        return;
    };

    for (name, cfg) in map {
        let transport = if cfg.get("url").is_some() {
            "http"
        } else {
            "stdio"
        };
        let command = cfg
            .get("command")
            .and_then(Value::as_str)
            .map(command_basename)
            .or_else(|| cfg.get("url").and_then(Value::as_str).map(strip_url_query))
            .unwrap_or_else(|| "unknown".into());

        out.push(McpServerEntry {
            name: name.clone(),
            transport: transport.into(),
            command,
            source_agent: source_agent.into(),
            source_agents: vec![source_agent.into()],
            config_path: display_path(config_path),
            pinned: is_non_empty_json_str(cfg.get("digest"))
                || is_non_empty_json_str(cfg.get("sha256")),
        });
    }
}

fn flush_toml_mcp(
    pending: Option<PendingTomlMcp>,
    source_agent: &str,
    config_path: &Path,
    out: &mut Vec<McpServerEntry>,
) {
    let Some(entry) = pending else {
        return;
    };
    let (transport, command) = if let Some(cmd) = entry.command.as_deref() {
        let base = command_basename(cmd);
        let cleaned = if base.is_empty() {
            "stdio-toml".into()
        } else {
            base
        };
        ("stdio", cleaned)
    } else if let Some(url) = entry.url.as_deref() {
        let cleaned = strip_url_query(url);
        let value = if cleaned.is_empty() {
            "stdio-toml".into()
        } else {
            cleaned
        };
        ("http", value)
    } else {
        ("stdio", "stdio-toml".into())
    };
    out.push(McpServerEntry {
        name: entry.name,
        transport: transport.into(),
        command,
        source_agent: source_agent.into(),
        source_agents: vec![source_agent.into()],
        config_path: display_path(config_path),
        pinned: entry.pinned,
    });
}

fn parse_toml_scalar_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '"' {
                return Some(out);
            }
            if c == '\\'
                && let Some(esc) = chars.next()
            {
                out.push(esc);
                continue;
            }
            out.push(c);
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let end = rest.find('\'')?;
        return rest.get(..end).map(str::to_owned);
    }
    let no_comment = trimmed.split('#').next().unwrap_or(trimmed).trim();
    if no_comment.is_empty() {
        None
    } else {
        Some(no_comment.to_owned())
    }
}

pub(crate) fn extract_toml_mcp_headers(
    text: &str,
    source_agent: &str,
    config_path: &Path,
    out: &mut Vec<McpServerEntry>,
) {
    let mut current: Option<PendingTomlMcp> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            flush_toml_mcp(current.take(), source_agent, config_path, out);
            if let Some(rest) = trimmed.strip_prefix("[mcp_servers.")
                && let Some(raw_name) = rest.strip_suffix(']')
            {
                let unquoted = raw_name.trim().trim_matches('"').trim_matches('\'').trim();
                if !unquoted.is_empty() && !unquoted.contains('.') {
                    current = Some(PendingTomlMcp {
                        name: unquoted.to_owned(),
                        command: None,
                        url: None,
                        pinned: false,
                    });
                }
            }
            continue;
        }
        if let Some(pending) = current.as_mut()
            && let Some((raw_k, raw_v)) = trimmed.split_once('=')
        {
            match raw_k.trim() {
                "command" => {
                    if let Some(cmd) = parse_toml_scalar_string(raw_v)
                        && !cmd.is_empty()
                    {
                        pending.command = Some(cmd);
                    }
                }
                "url" => {
                    if let Some(url) = parse_toml_scalar_string(raw_v)
                        && !url.is_empty()
                    {
                        pending.url = Some(url);
                    }
                }
                "digest" | "sha256"
                    if parse_toml_scalar_string(raw_v).is_some_and(|s| !s.trim().is_empty()) =>
                {
                    pending.pinned = true;
                }
                _ => {}
            }
        }
    }
    flush_toml_mcp(current.take(), source_agent, config_path, out);
}

fn leading_exec_token(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut backslashes = 0usize;
        for ch in after_quote.chars() {
            if ch == '\\' {
                backslashes = backslashes.saturating_add(1);
            } else if ch == '"' {
                for _ in 0..(backslashes / 2) {
                    out.push('\\');
                }
                if backslashes % 2 == 1 {
                    out.push('"');
                    backslashes = 0;
                } else {
                    return Cow::Owned(out);
                }
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    if trimmed.starts_with('\'') {
        let mut out = String::new();
        let mut rest = trimmed;
        while let Some(after_open) = rest.strip_prefix('\'') {
            let Some(close) = after_open.find('\'') else {
                break;
            };
            if let Some(seg) = after_open.get(..close) {
                out.push_str(seg);
            }
            let tail = after_open.get(close.saturating_add(1)..).unwrap_or("");
            if let Some(after_escaped) = tail.strip_prefix("\\'") {
                out.push('\'');
                rest = after_escaped;
            } else {
                return Cow::Owned(out);
            }
        }
    }
    Cow::Borrowed(trimmed.split_whitespace().next().unwrap_or(""))
}

/// Whether a hook entry's command value runs `hook_command`: the same program, not a URL.
pub(crate) fn runs_hook_command(val: &Value, hook_command: &str) -> bool {
    let expected_bin = expected_basename_normalized(hook_command);
    let text = match val {
        Value::String(text) => Some(text.as_str()),
        Value::Array(items) => items.first().and_then(Value::as_str),
        _ => None,
    };
    !expected_bin.is_empty()
        && text
            .is_some_and(|t| !t.contains("://") && command_basename_normalized(t) == expected_bin)
}

fn expected_basename_normalized(raw: &str) -> String {
    let trimmed = raw.trim();
    let token = if trimmed.starts_with(['\'', '"']) {
        leading_exec_token(trimmed)
    } else {
        Cow::Borrowed(trimmed)
    };
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(token.as_ref())
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

fn command_basename_normalized(raw: &str) -> String {
    let base = command_basename(raw).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

pub(crate) fn command_basename(raw: &str) -> String {
    let token = leading_exec_token(raw);
    if token.is_empty() {
        return String::new();
    }
    token
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(token.as_ref())
        .to_string()
}

fn is_non_empty_json_str(val: Option<&Value>) -> bool {
    val.and_then(Value::as_str)
        .is_some_and(|text| !text.trim().is_empty())
}

fn looks_like_secret_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    if SECRET_ASSIGNMENTS
        .iter()
        .any(|marker| lower.contains(marker))
        || SECRET_TOKEN_PREFIXES.iter().any(|prefix| {
            lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.len() >= 12)
        })
        || (segment.starts_with("AKIA")
            && segment.len() >= 20
            && segment
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        || (segment.starts_with("eyJ") && segment.matches('.').count() == 2 && segment.len() >= 20)
    {
        return true;
    }
    let has_digit = segment.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = segment.bytes().any(|b| b.is_ascii_alphabetic());
    segment.len() >= 24
        && has_digit
        && has_alpha
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn strip_url_query(raw: &str) -> String {
    let without_frag = raw.split('#').next().unwrap_or(raw);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let Some(scheme_end) = without_query.find("://") else {
        return without_query.to_owned();
    };
    let auth_start = scheme_end.saturating_add(3);
    let Some(scheme) = without_query.get(..auth_start) else {
        return without_query.to_owned();
    };
    let Some(rest) = without_query.get(auth_start..) else {
        return without_query.to_owned();
    };
    let (authority, tail) = match rest.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (rest, None),
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let Some(path) = tail else {
        return format!("{scheme}{host}");
    };
    let scrubbed_path = path
        .split('/')
        .map(|seg| {
            if looks_like_secret_segment(seg) {
                "<redacted>"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    format!("{scheme}{host}/{scrubbed_path}")
}

pub(crate) fn display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Replaces user-home prefixes (`/Users/<name>/`, `/home/<name>/`, `C:/Users/<name>/`, `$HOME/`)
/// with `~/` and scrubs token-shaped segments (P8).
#[must_use]
pub fn redact_display_path(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    if let Some(rest) = slash.strip_prefix("$HOME/") {
        return format!("~/{}", redact_path_tokens(rest));
    }
    if slash == "$HOME" {
        return "~".to_owned();
    }
    if let Some(redacted) = strip_user_profile_prefix(&slash) {
        return redacted;
    }
    redact_path_tokens(&slash)
}

/// Scrubs executable paths for reports: keeps home-relative and standard system paths redacted,
/// and reduces other paths to their file name so usernames in custom drives never leave the host.
#[must_use]
pub fn redact_executable_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let redacted = redact_display_path(raw);
    let lower = redacted.to_ascii_lowercase();
    if redacted == "~"
        || redacted.starts_with("~/")
        || redacted.starts_with("$APPDATA/")
        || SYSTEM_PATH_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    {
        return redacted;
    }
    redacted
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(&redacted)
        .to_owned()
}

fn strip_user_profile_prefix(slash: &str) -> Option<String> {
    let lower = slash.to_ascii_lowercase();
    for marker in ["/users/", "/home/"] {
        if let Some(pos) = lower.find(marker) {
            let valid_start = pos == 0
                || (pos == 2
                    && slash.as_bytes().get(1) == Some(&b':')
                    && slash
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphabetic));
            if !valid_start {
                continue;
            }
            let after_marker = pos.saturating_add(marker.len());
            let rest = slash.get(after_marker..)?;
            return match rest.split_once('/') {
                Some((_, tail)) => Some(format!("~/{}", redact_path_tokens(tail))),
                None => Some("~".to_owned()),
            };
        }
    }
    None
}

fn redact_path_tokens(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if looks_like_secret_segment(seg) {
                "<redacted>"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn runs_hook_command_matches_posix_quoted_paths_with_spaces_and_quotes() {
        let cmd = "/opt/My Hooks/grdr's; $(id)/grdr-hook";
        let entry = json!({
            "command": "'/opt/My Hooks/grdr'\\''s; $(id)/grdr-hook' --agent claude-code --event PreToolUse"
        });
        assert!(json_value_contains_hook_command(&entry, cmd));
        assert!(runs_hook_command(&entry["command"], cmd));

        let win_cmd = r"C:\Program Files\grdr\grdr-hook.exe";
        let win_entry = json!({
            "command": r#""C:\Program Files\grdr\grdr-hook.exe" --agent claude-code --event PreToolUse"#
        });
        assert!(json_value_contains_hook_command(&win_entry, win_cmd));
        assert!(runs_hook_command(&win_entry["command"], win_cmd));

        let escaped_win_cmd = r#"C:\a\"b\grdr-hook.exe"#;
        let escaped_win_entry = json!({
            "command": r#""C:\a\\\"b\grdr-hook.exe" --agent claude-code --event PreToolUse"#
        });
        assert!(runs_hook_command(
            &escaped_win_entry["command"],
            escaped_win_cmd
        ));
    }
}
