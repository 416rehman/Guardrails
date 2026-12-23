// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Sans-IO route template resolution, hook JSON inspection, and contract bounds shared across
//! `grdr-agents` and `grdr-kit` (`P14`).

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use grdr_model::{CodedError, validate_safe_rel_path};
use grdr_schema::limits::embedded_limits;
use serde_json::Value;

/// Directory root category resolved from a catalogue or declaration route template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePathRoot {
    Home,
    AppData,
    Workspace,
}

/// Returns the contract-defined JSON nesting bound (`[endpoint.mcp].json_max_depth`) from `contracts/limits.toml`.
pub fn discovery_json_max_depth() -> Result<usize, CodedError> {
    let limits = embedded_limits().map_err(|err| {
        CodedError::new(
            "GRDR-AGENTS-0004",
            format!("embedded limits unavailable: {err}"),
            "Ensure contracts/limits.toml parses and validates cleanly.",
        )
    })?;
    Ok(limits.endpoint.mcp.json_max_depth)
}

/// Returns the contract-defined max discovery config size (`[endpoint.mcp].config_file_max_bytes`).
pub fn discovery_max_config_bytes() -> Result<u64, CodedError> {
    let limits = embedded_limits().map_err(|err| {
        CodedError::new(
            "GRDR-AGENTS-0004",
            format!("embedded limits unavailable: {err}"),
            "Ensure contracts/limits.toml parses and validates cleanly.",
        )
    })?;
    Ok(limits.endpoint.mcp.config_file_max_bytes)
}

/// Resolves a validated relative route template (`$WORKSPACE/...`, `$APPDATA/...`, or home-relative)
/// against optional root directories.
#[must_use]
pub fn resolve_route_template_path(
    home: Option<&Path>,
    appdata: Option<&Path>,
    workspace: Option<&Path>,
    rel: &str,
) -> Option<(PathBuf, RoutePathRoot)> {
    if validate_safe_rel_path(rel, true, true, false).is_err() {
        return None;
    }
    if let Some(ws_rel) = rel.strip_prefix("$WORKSPACE/") {
        return workspace.map(|ws| (ws.join(ws_rel), RoutePathRoot::Workspace));
    }
    if let Some(app_rel) = rel.strip_prefix("$APPDATA/") {
        return appdata.map(|app| (app.join(app_rel), RoutePathRoot::AppData));
    }
    home.map(|h| (h.join(rel), RoutePathRoot::Home))
}

/// Formats a filesystem path with forward slashes for canonical matching and templates.
#[must_use]
pub fn display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Checks whether `val`'s hook root (`root_key`, defaulting to `"hooks"`) contains `hook_command`
/// within the contract-defined JSON nesting depth.
pub fn try_json_contains_hook_command(
    val: &Value,
    root_key: &str,
    hook_command: &str,
) -> Result<bool, CodedError> {
    let max_depth = discovery_json_max_depth()?;
    Ok(json_contains_hook_command_with_depth(
        val,
        root_key,
        hook_command,
        max_depth,
    ))
}

/// Checks whether `val` contains `expected_cmd` within the contract-defined JSON nesting depth.
pub fn try_json_value_contains_hook_command(
    val: &Value,
    expected_cmd: &str,
) -> Result<bool, CodedError> {
    let max_depth = discovery_json_max_depth()?;
    Ok(json_value_contains_hook_command_with_depth(
        val,
        expected_cmd,
        max_depth,
    ))
}

/// Checks whether `val`'s hook root (`root_key`, defaulting to `"hooks"`) contains `hook_command`
/// up to `max_depth` nested containers.
#[must_use]
pub fn json_contains_hook_command_with_depth(
    val: &Value,
    root_key: &str,
    hook_command: &str,
    max_depth: usize,
) -> bool {
    let key = if root_key.is_empty() {
        "hooks"
    } else {
        root_key
    };
    let Some(hooks) = val.get(key) else {
        return false;
    };
    json_value_contains_hook_command_with_depth(hooks, hook_command, max_depth)
}

/// Walks `val` iteratively up to `max_depth` looking for `command`, `cmd`, or `script` invoking `expected_cmd`.
#[must_use]
pub fn json_value_contains_hook_command_with_depth(
    val: &Value,
    expected_cmd: &str,
    max_depth: usize,
) -> bool {
    let expected_bin = expected_basename_normalized(expected_cmd);
    if expected_bin.is_empty() {
        return false;
    }
    let mut stack = vec![(val, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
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
                            && is_matching_command_text(text, &expected_bin)
                        {
                            return true;
                        }
                        if k == "command"
                            && let Some(items) = v.as_array()
                            && let Some(text) = items.first().and_then(Value::as_str)
                            && is_matching_command_text(text, &expected_bin)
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

/// Whether a hook entry's command value runs `hook_command`: the same program, not a URL.
#[must_use]
pub fn runs_hook_command(val: &Value, hook_command: &str) -> bool {
    let expected_bin = expected_basename_normalized(hook_command);
    let text = match val {
        Value::String(text) => Some(text.as_str()),
        Value::Array(items) => items.first().and_then(Value::as_str),
        _ => None,
    };
    !expected_bin.is_empty() && text.is_some_and(|t| is_matching_command_text(t, &expected_bin))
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

/// Extracts the normalized lowercase executable basename without `.exe` suffix.
#[must_use]
pub fn command_basename_normalized(raw: &str) -> String {
    let base = command_basename(raw).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

/// Extracts the executable basename from a shell command string or quoted executable path.
#[must_use]
pub fn command_basename(raw: &str) -> String {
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

fn is_matching_command_text(text: &str, expected_bin: &str) -> bool {
    !text.contains("://") && command_basename_normalized(text) == expected_bin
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_template_resolution_and_quoted_commands_work() {
        let home = Path::new("/home/alice");
        let app = Path::new("/appdata");
        let ws = Path::new("/repo");

        assert_eq!(
            resolve_route_template_path(Some(home), Some(app), Some(ws), ".claude/settings.json"),
            Some((home.join(".claude/settings.json"), RoutePathRoot::Home))
        );
        assert_eq!(
            resolve_route_template_path(Some(home), Some(app), Some(ws), "$WORKSPACE/.mcp.json"),
            Some((ws.join(".mcp.json"), RoutePathRoot::Workspace))
        );
        assert_eq!(
            resolve_route_template_path(Some(home), Some(app), Some(ws), "$APPDATA/app/cfg.json"),
            Some((app.join("app/cfg.json"), RoutePathRoot::AppData))
        );
        assert_eq!(
            resolve_route_template_path(Some(home), Some(app), Some(ws), "../escape.json"),
            None
        );

        let quoted = r#""C:\Program Files\Guardrails\grdr-hook.exe" --agent claude-code"#;
        assert_eq!(command_basename_normalized(quoted), "grdr-hook");

        let max_depth = discovery_json_max_depth().expect("limits json_max_depth");
        assert!(max_depth > 0);
        let val = serde_json::json!({
            "hooks": {
                "PreToolUse": [{"command": quoted}]
            }
        });
        assert!(json_contains_hook_command_with_depth(
            &val,
            "",
            "grdr-hook",
            max_depth
        ));
        let url_val = serde_json::json!({
            "hooks": {
                "PreToolUse": [{"command": "https://example.test/grdr-hook"}]
            }
        });
        assert!(!json_contains_hook_command_with_depth(
            &url_val,
            "",
            "grdr-hook",
            max_depth
        ));
        assert!(!json_contains_hook_command_with_depth(
            &val,
            "",
            "grdr-hook",
            0
        ));
    }

    #[test]
    fn runs_hook_command_matches_posix_quoted_paths_with_spaces_and_quotes() {
        let max_depth = discovery_json_max_depth().expect("limits json_max_depth");
        let cmd = "/opt/My Hooks/grdr's; $(id)/grdr-hook";
        let entry = serde_json::json!({
            "command": "'/opt/My Hooks/grdr'\\''s; $(id)/grdr-hook' --agent claude-code --event PreToolUse"
        });
        assert!(json_value_contains_hook_command_with_depth(
            &entry, cmd, max_depth
        ));
        assert!(runs_hook_command(&entry["command"], cmd));

        let win_cmd = r"C:\Program Files\grdr\grdr-hook.exe";
        let win_entry = serde_json::json!({
            "command": r#""C:\Program Files\grdr\grdr-hook.exe" --agent claude-code --event PreToolUse"#
        });
        assert!(json_value_contains_hook_command_with_depth(
            &win_entry, win_cmd, max_depth
        ));
        assert!(runs_hook_command(&win_entry["command"], win_cmd));

        let escaped_win_cmd = r#"C:\a\"b\grdr-hook.exe"#;
        let escaped_win_entry = serde_json::json!({
            "command": r#""C:\a\\\"b\grdr-hook.exe" --agent claude-code --event PreToolUse"#
        });
        assert!(runs_hook_command(
            &escaped_win_entry["command"],
            escaped_win_cmd
        ));
    }
}
