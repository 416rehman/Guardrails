// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(any(target_os = "macos", test))]
use base64::{Engine as _, engine::general_purpose::STANDARD};
#[cfg(any(windows, target_os = "macos", test))]
use grdr_agents::catalogue::{AgentManifest, ManagedHookFormat};
#[cfg(any(windows, target_os = "macos", test))]
use serde_json::{Map, Value};

#[cfg(any(target_os = "macos", test))]
const REQUIREMENTS_B64_KEY: &str = "requirements_toml_base64";

#[cfg(any(windows, test))]
pub(crate) fn windows_policy_contains_hook(
    raw: &str,
    manifest: &AgentManifest,
    executable: &str,
) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    json_policy_contains_enabled_hook(&value, manifest, executable, true)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn plist_bytes_contain_hook(
    raw: &[u8],
    manifest: &AgentManifest,
    executable: &str,
) -> bool {
    if raw.is_empty() || raw.starts_with(b"bplist") {
        return false;
    }
    let Ok(xml) = std::str::from_utf8(raw) else {
        return false;
    };
    let Some(plist) = crate::hook_machine_plist::parse_xml_plist(xml) else {
        return false;
    };
    match manifest.hook.managed_format {
        Some(ManagedHookFormat::PolicyJson) => {
            json_policy_contains_enabled_hook(&plist, manifest, executable, false)
        }
        Some(ManagedHookFormat::RequirementsToml) => {
            let Some(encoded) = plist
                .as_object()
                .and_then(|obj| obj.get(REQUIREMENTS_B64_KEY))
                .and_then(Value::as_str)
            else {
                return false;
            };
            let Some(toml_text) = decode_requirements_toml_b64(encoded) else {
                return false;
            };
            toml_requirements_contains_enabled_hook(&toml_text, manifest, executable, false)
        }
        _ => false,
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn hook_root_key(manifest: &AgentManifest) -> &str {
    if manifest.hook.root_key.is_empty() {
        "hooks"
    } else {
        manifest.hook.root_key.as_str()
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn executable_matches(candidate: &str, executable: &str, case_insensitive: bool) -> bool {
    if executable.is_empty() || candidate.contains("://") {
        return false;
    }
    if case_insensitive {
        candidate.eq_ignore_ascii_case(executable)
    } else {
        candidate == executable
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn command_tail_is_safe(tail: &str) -> bool {
    (tail.is_empty() || tail.starts_with(|c: char| c.is_ascii_whitespace()))
        && !tail
            .chars()
            .any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '<' | '>' | '`'))
        && !tail.contains("$(")
}

#[cfg(any(windows, target_os = "macos", test))]
fn leading_command_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut backslashes = 0usize;
        let mut chars = after_quote.chars();
        while let Some(ch) = chars.next() {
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
                    return command_tail_is_safe(chars.as_str()).then_some(out);
                }
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
        return None;
    }
    if trimmed.starts_with('\'') {
        let mut out = String::new();
        let mut rest = trimmed;
        while let Some(after_open) = rest.strip_prefix('\'') {
            let close = after_open.find('\'')?;
            out.push_str(after_open.get(..close)?);
            let tail = after_open.get(close.saturating_add(1)..).unwrap_or("");
            if let Some(after_escaped) = tail.strip_prefix("\\'") {
                out.push('\'');
                rest = after_escaped;
            } else {
                return command_tail_is_safe(tail).then_some(out);
            }
        }
        return None;
    }
    let (token, tail) = match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (trimmed.get(..idx)?, trimmed.get(idx..)?),
        None => (trimmed, ""),
    };
    command_tail_is_safe(tail).then(|| token.to_owned())
}

#[cfg(any(windows, target_os = "macos", test))]
fn json_is_disabled(obj: &Map<String, Value>) -> bool {
    if let Some(enabled) = obj.get("enabled")
        && enabled.as_bool() != Some(true)
    {
        return true;
    }
    if let Some(disabled) = obj.get("disabled")
        && disabled.as_bool() != Some(false)
    {
        return true;
    }
    false
}

#[cfg(any(windows, target_os = "macos", test))]
fn json_is_command_type(obj: &Map<String, Value>) -> bool {
    match obj.get("type") {
        None => true,
        Some(value) => value.as_str() == Some("command"),
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn json_command_matches(value: &Value, executable: &str, case_insensitive: bool) -> bool {
    match value {
        Value::String(cmd) => leading_command_token(cmd)
            .is_some_and(|token| executable_matches(&token, executable, case_insensitive)),
        Value::Array(items) => items
            .first()
            .and_then(Value::as_str)
            .is_some_and(|token| executable_matches(token, executable, case_insensitive)),
        _ => false,
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn json_policy_contains_enabled_hook(
    root: &Value,
    manifest: &AgentManifest,
    executable: &str,
    case_insensitive: bool,
) -> bool {
    let Some(format) = manifest.hook.managed_format else {
        return false;
    };
    let Some(root_obj) = root.as_object() else {
        return false;
    };
    if json_is_disabled(root_obj) {
        return false;
    }
    let Some(hooks_obj) = root_obj
        .get(hook_root_key(manifest))
        .and_then(Value::as_object)
    else {
        return false;
    };
    let event_values: Vec<&Value> = if manifest.hook.events.is_empty() {
        hooks_obj.values().collect()
    } else {
        manifest
            .hook
            .events
            .iter()
            .filter_map(|event| hooks_obj.get(event.as_str()))
            .collect()
    };
    for event_val in event_values {
        let Some(entries) = event_val.as_array() else {
            continue;
        };
        for entry in entries {
            let Some(entry_obj) = entry.as_object() else {
                continue;
            };
            if json_is_disabled(entry_obj) {
                continue;
            }
            match format {
                ManagedHookFormat::PolicyDropIn => {
                    if json_is_command_type(entry_obj)
                        && entry_obj
                            .get("exec")
                            .and_then(Value::as_str)
                            .is_some_and(|exec| {
                                executable_matches(exec, executable, case_insensitive)
                            })
                    {
                        return true;
                    }
                }
                ManagedHookFormat::PolicyJson => {
                    if let Some(inner) = entry_obj.get("hooks").and_then(Value::as_array) {
                        for handler in inner {
                            let Some(handler_obj) = handler.as_object() else {
                                continue;
                            };
                            if !json_is_disabled(handler_obj)
                                && json_is_command_type(handler_obj)
                                && handler_obj.get("command").is_some_and(|cmd| {
                                    json_command_matches(cmd, executable, case_insensitive)
                                })
                            {
                                return true;
                            }
                        }
                    } else if json_is_command_type(entry_obj)
                        && entry_obj.get("command").is_some_and(|cmd| {
                            json_command_matches(cmd, executable, case_insensitive)
                        })
                    {
                        return true;
                    }
                }
                _ => return false,
            }
        }
    }
    false
}

#[cfg(any(target_os = "macos", test))]
fn decode_requirements_toml_b64(encoded: &str) -> Option<String> {
    let compact: String = encoded
        .chars()
        .filter(|ch| !matches!(ch, ' ' | '\t' | '\r' | '\n'))
        .collect();
    if compact.is_empty() {
        return None;
    }
    let decoded = STANDARD.decode(compact).ok()?;
    String::from_utf8(decoded).ok()
}

#[cfg(any(target_os = "macos", test))]
fn toml_is_disabled(table: &toml::map::Map<String, toml::Value>) -> bool {
    if let Some(enabled) = table.get("enabled")
        && enabled.as_bool() != Some(true)
    {
        return true;
    }
    if let Some(disabled) = table.get("disabled")
        && disabled.as_bool() != Some(false)
    {
        return true;
    }
    false
}

#[cfg(any(target_os = "macos", test))]
fn toml_is_command_type(table: &toml::map::Map<String, toml::Value>) -> bool {
    match table.get("type") {
        None => true,
        Some(value) => value.as_str() == Some("command"),
    }
}

#[cfg(any(target_os = "macos", test))]
fn toml_command_matches(value: &toml::Value, executable: &str, case_insensitive: bool) -> bool {
    match value {
        toml::Value::String(cmd) => leading_command_token(cmd)
            .is_some_and(|token| executable_matches(&token, executable, case_insensitive)),
        toml::Value::Array(items) => items
            .first()
            .and_then(toml::Value::as_str)
            .is_some_and(|token| executable_matches(token, executable, case_insensitive)),
        _ => false,
    }
}

#[cfg(any(target_os = "macos", test))]
fn toml_requirements_contains_enabled_hook(
    raw: &str,
    manifest: &AgentManifest,
    executable: &str,
    case_insensitive: bool,
) -> bool {
    let Ok(doc) = toml::from_str::<toml::Value>(raw) else {
        return false;
    };
    let Some(root) = doc.as_table() else {
        return false;
    };
    if root
        .get("features")
        .and_then(toml::Value::as_table)
        .and_then(|features| features.get("hooks"))
        .and_then(toml::Value::as_bool)
        == Some(false)
    {
        return false;
    }
    let Some(hooks_table) = root
        .get(hook_root_key(manifest))
        .and_then(toml::Value::as_table)
    else {
        return false;
    };
    let event_values: Vec<&toml::Value> = if manifest.hook.events.is_empty() {
        hooks_table.values().collect()
    } else {
        manifest
            .hook
            .events
            .iter()
            .filter_map(|event| hooks_table.get(event.as_str()))
            .collect()
    };
    for event_val in event_values {
        let Some(entries) = event_val.as_array() else {
            continue;
        };
        for entry in entries {
            let Some(entry_table) = entry.as_table() else {
                continue;
            };
            if toml_is_disabled(entry_table) {
                continue;
            }
            if let Some(inner) = entry_table.get("hooks").and_then(toml::Value::as_array) {
                for handler in inner {
                    let Some(handler_table) = handler.as_table() else {
                        continue;
                    };
                    if !toml_is_disabled(handler_table)
                        && toml_is_command_type(handler_table)
                        && handler_table.get("command").is_some_and(|cmd| {
                            toml_command_matches(cmd, executable, case_insensitive)
                        })
                    {
                        return true;
                    }
                }
            } else if toml_is_command_type(entry_table)
                && entry_table
                    .get("command")
                    .is_some_and(|cmd| toml_command_matches(cmd, executable, case_insensitive))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_agents::{
        AgentCatalogue, ManagedHookOs, MdmTemplateFormat, VendorFailClosedGate, render_mdm_hook,
    };

    fn agent(id: &str) -> AgentManifest {
        AgentCatalogue::embedded()
            .unwrap()
            .resolve(id)
            .unwrap()
            .clone()
    }

    #[test]
    fn windows_policy_json_and_drop_in_require_enabled_exact_executable() {
        let claude = agent("claude-code");
        let win_exe = r"C:\Program Files\Guardrails ADR\bin\grdr-hook.exe";
        let rendered = render_mdm_hook(
            &claude,
            win_exe,
            ManagedHookOs::Windows,
            MdmTemplateFormat::Json,
            &[],
            &[],
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap();
        assert!(windows_policy_contains_hook(&rendered, &claude, win_exe));
        assert!(windows_policy_contains_hook(
            &rendered,
            &claude,
            &win_exe.to_ascii_lowercase()
        ));

        let comment_only = r#"{"comment":"run grdr-hook later","hooks":{}}"#;
        assert!(!windows_policy_contains_hook(
            comment_only,
            &claude,
            win_exe
        ));

        let disabled = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","enabled":false,"command":"\"C:\\Program Files\\Guardrails ADR\\bin\\grdr-hook.exe\" --agent claude-code --event PreToolUse"}]}]}}"#;
        assert!(!windows_policy_contains_hook(disabled, &claude, win_exe));

        let wrong_path = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/tmp/grdr-hook --agent claude-code --event PreToolUse"}]}]}}"#;
        assert!(!windows_policy_contains_hook(wrong_path, &claude, win_exe));

        let chained = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"\"C:\\Program Files\\Guardrails ADR\\bin\\grdr-hook.exe\";id"}]}]}}"#;
        assert!(!windows_policy_contains_hook(chained, &claude, win_exe));

        for tail in [" || true", " ; exit 0", " && id", "\nid", " $(id)", " `id`"] {
            let payload = serde_json::json!({
                "hooks": {
                    "PreToolUse": [{
                        "hooks": [{
                            "type": "command",
                            "command": format!("\"{win_exe}\"{tail}")
                        }]
                    }]
                }
            })
            .to_string();
            assert!(
                !windows_policy_contains_hook(&payload, &claude, win_exe),
                "shell chaining/control tail must be rejected: {tail:?}"
            );
        }

        assert!(!windows_policy_contains_hook(
            "{not valid json",
            &claude,
            win_exe
        ));

        let copilot = agent("github-copilot");
        let copilot_rendered = render_mdm_hook(
            &copilot,
            win_exe,
            ManagedHookOs::Windows,
            MdmTemplateFormat::Json,
            &[],
            &[],
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap();
        assert!(windows_policy_contains_hook(
            &copilot_rendered,
            &copilot,
            win_exe
        ));
        let copilot_wrong =
            copilot_rendered.replace(&win_exe.replace('\\', "\\\\"), r"C:\\Temp\\grdr-hook.exe");
        assert!(!windows_policy_contains_hook(
            &copilot_wrong,
            &copilot,
            win_exe
        ));
        let copilot_disabled = r#"{"hooks":{"PreToolUse":[{"enabled":false,"type":"command","exec":"C:\\Program Files\\Guardrails ADR\\bin\\grdr-hook.exe"}]}}"#;
        assert!(!windows_policy_contains_hook(
            copilot_disabled,
            &copilot,
            win_exe
        ));
    }

    #[test]
    fn macos_plist_verifies_policy_json_and_base64_requirements_toml_structurally() {
        let exe = "/usr/local/bin/grdr-hook";
        let claude = agent("claude-code");
        let plist = render_mdm_hook(
            &claude,
            exe,
            ManagedHookOs::Macos,
            MdmTemplateFormat::Plist,
            &[],
            &[],
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap();
        assert!(plist_bytes_contain_hook(plist.as_bytes(), &claude, exe));

        let comment_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- /usr/local/bin/grdr-hook -->
<plist version="1.0"><dict><key>note</key><string>grdr-hook</string></dict></plist>"#;
        assert!(!plist_bytes_contain_hook(
            comment_plist.as_bytes(),
            &claude,
            exe
        ));

        let disabled_plist = r#"<plist version="1.0"><dict><key>hooks</key><dict><key>PreToolUse</key><array><dict><key>hooks</key><array><dict><key>type</key><string>command</string><key>enabled</key><false/><key>command</key><string>/usr/local/bin/grdr-hook --agent claude-code --event PreToolUse</string></dict></array></dict></array></dict></dict></plist>"#;
        assert!(!plist_bytes_contain_hook(
            disabled_plist.as_bytes(),
            &claude,
            exe
        ));

        let wrong_exe_plist = plist.replace(exe, "/tmp/grdr-hook");
        assert!(!plist_bytes_contain_hook(
            wrong_exe_plist.as_bytes(),
            &claude,
            exe
        ));

        assert!(!plist_bytes_contain_hook(
            b"bplist00\x00/usr/local/bin/grdr-hook",
            &claude,
            exe
        ));
        assert!(!plist_bytes_contain_hook(
            b"<plist version=\"1.0\"><dict><key>broken",
            &claude,
            exe
        ));
        let entity_plist = r#"<!DOCTYPE plist [<!ENTITY x "grdr-hook">]><plist version="1.0"><dict><key>a</key><string>&x;</string></dict></plist>"#;
        assert!(!plist_bytes_contain_hook(
            entity_plist.as_bytes(),
            &claude,
            exe
        ));

        let codex = agent("codex");
        let codex_plist = render_mdm_hook(
            &codex,
            exe,
            ManagedHookOs::Macos,
            MdmTemplateFormat::Plist,
            &[],
            &[],
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap();
        assert!(plist_bytes_contain_hook(
            codex_plist.as_bytes(),
            &codex,
            exe
        ));

        let wrap_toml = |toml_body: &str| {
            format!(
                "<plist version=\"1.0\"><dict><key>{REQUIREMENTS_B64_KEY}</key><string>{}</string></dict></plist>",
                STANDARD.encode(toml_body)
            )
        };
        let toml_comment = "# command = \"/usr/local/bin/grdr-hook\"\n[features]\nhooks = true\n";
        assert!(!plist_bytes_contain_hook(
            wrap_toml(toml_comment).as_bytes(),
            &codex,
            exe
        ));
        let toml_disabled = "[features]\nhooks = false\n[[hooks.\"PreToolUse\"]]\n[[hooks.\"PreToolUse\".hooks]]\ntype = \"command\"\ncommand = \"/usr/local/bin/grdr-hook\"\n";
        assert!(!plist_bytes_contain_hook(
            wrap_toml(toml_disabled).as_bytes(),
            &codex,
            exe
        ));
        let toml_wrong = "[features]\nhooks = true\n[[hooks.\"PreToolUse\"]]\n[[hooks.\"PreToolUse\".hooks]]\ntype = \"command\"\ncommand = \"/tmp/grdr-hook\"\n";
        assert!(!plist_bytes_contain_hook(
            wrap_toml(toml_wrong).as_bytes(),
            &codex,
            exe
        ));
        let toml_entry_disabled = "[features]\nhooks = true\n[[hooks.\"PreToolUse\"]]\n[[hooks.\"PreToolUse\".hooks]]\nenabled = false\ntype = \"command\"\ncommand = \"/usr/local/bin/grdr-hook\"\n";
        assert!(!plist_bytes_contain_hook(
            wrap_toml(toml_entry_disabled).as_bytes(),
            &codex,
            exe
        ));
        let malformed_b64 = format!(
            "<plist version=\"1.0\"><dict><key>{REQUIREMENTS_B64_KEY}</key><string>!!!not-b64!!!</string></dict></plist>"
        );
        assert!(!plist_bytes_contain_hook(
            malformed_b64.as_bytes(),
            &codex,
            exe
        ));

        for tail in [" || true", " ; exit 0", " && id", "\nid", " $(id)", " `id`"] {
            let cmd = format!("{exe}{tail}");
            let body = format!(
                "[features]\nhooks = true\n[[hooks.\"PreToolUse\"]]\n[[hooks.\"PreToolUse\".hooks]]\ntype = \"command\"\ncommand = {}\n",
                toml::Value::String(cmd)
            );
            assert!(
                !plist_bytes_contain_hook(wrap_toml(&body).as_bytes(), &codex, exe),
                "TOML hook with shell chaining/control tail must be rejected: {tail:?}"
            );
        }
    }
}
