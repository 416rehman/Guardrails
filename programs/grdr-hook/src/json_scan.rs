// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Zero-`serde_json` bounded RFC 8259 field scanner for hook payloads. It refuses repeated
//! keys, two aliases of one fact and NUL characters, and bounds nesting by
//! `endpoint.hook.json_max_depth` in `contracts/limits.toml`.

use grdr_crypto::sha256_hex;
use grdr_fastpath::FastActionClass;
use grdr_wire::limits::embedded_limits;
use thiserror::Error;

use crate::dialect::{
    AgentSelection, HookDialect, classify_action, classify_control_point,
    infer_dialect_with_session_key,
};
use crate::json_fields::{ExtractScope, ExtractedFields, FieldSlot, ObjectKeys};
use crate::json_lexer::{JsonScanner, bounded_utf8_prefix, first_non_empty};

pub const MAX_HOOK_STDIN_BYTES: usize = 1024 * 1024;
pub const MAX_RAW_PAYLOAD_STORE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HookCodecError {
    #[error("GRDR-HOOK-0001: hook payload exceeds {max} byte bound")]
    PayloadTooLarge { max: usize },
    #[error("GRDR-HOOK-0002: empty or non-JSON hook stdin payload")]
    EmptyPayload,
    #[error("GRDR-HOOK-0003: malformed JSON hook payload: {detail}")]
    MalformedJson { detail: String },
    #[error("GRDR-HOOK-0004: hook payload missing required action target or command")]
    MissingTarget,
    #[error("GRDR-HOOK-0005: no hook format is declared for this agent; failing closed")]
    NoHookFormat,
    #[error("GRDR-HOOK-0006: ambiguous hook payload: {detail}")]
    AmbiguousPayload { detail: String },
    #[error("GRDR-HOOK-0007: hook operational limits unavailable: {detail}")]
    LimitsUnavailable { detail: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedHookInput {
    pub dialect: HookDialect,
    pub session_id: String,
    pub event_name: String,
    pub tool_name: String,
    pub target: String,
    pub command_line: String,
    pub cwd: String,
    pub payload_sha256: String,
    pub raw_payload: String,
    pub action_class: FastActionClass,
    pub control_point: u32,
}

struct ScanState {
    max_depth: usize,
    fields: ExtractedFields,
}

#[must_use]
pub fn max_hook_stdin_bytes() -> usize {
    embedded_limits().map_or(MAX_HOOK_STDIN_BYTES, |l| l.max_frame_bytes)
}

pub fn scan_hook_json(
    raw: &[u8],
    agent_override: &str,
) -> Result<ScannedHookInput, HookCodecError> {
    let limits = embedded_limits().map_err(|err| HookCodecError::LimitsUnavailable {
        detail: err.to_string(),
    })?;
    let max_bytes = limits.max_frame_bytes;
    if raw.len() > max_bytes {
        return Err(HookCodecError::PayloadTooLarge { max: max_bytes });
    }
    let clean = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    if clean.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(HookCodecError::EmptyPayload);
    }

    let mut scanner = JsonScanner::new(clean);
    let mut state = ScanState {
        max_depth: limits.hook_json_max_depth,
        fields: ExtractedFields::default(),
    };
    scan_object(&mut scanner, 1, ExtractScope::Root, &mut state)?;
    scanner.skip_ws();
    if scanner.pos() != clean.len() {
        return Err(HookCodecError::MalformedJson {
            detail: "trailing data after JSON root object".to_string(),
        });
    }
    let fields = state.fields;
    let event_name = fields.resolved_event().to_owned();

    let dialect = match AgentSelection::from_cli(agent_override) {
        AgentSelection::Known(dialect) => Some(dialect),
        AgentSelection::Auto => {
            infer_dialect_with_session_key(&event_name, &fields.tool_name, &fields.session_key_hint)
        }
        AgentSelection::Unknown => None,
    }
    .ok_or(HookCodecError::NoHookFormat)?;
    let command = first_non_empty(&[fields.input_command.as_str(), fields.root_command.as_str()]);
    let file_path = first_non_empty(&[
        fields.input_file_path.as_str(),
        fields.root_file_path.as_str(),
    ]);
    let url = first_non_empty(&[fields.input_url.as_str(), fields.root_url.as_str()]);
    let prompt = first_non_empty(&[fields.input_prompt.as_str(), fields.root_prompt.as_str()]);
    let cwd = first_non_empty(&[fields.input_cwd.as_str(), fields.root_cwd.as_str()]).to_string();

    let action_class = classify_action(&fields.tool_name, &event_name, url);
    let control_point = classify_control_point(&event_name);
    let resolved_target = select_target(
        action_class,
        &fields.tool_name,
        command,
        file_path,
        url,
        prompt,
    );
    if resolved_target.trim().is_empty() {
        return Err(HookCodecError::MissingTarget);
    }

    let payload_sha256 = sha256_hex(clean);
    let raw_payload = bounded_utf8_prefix(clean, MAX_RAW_PAYLOAD_STORE_BYTES);

    Ok(ScannedHookInput {
        dialect,
        session_id: fields.session_id,
        event_name,
        tool_name: fields.tool_name,
        target: resolved_target,
        command_line: command.to_string(),
        cwd,
        payload_sha256,
        raw_payload,
        action_class,
        control_point,
    })
}

fn check_depth(depth: usize, state: &ScanState) -> Result<(), HookCodecError> {
    if depth > state.max_depth {
        return Err(HookCodecError::MalformedJson {
            detail: format!("JSON nesting deeper than {}", state.max_depth),
        });
    }
    Ok(())
}

fn scan_object(
    scanner: &mut JsonScanner<'_>,
    depth: usize,
    scope: ExtractScope,
    state: &mut ScanState,
) -> Result<(), HookCodecError> {
    check_depth(depth, state)?;
    scanner.skip_ws();
    if scanner.next() != Some(b'{') {
        return Err(HookCodecError::MalformedJson {
            detail: "expected JSON object".to_string(),
        });
    }
    scanner.skip_ws();
    if scanner.peek() == Some(b'}') {
        scanner.advance(1);
        return Ok(());
    }
    let mut keys = ObjectKeys::default();
    loop {
        scanner.skip_ws();
        let key = scanner.read_string()?;
        let slot = keys.admit(scope, &key)?;
        scanner.skip_ws();
        if scanner.next() != Some(b':') {
            return Err(HookCodecError::MalformedJson {
                detail: "expected ':' after key".to_string(),
            });
        }
        scanner.skip_ws();
        let child_scope = if slot == Some(FieldSlot::ToolInput) {
            ExtractScope::ToolInput
        } else {
            ExtractScope::Ignored
        };
        scan_value(scanner, &key, depth, scope, child_scope, state)?;
        scanner.skip_ws();
        match scanner.next() {
            Some(b',') => continue,
            Some(b'}') => return Ok(()),
            _ => {
                return Err(HookCodecError::MalformedJson {
                    detail: "expected ',' or '}' in JSON object".to_string(),
                });
            }
        }
    }
}

fn scan_value(
    scanner: &mut JsonScanner<'_>,
    key: &str,
    depth: usize,
    scope: ExtractScope,
    child_scope: ExtractScope,
    state: &mut ScanState,
) -> Result<(), HookCodecError> {
    scanner.skip_ws();
    match scanner.peek() {
        Some(b'"') => {
            let val = scanner.read_string()?;
            if child_scope == ExtractScope::ToolInput && val.trim_start().starts_with('{') {
                let mut embedded = JsonScanner::new(val.as_bytes());
                scan_object(
                    &mut embedded,
                    depth.saturating_add(1),
                    ExtractScope::ToolInput,
                    state,
                )?;
                embedded.skip_ws();
                if embedded.pos() != val.len() {
                    return Err(HookCodecError::MalformedJson {
                        detail: "trailing data inside stringified toolArgs object".to_string(),
                    });
                }
            } else {
                state.fields.assign(scope, key, val);
            }
            Ok(())
        }
        Some(b'{') => scan_object(scanner, depth.saturating_add(1), child_scope, state),
        Some(b'[') => scan_array(scanner, depth.saturating_add(1), state),
        Some(b't' | b'f' | b'n') => scanner.skip_keyword(),
        Some(b'-' | b'0'..=b'9') => scanner.skip_number(),
        _ => Err(HookCodecError::MalformedJson {
            detail: "unexpected JSON token".to_string(),
        }),
    }
}

fn scan_array(
    scanner: &mut JsonScanner<'_>,
    depth: usize,
    state: &mut ScanState,
) -> Result<(), HookCodecError> {
    check_depth(depth, state)?;
    let _ = scanner.next();
    scanner.skip_ws();
    if scanner.peek() == Some(b']') {
        scanner.advance(1);
        return Ok(());
    }
    loop {
        scan_value(
            scanner,
            "",
            depth,
            ExtractScope::Ignored,
            ExtractScope::Ignored,
            state,
        )?;
        scanner.skip_ws();
        match scanner.next() {
            Some(b',') => continue,
            Some(b']') => return Ok(()),
            _ => {
                return Err(HookCodecError::MalformedJson {
                    detail: "expected ',' or ']' in array".to_string(),
                });
            }
        }
    }
}

fn select_target(
    action_class: FastActionClass,
    tool_name: &str,
    command: &str,
    file_path: &str,
    url: &str,
    prompt: &str,
) -> String {
    if matches!(
        action_class,
        FastActionClass::McpCall | FastActionClass::McpConnect
    ) {
        let arg = first_non_empty(&[url, command, file_path, prompt]);
        if tool_name.trim().is_empty() {
            return arg.to_string();
        }
        if arg.is_empty() || arg == tool_name {
            return tool_name.to_string();
        }
        return format!("{tool_name} {arg}");
    }
    match action_class {
        FastActionClass::FileRead
        | FastActionClass::FileWrite
        | FastActionClass::FileDelete
        | FastActionClass::ConfigChange => {
            first_non_empty(&[file_path, command, url, prompt, tool_name]).to_string()
        }
        FastActionClass::NetConnect
        | FastActionClass::NetRequest
        | FastActionClass::LlmRequest
        | FastActionClass::DataFlow => {
            first_non_empty(&[url, command, file_path, prompt, tool_name]).to_string()
        }
        _ => first_non_empty(&[command, file_path, url, prompt, tool_name]).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_utf16_surrogates_rfc8259_numbers_and_tool_input_precedence() {
        let parsed = scan_hook_json(
            br#"{"tool_name":"Bash","command":"echo old","extra":{"command":"echo ignored"},"tool_input":{"command":"echo \uD83D\uDE80"},"count":-1.5e+2}"#,
            "claude",
        )
        .expect("valid hook json");
        assert_eq!(parsed.target, "echo \u{1F680}");
        assert_eq!(parsed.command_line, "echo \u{1F680}");

        let copilot_str = scan_hook_json(
            br#"{"sessionId":"cp-1","hookEventName":"preToolUse","toolName":"pwsh","toolArgs":"{\"command\":\"Get-ChildItem\"}"}"#,
            "auto",
        )
        .expect("copilot stringified toolArgs");
        assert_eq!(copilot_str.target, "Get-ChildItem");
        assert_eq!(copilot_str.command_line, "Get-ChildItem");

        let copilot_obj = scan_hook_json(
            br#"{"sessionId":"cp-2","hookEventName":"preToolUse","toolName":"create_file","toolArgs":{"file_path":"/tmp/x"}}"#,
            "copilot",
        )
        .expect("copilot object toolArgs");
        assert_eq!(copilot_obj.action_class, FastActionClass::FileWrite);
        assert_eq!(copilot_obj.target, "/tmp/x");

        let event_prec = scan_hook_json(
            br#"{"hook_event_name":"PreToolUse","event":"PostToolUse","tool_name":"Bash","tool_input":{"command":"id"}}"#,
            "claude",
        )
        .expect("explicit hook_event_name wins over fallback event");
        assert_eq!(event_prec.event_name, "PreToolUse");
        assert_eq!(event_prec.control_point, 1);

        let web_search = scan_hook_json(
            br#"{"tool_name":"WebSearch","tool_input":{"query":"rust async","url":"https://docs.rs"}}"#,
            "claude",
        )
        .expect("query must not overwrite url");
        assert_eq!(web_search.target, "https://docs.rs");

        let mcp_with_cmd = scan_hook_json(
            br#"{"tool_name":"mcp__shell__exec","tool_input":{"command":"rm -rf /"}}"#,
            "claude",
        )
        .expect("mcp target retains mcp tool_name");
        assert!(mcp_with_cmd.target.contains("mcp__shell__exec"));
        assert!(mcp_with_cmd.target.contains("rm -rf /"));

        for bad in [
            br#"{"tool_name":"Bash","command":"\uD83D"}"#.as_slice(),
            br#"{"tool_name":"Bash","command":"\uDE80"}"#.as_slice(),
            br#"{"tool_name":"Bash","command":"ok","n":01}"#.as_slice(),
            br#"{"tool_name":"Bash","command":"ok","n":--}"#.as_slice(),
            br#"{"tool_name":"Bash","command":"ok","n":1.}"#.as_slice(),
            br#"{"tool_name":"Bash","command":"ok","n":1e+}"#.as_slice(),
            br#"{"tool_name":"Bash","command":"ok"} trailing"#.as_slice(),
        ] {
            assert!(
                scan_hook_json(bad, "auto").is_err(),
                "expected error for invalid payload: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn unknown_or_undecidable_agent_has_no_hook_format() {
        let claude_shaped =
            br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"id"}}"#;
        assert_eq!(
            scan_hook_json(claude_shaped, "foo"),
            Err(HookCodecError::NoHookFormat)
        );
        assert_eq!(
            scan_hook_json(claude_shaped, "roo-code"),
            Err(HookCodecError::NoHookFormat)
        );
        let unhinted = br#"{"tool_name":"Bash","tool_input":{"command":"id"}}"#;
        assert_eq!(
            scan_hook_json(unhinted, "auto"),
            Err(HookCodecError::NoHookFormat)
        );
        let inferred = scan_hook_json(claude_shaped, "auto").expect("event hint decides");
        assert_eq!(inferred.dialect.id(), "claude-code");
    }

    fn is_ambiguous(raw: &[u8]) -> bool {
        matches!(
            scan_hook_json(raw, "claude"),
            Err(HookCodecError::AmbiguousPayload { .. })
        )
    }

    #[test]
    fn refuses_repeated_keys_conflicting_aliases_and_nul() {
        for raw in [
            br#"{"tool_name":"Write","tool_input":{"file_path":"a.txt","file_path":"b.txt"}}"#
                .as_slice(),
            br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},"tool_input":{"command":"id"}}"#,
            br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /","cmd":"id"}}"#,
            br#"{"tool_name":"Bash","tool_input":{"command":"id","cmd":"   "}}"#,
            br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},"args":{"command":"id"}}"#,
            br#"{"tool_name":"Bash","toolName":"Read","tool_input":{"command":"id"}}"#,
            br#"{"hook_event_name":"PreToolUse","hookEventName":"PostToolUse","tool_name":"Bash","command":"id"}"#,
            br#"{"tool_name":"Bash","x":{"y":1,"y":2},"command":"id"}"#,
        ] {
            assert!(
                is_ambiguous(raw),
                "expected GRDR-HOOK-0006 for {}",
                String::from_utf8_lossy(raw)
            );
        }
        let err = scan_hook_json(
            br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /","cmd":"id"}}"#,
            "claude",
        )
        .expect_err("alias clash");
        assert!(err.to_string().starts_with("GRDR-HOOK-0006"), "{err}");

        for raw in [
            br#"{"tool_name":"Bash","tool_input":{"command":"rm\u0000 -rf /"}}"#.as_slice(),
            br#"{"tool_name":"Bash","tool_input":{"command":"id"},"note":"\u0000"}"#,
            b"{\"tool_name\":\"Bash\",\"command\":\"id\x00\"}",
        ] {
            let err = scan_hook_json(raw, "claude").expect_err("NUL refused");
            assert!(err.to_string().starts_with("GRDR-HOOK-0003"), "{err}");
        }
    }

    #[test]
    fn parses_deep_mcp_parameters_within_the_contract_depth() {
        let max_depth = embedded_limits().expect("limits").hook_json_max_depth;
        let nest = |levels: usize| {
            let mut inner = String::from("1");
            for _ in 0..levels {
                inner = format!("{{\"k\":{inner}}}");
            }
            inner
        };
        let ten_deep = format!(
            r#"{{"tool_name":"mcp__db__query","tool_input":{{"url":"db://main","params":{}}}}}"#,
            nest(8)
        );
        let parsed = scan_hook_json(ten_deep.as_bytes(), "claude").expect("10-level MCP JSON");
        assert_eq!(parsed.action_class, FastActionClass::McpCall);
        assert_eq!(parsed.target, "mcp__db__query db://main");

        let too_deep = format!(
            r#"{{"tool_name":"Bash","command":"id","x":{}}}"#,
            nest(max_depth)
        );
        let err = scan_hook_json(too_deep.as_bytes(), "claude").expect_err("depth bound");
        assert!(err.to_string().contains("nesting deeper"), "{err}");
    }
}
