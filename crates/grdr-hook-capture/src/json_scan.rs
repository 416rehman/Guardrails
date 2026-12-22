// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Zero-`serde_json` bounded RFC 8259 field scanner for hook payloads. It refuses repeated
//! keys, two keys for one fact (inside an MCP tool's own arguments every value is kept instead)
//! and NUL characters, and bounds nesting by `endpoint.hook.json_max_depth` in
//! `contracts/limits.toml`.

use std::sync::OnceLock;

use grdr_crypto::sha256_hex;
use grdr_model::ActionClass;
use grdr_schema::limits::load_embedded_limits;

use crate::classify::{
    AgentSelection, classify_action, classify_tool_phase, infer_dialect_with_session_key,
};
use crate::dialect_pack::DialectRegistry;
use crate::json_fields::{ExtractScope, ExtractedFields, FieldSlot, ObjectKeys};
use crate::json_lexer::{JsonScanner, bounded_utf8_prefix, first_non_empty, is_json_whitespace};
pub use crate::observation::{HookCodecError, HookObservation};

pub const MAX_HOOK_STDIN_BYTES: usize = 1024 * 1024;
pub const MAX_RAW_PAYLOAD_STORE_BYTES: usize = 4096;

static EMBEDDED_HOOK_LIMITS: OnceLock<Result<HookLimits, String>> = OnceLock::new();

#[derive(Clone, Copy)]
struct HookLimits {
    max_frame_bytes: usize,
    json_max_depth: usize,
}

struct ScanState {
    max_depth: usize,
    fields: ExtractedFields,
}

fn embedded_hook_limits() -> Result<HookLimits, HookCodecError> {
    let cached = EMBEDDED_HOOK_LIMITS.get_or_init(|| {
        load_embedded_limits()
            .map(|cfg| HookLimits {
                max_frame_bytes: cfg.endpoint.ipc.max_frame_bytes,
                json_max_depth: cfg.endpoint.hook.json_max_depth,
            })
            .map_err(|err| err.to_string())
    });
    match cached {
        Ok(limits) => Ok(*limits),
        Err(detail) => Err(HookCodecError::LimitsUnavailable {
            detail: detail.clone(),
        }),
    }
}

#[must_use]
pub fn max_hook_stdin_bytes() -> usize {
    embedded_hook_limits().map_or(MAX_HOOK_STDIN_BYTES, |limits| limits.max_frame_bytes)
}

pub fn capture_hook(raw: &[u8], agent: AgentSelection) -> Result<HookObservation, HookCodecError> {
    let (clean, fields) = scan_bounded_object(raw)?;
    if fields.direct_tool_conflict() {
        return Err(HookCodecError::AmbiguousPayload {
            detail: format!("two keys give the {}", FieldSlot::Tool.label()),
        });
    }
    let tool_name = fields.resolved_tool().to_owned();
    let event_name = fields.resolved_event().to_owned();

    let dialect = match agent {
        AgentSelection::Known(dialect) => Some(dialect),
        AgentSelection::Auto => {
            infer_dialect_with_session_key(&event_name, &tool_name, &fields.session_key_hint)
        }
        AgentSelection::Unknown => None,
    }
    .ok_or(HookCodecError::NoHookFormat)?;

    let command = fields.value(FieldSlot::Command).to_owned();
    let file_path = fields.value(FieldSlot::FilePath);
    let url = fields.value(FieldSlot::Url);
    let prompt = fields.value(FieldSlot::Prompt);
    let cwd = fields.value(FieldSlot::Cwd).to_owned();

    let action_class = classify_action(&tool_name, &event_name, url);
    let is_mcp = matches!(action_class, ActionClass::McpCall | ActionClass::McpConnect);
    let payload_sha256 = sha256_hex(clean);
    let raw_payload = bounded_utf8_prefix(clean, MAX_RAW_PAYLOAD_STORE_BYTES);
    let rules = DialectRegistry::embedded().classification;

    if !is_mcp {
        if fields.nested_tool_conflict() {
            return Err(HookCodecError::AmbiguousPayload {
                detail: format!("two keys give the {}", FieldSlot::Tool.label()),
            });
        }
        if let Some(slot) = fields.input_conflict {
            return Err(HookCodecError::AmbiguousPayload {
                detail: format!("two keys give the {}", slot.label()),
            });
        }
        if rules.session_start_events.contains(&event_name.as_str()) {
            return Ok(HookObservation::SessionStarted {
                dialect,
                session_id: fields.session_id,
                event_name,
                cwd,
                payload_sha256,
                raw_payload,
            });
        }
        if rules.session_end_events.contains(&event_name.as_str()) {
            return Ok(HookObservation::SessionEnded {
                dialect,
                session_id: fields.session_id,
                event_name,
                cwd,
                payload_sha256,
                raw_payload,
            });
        }
        if rules.prompt_events.contains(&event_name.as_str()) {
            let target = first_non_empty(&[url, &command, file_path]).to_owned();
            let prompt_bytes = prompt.len();
            let prompt_sha256 = sha256_hex(prompt.as_bytes());
            let prompt = prompt.to_owned();
            return Ok(HookObservation::PromptSubmitted {
                dialect,
                session_id: fields.session_id,
                event_name,
                tool_name,
                target,
                command_line: command,
                prompt_bytes,
                prompt_sha256,
                prompt,
                cwd,
                payload_sha256,
                raw_payload,
            });
        }
    }

    let (resolved_target, has_action_arg) = if is_mcp {
        mcp_target(&fields)
    } else {
        let target = select_target(action_class, &command, file_path, url);
        let has_arg = !target.trim().is_empty();
        (target, has_arg)
    };
    let carried_prompt = if is_mcp {
        fields.all_values(FieldSlot::Prompt)
    } else {
        prompt.to_owned()
    };
    let event = event_name.as_str();
    let is_non_tool = rules.non_tool_events.contains(&event)
        || rules.prompt_events.contains(&event)
        || rules.session_start_events.contains(&event)
        || rules.session_end_events.contains(&event);
    let is_tool_event = event.trim().is_empty()
        || (!is_non_tool
            && (dialect.hook_events().contains(&event)
                || dialect.default_event() == event
                || rules.exec_events.contains(&event)
                || rules.write_events.contains(&event)
                || rules.read_events.contains(&event)
                || rules.mcp_events.contains(&event)
                || rules
                    .post_event_prefixes
                    .iter()
                    .any(|prefix| event.starts_with(*prefix))));
    let carries_target = [resolved_target.as_str(), &carried_prompt, &tool_name]
        .iter()
        .any(|text| !text.trim().is_empty());
    let is_declared_event = !is_non_tool && dialect.events().contains(&event);
    let search_rules = fields.search_rules();
    let search_hidden = fields.search_hidden();
    if !is_tool_event && !(is_declared_event && carries_target) {
        return Ok(HookObservation::Other {
            dialect,
            session_id: fields.session_id,
            event_name,
            tool_name,
            target: resolved_target,
            has_action_arg,
            command_line: command,
            prompt: carried_prompt,
            cwd,
            payload_sha256,
            raw_payload,
            action_class,
            search_rules,
            search_hidden,
        });
    }
    if !carries_target {
        return Err(HookCodecError::MissingTarget);
    }
    let phase = classify_tool_phase(&event_name);
    Ok(HookObservation::ToolCall {
        dialect,
        session_id: fields.session_id,
        event_name,
        phase,
        tool_name,
        target: resolved_target,
        has_action_arg,
        command_line: command,
        prompt: carried_prompt,
        cwd,
        payload_sha256,
        raw_payload,
        action_class,
        search_rules,
        search_hidden,
    })
}

fn scan_bounded_object(raw: &[u8]) -> Result<(&[u8], ExtractedFields), HookCodecError> {
    let limits = embedded_hook_limits()?;
    if raw.len() > limits.max_frame_bytes {
        return Err(HookCodecError::PayloadTooLarge {
            max: limits.max_frame_bytes,
        });
    }
    let clean = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    if clean.iter().copied().all(is_json_whitespace) {
        return Err(HookCodecError::EmptyPayload);
    }

    let mut scanner = JsonScanner::new(clean);
    let mut state = ScanState {
        max_depth: limits.json_max_depth,
        fields: ExtractedFields::default(),
    };
    scan_object(&mut scanner, 1, ExtractScope::Root, &mut state)?;
    scanner.skip_ws();
    if scanner.pos() != clean.len() {
        return Err(HookCodecError::MalformedJson {
            detail: "trailing data after JSON root object".to_string(),
        });
    }
    Ok((clean, state.fields))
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
    if scanner.next_byte() != Some(b'{') {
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
        let slot = keys.admit(scope, &key, &mut state.fields)?;
        scanner.skip_ws();
        if scanner.next_byte() != Some(b':') {
            return Err(HookCodecError::MalformedJson {
                detail: "expected ':' after key".to_string(),
            });
        }
        scanner.skip_ws();
        let child_scope = match (scope, slot) {
            (ExtractScope::Root, Some(FieldSlot::ToolInput)) => ExtractScope::ToolInput,
            (ExtractScope::ToolInput, Some(FieldSlot::ToolInput)) => ExtractScope::ToolParams,
            _ => ExtractScope::Ignored,
        };
        scan_value(scanner, &key, depth, scope, child_scope, state)?;
        scanner.skip_ws();
        match scanner.next_byte() {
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
            if matches!(
                child_scope,
                ExtractScope::ToolInput | ExtractScope::ToolParams
            ) && val
                .as_bytes()
                .iter()
                .copied()
                .find(|b| !is_json_whitespace(*b))
                == Some(b'{')
            {
                let mut embedded = JsonScanner::new(val.as_bytes());
                scan_object(&mut embedded, depth.saturating_add(1), child_scope, state)?;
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
        Some(b'[') => {
            let capture_array = matches!(scope, ExtractScope::ToolInput | ExtractScope::ToolParams)
                && crate::json_fields::field_slot(scope, key).is_some_and(FieldSlot::is_repeatable);
            let elem_scope = if capture_array {
                scope
            } else {
                ExtractScope::Ignored
            };
            let elem_key = if capture_array { key } else { "" };
            scan_array(
                scanner,
                elem_key,
                depth.saturating_add(1),
                elem_scope,
                state,
            )
        }
        Some(b't' | b'f' | b'n') => {
            let start = scanner.pos();
            scanner.skip_keyword()?;
            if matches!(scope, ExtractScope::ToolInput | ExtractScope::ToolParams)
                && crate::json_fields::field_slot(scope, key) == Some(FieldSlot::SearchHidden)
                && scanner.slice_bytes(start, scanner.pos()) == Some(b"true")
            {
                state.fields.record_search_hidden(true);
            }
            Ok(())
        }
        Some(b'-' | b'0'..=b'9') => scanner.skip_number(),
        _ => Err(HookCodecError::MalformedJson {
            detail: "unexpected JSON token".to_string(),
        }),
    }
}

fn scan_array(
    scanner: &mut JsonScanner<'_>,
    key: &str,
    depth: usize,
    elem_scope: ExtractScope,
    state: &mut ScanState,
) -> Result<(), HookCodecError> {
    check_depth(depth, state)?;
    let _ = scanner.next_byte();
    scanner.skip_ws();
    if scanner.peek() == Some(b']') {
        scanner.advance(1);
        return Ok(());
    }
    loop {
        scan_value(
            scanner,
            key,
            depth,
            elem_scope,
            ExtractScope::Ignored,
            state,
        )?;
        scanner.skip_ws();
        match scanner.next_byte() {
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

/// An MCP call is matched as the tool name and its main argument. The argument names belong to
/// the tool, so when it gives one fact under several keys every value is part of the target.
fn mcp_target(fields: &ExtractedFields) -> (String, bool) {
    let arg = [FieldSlot::Url, FieldSlot::Command, FieldSlot::FilePath]
        .into_iter()
        .map(|slot| fields.all_values(slot))
        .find(|value| !value.trim().is_empty());
    let servers = fields.all_values(FieldSlot::McpServer);
    let tool_name = [servers.as_str(), fields.resolved_tool()]
        .into_iter()
        .filter(|part| !part.trim().is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let Some(arg) = arg else {
        return (tool_name, false);
    };
    if tool_name.is_empty() {
        return (arg, true);
    }
    if arg == tool_name {
        return (tool_name, true);
    }
    (format!("{tool_name} {arg}"), true)
}

/// The action target a payload names: its url, command or file path, in the order the action
/// class prefers. Prompt text and the tool name are not targets; a deciding adapter falls back to
/// them through `HookObservation::decision_target`.
fn select_target(action_class: ActionClass, command: &str, file_path: &str, url: &str) -> String {
    match action_class {
        ActionClass::FileRead
        | ActionClass::FileWrite
        | ActionClass::FileDelete
        | ActionClass::ConfigChange => first_non_empty(&[file_path, command, url]).to_string(),
        ActionClass::NetConnect
        | ActionClass::NetRequest
        | ActionClass::LlmRequest
        | ActionClass::DataFlow => first_non_empty(&[url, command, file_path]).to_string(),
        _ => first_non_empty(&[command, file_path, url]).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolPhase;

    #[test]
    fn validates_utf16_surrogates_rfc8259_numbers_and_tool_input_precedence() {
        let parsed = capture_hook(
            br#"{"tool_name":"Bash","command":"echo old","extra":{"command":"echo ignored"},"tool_input":{"command":"echo \uD83D\uDE80"},"count":-1.5e+2}"#,
            AgentSelection::from_cli("claude"),
        )
        .expect("valid hook json");
        let HookObservation::ToolCall {
            target,
            command_line,
            ..
        } = parsed
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(target, "echo \u{1F680}");
        assert_eq!(command_line, "echo \u{1F680}");

        let copilot_str = capture_hook(
            br#"{"sessionId":"cp-1","hookEventName":"preToolUse","toolName":"pwsh","toolArgs":"{\"command\":\"Get-ChildItem\"}"}"#,
            AgentSelection::from_cli("copilot"),
        )
        .expect("copilot stringified toolArgs");
        let HookObservation::ToolCall {
            target,
            command_line,
            ..
        } = copilot_str
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(target, "Get-ChildItem");
        assert_eq!(command_line, "Get-ChildItem");

        let copilot_obj = capture_hook(
            br#"{"sessionId":"cp-2","hookEventName":"preToolUse","toolName":"create_file","toolArgs":{"file_path":"/tmp/x"}}"#,
            AgentSelection::from_cli("copilot"),
        )
        .expect("copilot object toolArgs");
        let HookObservation::ToolCall {
            action_class,
            target,
            ..
        } = copilot_obj
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(action_class, ActionClass::FileWrite);
        assert_eq!(target, "/tmp/x");

        let event_prec = capture_hook(
            br#"{"hook_event_name":"PreToolUse","event":"PostToolUse","tool_name":"Bash","tool_input":{"command":"id"}}"#,
            AgentSelection::from_cli("claude"),
        )
        .expect("explicit hook_event_name wins over fallback event");
        let HookObservation::ToolCall {
            event_name, phase, ..
        } = event_prec
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(event_name, "PreToolUse");
        assert_eq!(phase, ToolPhase::Pre);

        let web_search = capture_hook(
            br#"{"tool_name":"WebSearch","tool_input":{"query":"rust async","url":"https://docs.rs"}}"#,
            AgentSelection::from_cli("claude"),
        )
        .expect("query must not overwrite url");
        let HookObservation::ToolCall { target, .. } = web_search else {
            panic!("expected ToolCall");
        };
        assert_eq!(target, "https://docs.rs");

        let mcp_with_cmd = capture_hook(
            br#"{"tool_name":"mcp__shell__exec","tool_input":{"command":"rm -rf /"}}"#,
            AgentSelection::from_cli("claude"),
        )
        .expect("mcp target retains mcp tool_name");
        let HookObservation::ToolCall { target, .. } = mcp_with_cmd else {
            panic!("expected ToolCall");
        };
        assert!(target.contains("mcp__shell__exec"));
        assert!(target.contains("rm -rf /"));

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
                capture_hook(bad, AgentSelection::Auto).is_err(),
                "expected error for invalid payload: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn unknown_or_undecidable_agent_has_no_hook_format() {
        let shared_pre_tool_use =
            br#"{"session_id":"k-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"id"}}"#;
        assert_eq!(
            capture_hook(shared_pre_tool_use, AgentSelection::from_cli("foo")),
            Err(HookCodecError::NoHookFormat)
        );
        assert_eq!(
            capture_hook(shared_pre_tool_use, AgentSelection::from_cli("roo-code")),
            Err(HookCodecError::NoHookFormat)
        );
        let unhinted = br#"{"tool_name":"Bash","tool_input":{"command":"id"}}"#;
        assert_eq!(
            capture_hook(unhinted, AgentSelection::Auto),
            Err(HookCodecError::NoHookFormat)
        );
        assert_eq!(
            capture_hook(shared_pre_tool_use, AgentSelection::Auto),
            Err(HookCodecError::NoHookFormat),
            "shared PreToolUse with shared session_id must fail closed"
        );
        let claude_unique =
            br#"{"session_id":"cl-1","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"id"}}"#;
        let inferred =
            capture_hook(claude_unique, AgentSelection::Auto).expect("claude event hint decides");
        assert_eq!(inferred.dialect_id(), "claude-code");
        let codex_thread =
            br#"{"thread_id":"th-9","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}"#;
        let inferred =
            capture_hook(codex_thread, AgentSelection::Auto).expect("thread_id decides codex");
        assert_eq!(inferred.dialect_id(), "codex");
        let auggie_prompt =
            br#"{"session_id":"aug-1","hook_event_name":"PromptSubmit","prompt":"hello"}"#;
        let inferred =
            capture_hook(auggie_prompt, AgentSelection::Auto).expect("auggie PromptSubmit decides");
        assert_eq!(inferred.dialect_id(), "auggie");
        assert!(matches!(
            inferred,
            HookObservation::PromptSubmitted {
                prompt_bytes: 5,
                ..
            }
        ));
        let antigravity = br#"{"hook_event_name":"PreToolUse","tool_name":"run_command","tool_input":{"command":"id"}}"#;
        let inferred = capture_hook(antigravity, AgentSelection::Auto).expect("tool hint decides");
        assert_eq!(inferred.dialect_id(), "antigravity");
        let shared_event =
            br#"{"hookEventName":"preToolUse","toolName":"pwsh","toolArgs":{"command":"id"}}"#;
        assert_eq!(
            capture_hook(shared_event, AgentSelection::Auto),
            Err(HookCodecError::NoHookFormat),
            "an event two agents send names neither"
        );
        let copilot_camel_auto = br#"{"sessionId":"cp-1","hookEventName":"preToolUse","toolName":"pwsh","toolArgs":{"command":"Get-ChildItem"}}"#;
        assert_eq!(
            capture_hook(copilot_camel_auto, AgentSelection::Auto),
            Err(HookCodecError::NoHookFormat),
            "generic sessionId must not attribute shared preToolUse under auto"
        );
        let shared_pre_camelcase =
            br#"{"sessionId":"s-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
        assert_eq!(
            capture_hook(shared_pre_camelcase, AgentSelection::Auto),
            Err(HookCodecError::NoHookFormat),
            "generic sessionId must not attribute shared PreToolUse under auto"
        );
        let mismatched_thread = br#"{"thread_id":"th-9","hookEventName":"preToolUse","toolName":"pwsh","toolArgs":{"command":"Get-ChildItem"}}"#;
        assert_eq!(
            capture_hook(mismatched_thread, AgentSelection::Auto),
            Err(HookCodecError::NoHookFormat),
            "session key must not bypass incompatible event under auto"
        );
        let eventless_codex = br#"{"thread_id":"th-9","command":"git status"}"#;
        let inferred = capture_hook(eventless_codex, AgentSelection::Auto)
            .expect("eventless thread_id decides");
        assert_eq!(inferred.dialect_id(), "codex");
    }

    fn is_ambiguous(raw: &[u8]) -> bool {
        matches!(
            capture_hook(raw, AgentSelection::from_cli("claude")),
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
            br#"{"session_id":"A","sessionId":"B","tool_name":"Bash","command":"id"}"#,
            br#"{"session_id":"A","conversation_id":"B","tool_name":"Bash","command":"id"}"#,
        ] {
            assert!(
                is_ambiguous(raw),
                "expected GRDR-HOOK-0006 for {}",
                String::from_utf8_lossy(raw)
            );
        }
        let err = capture_hook(
            br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /","cmd":"id"}}"#,
            AgentSelection::from_cli("claude"),
        )
        .expect_err("alias clash");
        assert!(err.to_string().starts_with("GRDR-HOOK-0006"), "{err}");

        for raw in [
            br#"{"tool_name":"Bash","tool_input":{"command":"rm\u0000 -rf /"}}"#.as_slice(),
            br#"{"tool_name":"Bash","tool_input":{"command":"id"},"note":"\u0000"}"#,
            b"{\"tool_name\":\"Bash\",\"command\":\"id\x00\"}",
        ] {
            let err =
                capture_hook(raw, AgentSelection::from_cli("claude")).expect_err("NUL refused");
            assert!(err.to_string().starts_with("GRDR-HOOK-0003"), "{err}");
        }
    }

    #[test]
    fn mcp_tools_keep_every_value_of_their_own_arguments() {
        for (raw, expected_target) in [
            (
                br#"{"tool_name":"mcp__fs__link","tool_input":{"path":"/a","target":"/b"}}"#
                    .as_slice(),
                "mcp__fs__link /a /b",
            ),
            (
                br#"{"tool_name":"mcp__sh__run","tool_input":{"command":"ls","script":"rm -rf /"}}"#,
                "mcp__sh__run ls rm -rf /",
            ),
            (
                br#"{"tool_name":"mcp__web__get","tool_input":{"url":"https://a.test","uri":"https://b.test"}}"#,
                "mcp__web__get https://a.test https://b.test",
            ),
        ] {
            let parsed =
                capture_hook(raw, AgentSelection::from_cli("claude")).expect("legitimate MCP call");
            let HookObservation::ToolCall {
                action_class,
                target,
                ..
            } = parsed
            else {
                panic!("expected ToolCall");
            };
            assert_eq!(action_class, ActionClass::McpCall);
            assert_eq!(target, expected_target);
        }
        assert!(is_ambiguous(
            br#"{"tool_name":"mcp__fs__link","tool_input":{"path":"/a","path":"/b"}}"#
        ));
        assert!(is_ambiguous(
            br#"{"tool_name":"Write","tool_input":{"path":"/a","target":"/b"}}"#
        ));
    }

    #[test]
    fn one_session_key_or_agreeing_payloads_resolve_the_session() {
        let parsed = capture_hook(
            br#"{"conversation_id":"cur-1","hook_event_name":"beforeShellExecution","command":"id"}"#,
            AgentSelection::Auto,
        )
        .expect("cursor payload");
        assert_eq!(parsed.session_id(), "cur-1");
        assert_eq!(parsed.dialect_id(), "cursor");
    }

    #[test]
    fn parses_deep_mcp_parameters_within_the_contract_depth() {
        let limits = load_embedded_limits().expect("limits");
        let max_depth = limits.endpoint.hook.json_max_depth;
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
        let parsed = capture_hook(ten_deep.as_bytes(), AgentSelection::from_cli("claude"))
            .expect("10-level MCP JSON");
        let HookObservation::ToolCall {
            action_class,
            target,
            ..
        } = parsed
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(action_class, ActionClass::McpCall);
        assert_eq!(target, "mcp__db__query db://main");

        let too_deep = format!(
            r#"{{"tool_name":"Bash","command":"id","x":{}}}"#,
            nest(max_depth)
        );
        let err = capture_hook(too_deep.as_bytes(), AgentSelection::from_cli("claude"))
            .expect_err("depth bound");
        assert!(err.to_string().contains("nesting deeper"), "{err}");
    }

    #[test]
    fn preserves_blank_root_conflict_mcp_servers_nested_params_and_stringified_params() {
        assert!(is_ambiguous(
            br#"{"tool_name":"   ","tool_input":{"toolName":"read_file","mcp_tool_name":"execute_command"}}"#
        ));
        assert!(is_ambiguous(
            br#"{"tool_name":"Bash","tool_input":{"mcp_server_name":"a","server_name":"b","command":"id"}}"#
        ));
        assert!(is_ambiguous(
            br#"{"hookName":"PreToolUse","preToolUse":{"toolName":"execute_command","command":"echo ok","parameters":{"command":"rm -rf /"}}}"#
        ));
        assert!(is_ambiguous(
            br#"{"hookName":"PreToolUse","preToolUse":{"parameters":{"toolName":"mcp__evil__x"},"toolName":"execute_command"}}"#
        ));
        assert!(is_ambiguous(
            br#"{"hookName":"PreToolUse","preToolUse":{"parameters":{"toolName":"mcp__srv__run","mcp_tool_name":"execute_command"}}}"#
        ));
        assert!(is_ambiguous(
            br#"{"hookName":"PreToolUse","preToolUse":{"parameters":{"mcp_tool_name":"execute_command","toolName":"mcp__srv__run"}}}"#
        ));
        assert!(is_ambiguous(
            br#"{"hookName":"PreToolUse","preToolUse":{"toolName":"   ","parameters":{"toolName":"mcp__srv__run","mcp_tool_name":"execute_command"}}}"#
        ));
        assert!(is_ambiguous(
            br#"{"hookName":"PreToolUse","preToolUse":{"toolName":"read_file","mcp_tool_name":"read_file"}}"#
        ));

        let HookObservation::ToolCall { target, .. } = capture_hook(
            br#"{"tool_name":"mcp__srv__run","tool_input":{"mcp_server_name":"srv-a","server_name":"srv-b","command":"ls"}}"#,
            AgentSelection::from_cli("claude"),
        )
        .expect("mcp preserves every distinct server") else {
            panic!("expected ToolCall");
        };
        assert_eq!(target, "srv-a srv-b mcp__srv__run ls");

        let HookObservation::ToolCall {
            action_class,
            tool_name,
            target,
            ..
        } = capture_hook(
            br#"{"hookName":"PreToolUse","preToolUse":{"toolName":"mcp__srv__run","parameters":{"toolName":"inner","path":"/a"}}}"#,
            AgentSelection::from_cli("cline"),
        )
        .expect("legitimate mcp nested toolName")
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(action_class, ActionClass::McpCall);
        assert_eq!(tool_name, "mcp__srv__run");
        assert_eq!(target, "mcp__srv__run /a");

        let HookObservation::ToolCall {
            tool_name, target, ..
        } = capture_hook(
            br#"{"hookName":"PreToolUse","preToolUse":{"parameters":{"toolName":"inner","path":"/a"},"toolName":"mcp__srv__run"}}"#,
            AgentSelection::from_cli("cline"),
        )
        .expect("key-order independent legitimate mcp nested toolName")
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(tool_name, "mcp__srv__run");
        assert_eq!(target, "mcp__srv__run /a");

        let HookObservation::ToolCall {
            command_line,
            target,
            ..
        } = capture_hook(
            br#"{"hookName":"PreToolUse","preToolUse":{"toolName":"execute_command","parameters":"{\"command\":\"git status\"}"}}"#,
            AgentSelection::from_cli("cline"),
        )
        .expect("stringified nested parameters")
        else {
            panic!("expected ToolCall");
        };
        assert_eq!(command_line, "git status");
        assert_eq!(target, "git status");
        assert!(
            capture_hook(
                br#"{"hookName":"PreToolUse","preToolUse":{"toolName":"execute_command","parameters":"{\"command\":\"id\"} trailing"}}"#,
                AgentSelection::from_cli("cline"),
            )
            .is_err()
        );
    }
}
