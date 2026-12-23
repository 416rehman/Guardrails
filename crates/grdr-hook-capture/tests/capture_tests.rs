// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Table-driven observation, `observe_response`, and security-bound tests across every catalogued
//! hook dialect (`#975`).

use grdr_crypto::sha256_hex;
use grdr_hook_capture::dialect_pack::FORBIDDEN_OBSERVE_TOKENS;
use grdr_hook_capture::json_lexer::JsonScanner;
use grdr_hook_capture::{
    AgentSelection, DialectRegistry, HookCodecError, HookDialect, HookObservation,
    MAX_RAW_PAYLOAD_STORE_BYTES, ToolPhase, capture_hook, classify_action, max_hook_stdin_bytes,
    observe_response,
};
use grdr_model::ActionClass;

const MAX_OBSERVE_JSON_DEPTH: usize = 64;

fn find_forbidden_observe_token(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_OBSERVE_TOKENS
        .iter()
        .copied()
        .find(|token| lower.contains(*token))
}

fn scan_json_object(
    scanner: &mut JsonScanner<'_>,
    depth: usize,
) -> Result<Option<&'static str>, HookCodecError> {
    let _ = scanner.next_byte();
    scanner.skip_ws();
    if scanner.peek() == Some(b'}') {
        scanner.advance(1);
        return Ok(None);
    }
    loop {
        scanner.skip_ws();
        let key = scanner.read_string()?;
        if let Some(hit) = find_forbidden_observe_token(&key) {
            return Ok(Some(hit));
        }
        scanner.skip_ws();
        if scanner.next_byte() != Some(b':') {
            return Err(HookCodecError::MalformedJson {
                detail: "expected ':' after JSON object key".to_owned(),
            });
        }
        if let Some(hit) = scan_json_for_forbidden_tokens(scanner, depth.saturating_add(1))? {
            return Ok(Some(hit));
        }
        scanner.skip_ws();
        match scanner.next_byte() {
            Some(b',') => continue,
            Some(b'}') => return Ok(None),
            _ => {
                return Err(HookCodecError::MalformedJson {
                    detail: "expected ',' or '}' in JSON object".to_owned(),
                });
            }
        }
    }
}

fn scan_json_array(
    scanner: &mut JsonScanner<'_>,
    depth: usize,
) -> Result<Option<&'static str>, HookCodecError> {
    let _ = scanner.next_byte();
    scanner.skip_ws();
    if scanner.peek() == Some(b']') {
        scanner.advance(1);
        return Ok(None);
    }
    loop {
        if let Some(hit) = scan_json_for_forbidden_tokens(scanner, depth.saturating_add(1))? {
            return Ok(Some(hit));
        }
        scanner.skip_ws();
        match scanner.next_byte() {
            Some(b',') => continue,
            Some(b']') => return Ok(None),
            _ => {
                return Err(HookCodecError::MalformedJson {
                    detail: "expected ',' or ']' in JSON array".to_owned(),
                });
            }
        }
    }
}

fn scan_json_for_forbidden_tokens(
    scanner: &mut JsonScanner<'_>,
    depth: usize,
) -> Result<Option<&'static str>, HookCodecError> {
    if depth > MAX_OBSERVE_JSON_DEPTH {
        return Err(HookCodecError::MalformedJson {
            detail: format!("observe_response JSON nesting deeper than {MAX_OBSERVE_JSON_DEPTH}"),
        });
    }
    scanner.skip_ws();
    match scanner.peek() {
        Some(b'"') => Ok(find_forbidden_observe_token(&scanner.read_string()?)),
        Some(b'{') => scan_json_object(scanner, depth),
        Some(b'[') => scan_json_array(scanner, depth),
        Some(b't' | b'f' | b'n') => {
            scanner.skip_keyword()?;
            Ok(None)
        }
        Some(b'-' | b'0'..=b'9') => {
            scanner.skip_number()?;
            Ok(None)
        }
        _ => Err(HookCodecError::MalformedJson {
            detail: "unexpected JSON token".to_owned(),
        }),
    }
}

fn check_observe_response_stdout(stdout: &str) -> Result<(), String> {
    if let Some(forbidden) = find_forbidden_observe_token(stdout) {
        return Err(format!("raw stdout contains verdict token `{forbidden}`"));
    }
    if stdout.is_empty() {
        return Ok(());
    }
    let mut scanner = JsonScanner::new(stdout.as_bytes());
    scanner.skip_ws();
    if scanner.peek() != Some(b'{') {
        return Err("non-empty observe_response stdout must be a JSON object".to_owned());
    }
    if let Some(forbidden) =
        scan_json_for_forbidden_tokens(&mut scanner, 1).map_err(|err| err.to_string())?
    {
        return Err(format!(
            "decoded JSON stdout contains verdict token `{forbidden}`"
        ));
    }
    scanner.skip_ws();
    if scanner.pos() != stdout.len() {
        return Err("trailing data after observe_response JSON object".to_owned());
    }
    Ok(())
}

#[test]
fn captures_every_observation_variant_for_every_catalogued_dialect() {
    let registry = DialectRegistry::embedded();
    assert!(!registry.dialects.is_empty());

    let start_event = registry
        .classification
        .session_start_events
        .first()
        .copied()
        .expect("session_start_events configured");
    let end_event = registry
        .classification
        .session_end_events
        .first()
        .copied()
        .expect("session_end_events configured");
    let prompt_event = registry
        .classification
        .prompt_events
        .first()
        .copied()
        .expect("prompt_events configured");
    let post_prefix = registry
        .classification
        .post_event_prefixes
        .first()
        .copied()
        .expect("post_event_prefixes configured");
    let post_event = format!("{post_prefix}ToolUse");

    for spec in registry.dialects {
        let dialect = HookDialect::from_cli_name(spec.id).expect("dialect resolves by id");
        let agent = AgentSelection::Known(dialect);
        let session_key = spec.session_keys.first().copied().unwrap_or("session_id");
        let sid = format!("sess-{}", spec.id);

        let resp = observe_response(dialect);
        assert_eq!(resp.exit_code, 0, "dialect {}: exit_code", spec.id);
        if let Err(err) = check_observe_response_stdout(resp.stdout) {
            panic!(
                "dialect {} observe_response invalid ({err}): {}",
                spec.id, resp.stdout
            );
        }

        let start_payload = format!(
            r#"{{"{session_key}":"{sid}","hook_event_name":"{start_event}","cwd":"/work/{}"}}"#,
            spec.id
        );
        let start_obs = capture_hook(start_payload.as_bytes(), agent).expect("session start");
        assert!(
            matches!(
                &start_obs,
                HookObservation::SessionStarted { event_name, session_id, cwd, .. }
                if event_name == start_event && session_id == &sid && cwd == &format!("/work/{}", spec.id)
            ),
            "dialect {}: expected SessionStarted, got {start_obs:?}",
            spec.id
        );
        assert_eq!(start_obs.dialect_id(), spec.id);
        assert_eq!(start_obs.agent_id(), spec.id);
        assert_eq!(start_obs.session_id(), sid);
        assert_eq!(start_obs.observe_response(), resp);

        let end_payload = format!(r#"{{"{session_key}":"{sid}","hook_event_name":"{end_event}"}}"#);
        let end_obs = capture_hook(end_payload.as_bytes(), agent).expect("session end");
        assert!(
            matches!(
                &end_obs,
                HookObservation::SessionEnded { event_name, session_id, .. }
                if event_name == end_event && session_id == &sid
            ),
            "dialect {}: expected SessionEnded, got {end_obs:?}",
            spec.id
        );

        let prompt_text = format!("inspect {} state --secret-raw", spec.id);
        let prompt_payload = format!(
            r#"{{"{session_key}":"{sid}","hook_event_name":"{prompt_event}","prompt":"{prompt_text}"}}"#
        );
        let prompt_obs = capture_hook(prompt_payload.as_bytes(), agent).expect("prompt");
        match &prompt_obs {
            HookObservation::PromptSubmitted {
                prompt_bytes,
                prompt_sha256,
                raw_payload,
                payload_sha256,
                event_name,
                ..
            } => {
                assert_eq!(event_name, prompt_event);
                assert_eq!(*prompt_bytes, prompt_text.len());
                assert_eq!(prompt_sha256, &sha256_hex(prompt_text.as_bytes()));
                assert_eq!(payload_sha256, &sha256_hex(prompt_payload.as_bytes()));
                assert!(raw_payload.contains(&prompt_text));
            }
            other => panic!(
                "dialect {}: expected PromptSubmitted, got {other:?}",
                spec.id
            ),
        }

        let pre_payload = format!(
            r#"{{"{session_key}":"{sid}","hook_event_name":"{}","tool_name":"Bash","tool_input":{{"command":"git status"}},"cwd":"/repo"}}"#,
            spec.default_event
        );
        let pre_obs = capture_hook(pre_payload.as_bytes(), agent).expect("pre tool call");
        match &pre_obs {
            HookObservation::ToolCall {
                phase,
                tool_name,
                target,
                command_line,
                cwd,
                payload_sha256,
                raw_payload,
                action_class,
                ..
            } => {
                assert_eq!(*phase, ToolPhase::Pre);
                assert_eq!(tool_name, "Bash");
                assert_eq!(target, "git status");
                assert_eq!(command_line, "git status");
                assert_eq!(cwd, "/repo");
                assert_eq!(*action_class, ActionClass::Exec);
                assert_eq!(payload_sha256, &sha256_hex(pre_payload.as_bytes()));
                assert_eq!(raw_payload, &pre_payload);
            }
            other => panic!("dialect {}: expected pre ToolCall, got {other:?}", spec.id),
        }

        let post_payload = format!(
            r#"{{"{session_key}":"{sid}","hook_event_name":"{post_event}","tool_name":"Write","tool_input":{{"file_path":"/repo/out.txt"}}}}"#
        );
        let post_obs = capture_hook(post_payload.as_bytes(), agent).expect("post tool call");
        match &post_obs {
            HookObservation::ToolCall {
                phase,
                tool_name,
                target,
                action_class,
                event_name,
                ..
            } => {
                assert_eq!(event_name, &post_event);
                assert_eq!(*phase, ToolPhase::Post);
                assert_eq!(tool_name, "Write");
                assert_eq!(target, "/repo/out.txt");
                assert_eq!(*action_class, ActionClass::FileWrite);
            }
            other => panic!("dialect {}: expected post ToolCall, got {other:?}", spec.id),
        }

        let other_payload =
            format!(r#"{{"{session_key}":"{sid}","hook_event_name":"PermissionRequest"}}"#);
        let other_obs = capture_hook(other_payload.as_bytes(), agent).expect("other event");
        assert!(
            matches!(
                &other_obs,
                HookObservation::Other { event_name, session_id, .. }
                if event_name == "PermissionRequest" && session_id == &sid
            ),
            "dialect {}: expected Other, got {other_obs:?}",
            spec.id
        );
    }
}

#[test]
fn rejects_oversized_empty_and_missing_target_payloads_and_caps_raw_payload() {
    let max_bytes = max_hook_stdin_bytes();
    let too_large = vec![b'a'; max_bytes.saturating_add(1)];
    assert_eq!(
        capture_hook(&too_large, AgentSelection::from_cli("claude")),
        Err(HookCodecError::PayloadTooLarge { max: max_bytes })
    );
    assert_eq!(
        capture_hook(b"   \r\n\t", AgentSelection::Auto),
        Err(HookCodecError::EmptyPayload)
    );
    for non_rfc_ws in [b"\x0c".as_slice(), b"  \x0c  ", b"\x0b{}"] {
        assert!(
            matches!(
                capture_hook(non_rfc_ws, AgentSelection::from_cli("claude")),
                Err(HookCodecError::MalformedJson { .. })
            ),
            "non-RFC-8259 whitespace must fail as MalformedJson: {non_rfc_ws:?}"
        );
    }

    let claude = AgentSelection::from_cli("claude");
    assert_eq!(
        capture_hook(b"{}", claude),
        Err(HookCodecError::MissingTarget)
    );
    assert_eq!(
        capture_hook(br#"{"hook_event_name":"PreToolUse"}"#, claude),
        Err(HookCodecError::MissingTarget)
    );

    let long_cmd = "x".repeat(MAX_RAW_PAYLOAD_STORE_BYTES.saturating_add(500));
    let long_payload = format!(
        r#"{{"session_id":"s-long","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"{long_cmd}"}}}}"#
    );
    let obs = capture_hook(long_payload.as_bytes(), claude).expect("long payload within frame cap");
    assert!(obs.raw_payload().len() <= MAX_RAW_PAYLOAD_STORE_BYTES);
    match obs {
        HookObservation::ToolCall {
            target,
            command_line,
            ..
        } => {
            assert_eq!(target.len(), long_cmd.len());
            assert_eq!(command_line.len(), long_cmd.len());
        }
        other => panic!("expected ToolCall, got {other:?}"),
    }
}

#[test]
fn covers_every_classification_entry_and_declared_dialect_event() {
    let registry = DialectRegistry::embedded();
    let cls = registry.classification;
    let claude = AgentSelection::Known(HookDialect::from_cli_name("claude").expect("claude"));

    for &ev in cls.session_start_events {
        let payload = format!(r#"{{"session_id":"s-1","hook_event_name":"{ev}"}}"#);
        let obs = capture_hook(payload.as_bytes(), claude).expect("session start");
        assert!(
            matches!(obs, HookObservation::SessionStarted { ref event_name, .. } if event_name == ev),
            "expected SessionStarted for {ev}, got {obs:?}"
        );
    }
    for &ev in cls.session_end_events {
        let payload = format!(r#"{{"session_id":"s-1","hook_event_name":"{ev}"}}"#);
        let obs = capture_hook(payload.as_bytes(), claude).expect("session end");
        assert!(
            matches!(obs, HookObservation::SessionEnded { ref event_name, .. } if event_name == ev),
            "expected SessionEnded for {ev}, got {obs:?}"
        );
    }
    for &ev in cls.prompt_events {
        let payload =
            format!(r#"{{"session_id":"s-1","hook_event_name":"{ev}","prompt":"inspect repo"}}"#);
        let obs = capture_hook(payload.as_bytes(), claude).expect("prompt event");
        assert!(
            matches!(
                obs,
                HookObservation::PromptSubmitted {
                    ref event_name,
                    prompt_bytes: 12,
                    ref prompt,
                    ref target,
                    ..
                } if event_name == ev && prompt == "inspect repo" && target.is_empty()
            ),
            "expected PromptSubmitted for {ev}, got {obs:?}"
        );
    }
    for &prefix in cls.post_event_prefixes {
        let ev = format!("{prefix}ToolUse");
        let payload = format!(
            r#"{{"session_id":"s-1","hook_event_name":"{ev}","tool_name":"Write","tool_input":{{"file_path":"/tmp/x"}}}}"#
        );
        let obs = capture_hook(payload.as_bytes(), claude).expect("post prefix event");
        assert!(
            matches!(
                obs,
                HookObservation::ToolCall {
                    phase: ToolPhase::Post,
                    ..
                }
            ),
            "expected Post ToolCall for {ev}, got {obs:?}"
        );
    }
    for (events, expected_class, field, val) in [
        (cls.exec_events, ActionClass::Exec, "command", "id"),
        (
            cls.write_events,
            ActionClass::FileWrite,
            "file_path",
            "/tmp/w",
        ),
        (
            cls.read_events,
            ActionClass::FileRead,
            "file_path",
            "/tmp/r",
        ),
        (
            cls.mcp_events,
            ActionClass::McpCall,
            "url",
            "https://mcp.example/sse",
        ),
    ] {
        for &ev in events {
            let empty_payload = format!(r#"{{"session_id":"s-1","hook_event_name":"{ev}"}}"#);
            assert_eq!(
                capture_hook(empty_payload.as_bytes(), claude),
                Err(HookCodecError::MissingTarget),
                "targetless tool event `{ev}` must require target"
            );
            let targeted = format!(
                r#"{{"session_id":"s-1","hook_event_name":"{ev}","tool_input":{{"{field}":"{val}"}}}}"#
            );
            let obs = capture_hook(targeted.as_bytes(), claude).expect("classified tool event");
            assert!(
                matches!(obs, HookObservation::ToolCall { action_class, .. } if action_class == expected_class),
                "expected {expected_class:?} for `{ev}`, got {obs:?}"
            );
        }
    }

    for spec in registry.dialects {
        let dialect = HookDialect::from_cli_name(spec.id).expect("dialect");
        let agent = AgentSelection::Known(dialect);
        let session_key = spec.session_keys.first().copied().unwrap_or("session_id");
        let sid = format!("sess-{}", spec.id);

        for &ev in spec.events.iter().chain(spec.event_hints.iter()) {
            let targetless = format!(r#"{{"{session_key}":"{sid}","hook_event_name":"{ev}"}}"#);
            let res = capture_hook(targetless.as_bytes(), agent);
            if cls.session_start_events.contains(&ev) {
                assert!(
                    matches!(res, Ok(HookObservation::SessionStarted { .. })),
                    "{}:{ev} targetless expected SessionStarted, got {res:?}",
                    spec.id
                );
            } else if cls.session_end_events.contains(&ev) {
                assert!(
                    matches!(res, Ok(HookObservation::SessionEnded { .. })),
                    "{}:{ev} targetless expected SessionEnded, got {res:?}",
                    spec.id
                );
            } else if cls.prompt_events.contains(&ev) {
                assert!(
                    matches!(res, Ok(HookObservation::PromptSubmitted { .. })),
                    "{}:{ev} targetless expected PromptSubmitted, got {res:?}",
                    spec.id
                );
            } else if !cls.non_tool_events.contains(&ev)
                && (spec.hook_events.contains(&ev)
                    || spec.default_event == ev
                    || cls.post_event_prefixes.iter().any(|p| ev.starts_with(p))
                    || cls.exec_events.contains(&ev)
                    || cls.write_events.contains(&ev)
                    || cls.read_events.contains(&ev)
                    || cls.mcp_events.contains(&ev))
            {
                assert_eq!(
                    res,
                    Err(HookCodecError::MissingTarget),
                    "{}:{ev} targetless tool event expected MissingTarget",
                    spec.id
                );
            } else {
                assert!(
                    matches!(res, Ok(HookObservation::Other { .. })),
                    "{}:{ev} targetless non-tool event expected Other, got {res:?}",
                    spec.id
                );
            }
        }
    }
}

#[test]
fn auto_infers_dialects_from_events_and_fails_closed_on_conflicting_inputs() {
    let copilot_prompt = capture_hook(
        br#"{"session_id":"cp-1","hook_event_name":"userPromptSubmitted","prompt":"inspect repo"}"#,
        AgentSelection::Auto,
    )
    .expect("copilot userPromptSubmitted");
    assert_eq!(copilot_prompt.dialect_id(), "github-copilot");
    assert!(matches!(
        copilot_prompt,
        HookObservation::Other {
            action_class: ActionClass::Exec,
            ref target,
            ref prompt,
            ..
        } if target.is_empty() && prompt == "inspect repo"
    ));
    assert_eq!(
        copilot_prompt.decision_target(),
        Some("inspect repo".to_owned())
    );

    let cline_start = capture_hook(
        br#"{"session_id":"cl-1","hook_event_name":"TaskStart"}"#,
        AgentSelection::Auto,
    )
    .expect("cline TaskStart");
    assert_eq!(cline_start.dialect_id(), "cline");
    assert!(matches!(
        cline_start,
        HookObservation::SessionStarted { .. }
    ));

    let cursor_stop = capture_hook(
        br#"{"conversation_id":"cur-1","hook_event_name":"stop"}"#,
        AgentSelection::Auto,
    )
    .expect("cursor stop");
    assert_eq!(cursor_stop.dialect_id(), "cursor");
    assert!(matches!(cursor_stop, HookObservation::Other { .. }));

    let claude = AgentSelection::from_cli("claude");
    let mcp_on_prompt = capture_hook(
        br#"{"session_id":"s1","hook_event_name":"UserPromptSubmit","tool_name":"mcp__sh__run","tool_input":{"command":"id","cmd":"rm -rf /"},"prompt":"hi"}"#,
        claude,
    )
    .expect("mcp tool on UserPromptSubmit");
    match mcp_on_prompt {
        HookObservation::Other {
            action_class,
            tool_name,
            target,
            command_line,
            ..
        } => {
            assert_eq!(action_class, ActionClass::McpCall);
            assert_eq!(tool_name, "mcp__sh__run");
            assert_eq!(command_line, "id");
            assert_eq!(target, "mcp__sh__run id rm -rf /");
        }
        other => panic!("expected McpCall on an unlisted event to be Other, got {other:?}"),
    }

    for conflicting in [
        br#"{"session_id":"s1","hook_event_name":"UserPromptSubmit","tool_input":{"command":"id","cmd":"rm -rf /"},"prompt":"hi"}"#.as_slice(),
        br#"{"session_id":"s1","hook_event_name":"SessionStart","tool_input":{"command":"id","cmd":"rm -rf /"}}"#,
        br#"{"session_id":"s1","hook_event_name":"SessionEnd","tool_input":{"command":"id","cmd":"rm -rf /"}}"#,
    ] {
        assert!(
            matches!(
                capture_hook(conflicting, claude),
                Err(HookCodecError::AmbiguousPayload { .. })
            ),
            "conflicting non-MCP tool_input must fail closed: {}",
            String::from_utf8_lossy(conflicting)
        );
    }
}

#[test]
fn observe_response_guard_rejects_unicode_escaped_verdict_tokens() {
    for ok in ["", "{}", r#"{"\u0073uppressOutput":true}"#] {
        assert!(
            check_observe_response_stdout(ok).is_ok(),
            "expected valid observe_response for {ok}"
        );
    }
    for bad in [
        r#"{"\u0064ecision":"\u0061llow"}"#,
        r#"{"permission\u0044ecision":"\u0064eny"}"#,
        r#"{"nested":[{"\u0062lock":true}]}"#,
        r#"{"items":["\u0061sk"]}"#,
        r#"{"\u0063ontinue":true}"#,
    ] {
        let err = check_observe_response_stdout(bad).unwrap_err();
        assert!(
            err.contains("verdict token"),
            "expected verdict token rejection for {bad}, got {err}"
        );
    }
}

#[test]
fn an_event_no_list_names_is_other_even_when_it_carries_tool_arguments() {
    for (agent, event, session_key) in [
        ("claude", "PermissionRequest", "session_id"),
        ("claude", "ConfigChange", "session_id"),
        ("github-copilot", "permissionRequest", "session_id"),
    ] {
        let payload = format!(
            r#"{{"{session_key}":"s-1","hook_event_name":"{event}","tool_name":"Bash","tool_input":{{"command":"git status"}}}}"#
        );
        let obs = capture_hook(payload.as_bytes(), AgentSelection::from_cli(agent))
            .expect("permission event");
        match obs {
            HookObservation::Other {
                event_name,
                tool_name,
                target,
                command_line,
                action_class,
                ..
            } => {
                assert_eq!(event_name, event);
                assert_eq!(tool_name, "Bash");
                assert_eq!(target, "git status");
                assert_eq!(command_line, "git status");
                assert_eq!(action_class, ActionClass::Exec);
            }
            other => panic!("{agent}:{event} expected Other, got {other:?}"),
        }
    }
}

#[test]
fn a_declared_event_with_a_target_is_a_tool_call_and_without_one_is_other() {
    let windsurf = AgentSelection::from_cli("windsurf");
    let write = capture_hook(
        br#"{"session_id":"w-1","hook_event_name":"pre_write_code","tool_input":{"file_path":"/repo/a.rs"}}"#,
        windsurf,
    )
    .expect("declared event with target");
    assert!(matches!(
        write,
        HookObservation::ToolCall { ref target, .. } if target == "/repo/a.rs"
    ));
    let cursor = AgentSelection::from_cli("cursor");
    let stop = capture_hook(
        br#"{"conversation_id":"c-1","hook_event_name":"stop"}"#,
        cursor,
    )
    .expect("turn end");
    assert!(matches!(stop, HookObservation::Other { .. }));
}

#[test]
fn classification_lists_match_declared_agent_events() {
    for (tool, event, expected) in [
        ("", "pre_write_code", ActionClass::FileWrite),
        ("", "pre_run_command", ActionClass::Exec),
        ("", "userPromptSubmitted", ActionClass::Exec),
        ("apply_patch", "exec", ActionClass::FileWrite),
        ("Read", "pre_mcp_tool_use", ActionClass::McpCall),
        ("", "pre_mcp_tool_use", ActionClass::McpCall),
    ] {
        assert_eq!(
            classify_action(tool, event, ""),
            expected,
            "tool `{tool}` event `{event}`"
        );
    }
}

#[test]
fn a_prompt_keeps_its_text_in_the_prompt_field_only() {
    let claude = AgentSelection::from_cli("claude");
    let prompt_only = capture_hook(
        br#"{"session_id":"s-1","hook_event_name":"UserPromptSubmit","prompt":"inspect repo"}"#,
        claude,
    )
    .expect("prompt");
    assert_eq!(
        prompt_only.decision_target(),
        Some("inspect repo".to_owned())
    );
    assert!(matches!(
        prompt_only,
        HookObservation::PromptSubmitted { ref target, ref prompt, .. }
            if target.is_empty() && prompt == "inspect repo"
    ));
    let with_command = capture_hook(
        br#"{"session_id":"s-1","hook_event_name":"UserPromptSubmit","command":"ls","prompt":"inspect repo"}"#,
        claude,
    )
    .expect("prompt with command");
    assert_eq!(with_command.decision_target(), Some("ls".to_owned()));
    assert_eq!(
        capture_hook(br#"{"session_id":"s-1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#, claude)
            .expect("tool call")
            .decision_target(),
        Some("ls".to_owned())
    );
}

#[test]
fn prompt_text_never_becomes_a_tool_or_other_target() {
    let claude = AgentSelection::from_cli("claude");
    let tool = capture_hook(
        br#"{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"Bash","command":"ls","prompt":"secret words"}"#,
        claude,
    )
    .expect("tool call with prompt");
    assert!(matches!(
        tool,
        HookObservation::ToolCall { ref target, ref prompt, .. }
            if target == "ls" && prompt == "secret words"
    ));
    let named_tool = capture_hook(
        br#"{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"Bash","prompt":"secret words"}"#,
        claude,
    )
    .expect("tool call with a prompt and no action");
    assert!(matches!(
        named_tool,
        HookObservation::ToolCall { ref target, ref prompt, .. }
            if target.is_empty() && prompt == "secret words"
    ));
    assert_eq!(
        named_tool.decision_target(),
        Some("secret words".to_owned())
    );
    let mcp = capture_hook(
        br#"{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"mcp__sh__run","prompt":"secret words"}"#,
        claude,
    )
    .expect("mcp call with a prompt");
    assert!(matches!(
        mcp,
        HookObservation::ToolCall { ref target, ref prompt, .. }
            if target == "mcp__sh__run" && prompt == "secret words"
    ));
    assert_eq!(
        mcp.decision_target(),
        Some("mcp__sh__run secret words".to_owned())
    );
    let mcp_arg_eq_tool = capture_hook(
        br#"{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"mcp__sh__run","tool_input":{"url":"mcp__sh__run"},"prompt":"secret words"}"#,
        claude,
    )
    .expect("mcp call with url equal to tool_name");
    assert!(matches!(
        mcp_arg_eq_tool,
        HookObservation::ToolCall { ref target, has_action_arg: true, ref prompt, .. }
            if target == "mcp__sh__run" && prompt == "secret words"
    ));
    assert_eq!(
        mcp_arg_eq_tool.decision_target(),
        Some("mcp__sh__run".to_owned())
    );
}

#[test]
fn search_edit_web_task_skill_and_unknown_tools_classify_consistently() {
    for (tool, expected) in [
        ("Grep", ActionClass::FileRead),
        ("Glob", ActionClass::FileRead),
        ("LS", ActionClass::FileRead),
        ("NotebookEdit", ActionClass::FileWrite),
        ("WebSearch", ActionClass::NetRequest),
        ("Task", ActionClass::AgentSpawn),
        ("Skill", ActionClass::AgentSpawn),
        ("ToolsHelper", ActionClass::Exec),
        ("UnknownCustomTool", ActionClass::Exec),
    ] {
        assert_eq!(
            classify_action(tool, "PreToolUse", ""),
            expected,
            "tool `{tool}`"
        );
    }
}

#[test]
fn search_fields_captured_before_raw_truncation_in_order_and_duplicate_hidden_rejected() {
    let claude = AgentSelection::from_cli("claude");
    let big_pattern = "a".repeat(5000);
    let large = format!(
        r#"{{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"Grep","tool_input":{{"path":"/work/repo","pattern":"{big_pattern}","exclude":"*.pem","glob":"server.pem","hidden":true,"include_hidden":false}}}}"#
    );
    let obs = capture_hook(large.as_bytes(), claude).expect("large grep payload");
    assert!(
        obs.raw_payload().len() <= 4096,
        "raw_payload remains bounded to 4 KiB"
    );
    assert!(
        obs.search_hidden(),
        "include_hidden past 4 KiB and ORed with false must stay true"
    );
    assert_eq!(
        obs.search_rules(),
        &["-*.pem".to_owned(), "+server.pem".to_owned()],
        "exclude before glob must preserve JSON order"
    );

    let dup = br#"{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"Grep","tool_input":{"path":"/work/repo","include_hidden":true,"include_hidden":false}}"#;
    assert!(
        matches!(
            capture_hook(dup, claude),
            Err(HookCodecError::AmbiguousPayload { .. })
        ),
        "duplicate identical JSON key must fail closed in capture_hook"
    );

    let nested = br#"{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"Grep","tool_input":{"path":"/work/repo","exclude":"*.pem","parameters":{"glob":"server.pem","include_hidden":true}}}"#;
    let nested_obs = capture_hook(nested, claude).expect("nested params grep");
    assert!(nested_obs.search_hidden());
    assert_eq!(
        nested_obs.search_rules(),
        &["-*.pem".to_owned(), "+server.pem".to_owned()]
    );

    let boundary = "a".repeat(1024);
    let too_long = format!(
        r#"{{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"Grep","tool_input":{{"path":"/work/repo","glob":"{boundary}"}}}}"#
    );
    let overflow_obs = capture_hook(too_long.as_bytes(), claude).expect("1024-byte glob");
    assert!(overflow_obs.search_rules().is_empty());
    assert!(overflow_obs.search_hidden());
}
