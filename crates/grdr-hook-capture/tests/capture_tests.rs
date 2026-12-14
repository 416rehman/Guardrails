// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Table-driven observation, `observe_response`, and security-bound tests across every catalogued
//! hook dialect (`#975`).

use grdr_crypto::sha256_hex;
use grdr_hook_capture::{
    AgentSelection, DialectRegistry, HookCodecError, HookDialect, HookObservation,
    MAX_RAW_PAYLOAD_STORE_BYTES, ToolPhase, capture_hook, max_hook_stdin_bytes, observe_response,
};
use grdr_model::ActionClass;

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
        let lower_stdout = resp.stdout.to_ascii_lowercase();
        for forbidden in [
            "allow",
            "deny",
            "block",
            "ask",
            "permissiondecision",
            "continue",
            "decision",
        ] {
            assert!(
                !lower_stdout.contains(forbidden),
                "dialect {} observe_response leaks verdict token `{forbidden}`: {}",
                spec.id,
                resp.stdout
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
