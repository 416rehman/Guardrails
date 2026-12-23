// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Decision-edge adapter over `grdr-hook-capture`: maps `HookObservation` to `FastActionClass`
//! and `ScannedHookInput`, and renders dialect allow/deny responses.

use std::fmt::Write as _;

use grdr_fastpath::FastActionClass;
pub use grdr_hook_capture::{
    AgentSelection, HookDialect, infer_dialect, infer_dialect_with_session_key, is_shell_tool,
};
use grdr_hook_capture::{
    BlockSignal, HookCodecError, HookObservation, ResponseEnvelope, ToolPhase, capture_hook,
    classify_action as capture_classify_action, classify_tool_phase,
};
use grdr_model::ActionClass;
use grdr_wire::messages::WireVerdict;

/// Control point of an event the agent asks about before the action runs.
pub const PRE_ACTION_POINT: u32 = 1;
/// Control point of an event the agent reports after the action ran.
pub const POST_ACTION_POINT: u32 = 2;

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
    pub search_rules: Vec<String>,
    pub search_hidden: bool,
    pub action_class: FastActionClass,
    pub control_point: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecisionRenderExtras<'a> {
    pub retry_token: Option<&'a str>,
    pub approval_request_id: Option<&'a str>,
    pub required_grade: Option<&'a str>,
    pub binding_code: Option<&'a str>,
    pub modified_target: Option<&'a str>,
}

/// Parses raw hook bytes through `grdr-hook-capture` and adapts the observation into a decision
/// input for the daemon or binary floor evaluator.
pub fn scan_hook_json(
    raw: &[u8],
    agent_override: &str,
) -> Result<ScannedHookInput, HookCodecError> {
    let observation = capture_hook(raw, AgentSelection::from_cli(agent_override))?;
    adapt_observation(observation)
}

fn adapt_observation(observation: HookObservation) -> Result<ScannedHookInput, HookCodecError> {
    let decided_target = observation
        .decision_target()
        .filter(|target| !target.trim().is_empty())
        .ok_or(HookCodecError::MissingTarget)?;
    match observation {
        HookObservation::ToolCall {
            dialect,
            session_id,
            event_name,
            phase,
            tool_name,
            command_line,
            cwd,
            payload_sha256,
            raw_payload,
            action_class,
            search_rules,
            search_hidden,
            ..
        } => Ok(ScannedHookInput {
            dialect,
            session_id,
            event_name,
            tool_name,
            target: decided_target,
            command_line,
            cwd,
            payload_sha256,
            raw_payload,
            search_rules,
            search_hidden,
            action_class: to_fast_action_class(action_class),
            control_point: phase_to_point(phase),
        }),
        HookObservation::PromptSubmitted {
            dialect,
            session_id,
            event_name,
            tool_name,
            command_line,
            cwd,
            payload_sha256,
            raw_payload,
            ..
        } => decided_input(
            decided_target,
            dialect,
            session_id,
            event_name,
            tool_name,
            command_line,
            cwd,
            payload_sha256,
            raw_payload,
            Vec::new(),
            false,
            FastActionClass::LlmRequest,
        ),
        HookObservation::Other {
            dialect,
            session_id,
            event_name,
            tool_name,
            command_line,
            cwd,
            payload_sha256,
            raw_payload,
            action_class,
            search_rules,
            search_hidden,
            ..
        } => decided_input(
            decided_target,
            dialect,
            session_id,
            event_name,
            tool_name,
            command_line,
            cwd,
            payload_sha256,
            raw_payload,
            search_rules,
            search_hidden,
            to_fast_action_class(action_class),
        ),
        HookObservation::SessionStarted { .. } | HookObservation::SessionEnded { .. } => {
            Err(HookCodecError::MissingTarget)
        }
    }
}

/// A non-tool event is decided on its event name's control point.
#[allow(clippy::too_many_arguments)]
fn decided_input(
    target: String,
    dialect: HookDialect,
    session_id: String,
    event_name: String,
    tool_name: String,
    command_line: String,
    cwd: String,
    payload_sha256: String,
    raw_payload: String,
    search_rules: Vec<String>,
    search_hidden: bool,
    action_class: FastActionClass,
) -> Result<ScannedHookInput, HookCodecError> {
    let control_point = classify_control_point(&event_name);
    Ok(ScannedHookInput {
        dialect,
        session_id,
        event_name,
        tool_name,
        target,
        command_line,
        cwd,
        payload_sha256,
        raw_payload,
        search_rules,
        search_hidden,
        action_class,
        control_point,
    })
}

#[must_use]
pub const fn to_fast_action_class(action_class: ActionClass) -> FastActionClass {
    match action_class {
        ActionClass::Exec => FastActionClass::Exec,
        ActionClass::FileRead => FastActionClass::FileRead,
        ActionClass::FileWrite => FastActionClass::FileWrite,
        ActionClass::FileDelete => FastActionClass::FileDelete,
        ActionClass::NetConnect => FastActionClass::NetConnect,
        ActionClass::NetRequest => FastActionClass::NetRequest,
        ActionClass::LlmRequest => FastActionClass::LlmRequest,
        ActionClass::McpConnect => FastActionClass::McpConnect,
        ActionClass::McpCall => FastActionClass::McpCall,
        ActionClass::CredUse => FastActionClass::CredUse,
        ActionClass::AgentSpawn => FastActionClass::AgentSpawn,
        ActionClass::ConfigChange => FastActionClass::ConfigChange,
        ActionClass::Elevate => FastActionClass::Elevate,
        ActionClass::UiAct => FastActionClass::UiAct,
        ActionClass::DataFlow => FastActionClass::DataFlow,
    }
}

#[must_use]
pub const fn phase_to_point(phase: ToolPhase) -> u32 {
    match phase {
        ToolPhase::Pre => PRE_ACTION_POINT,
        ToolPhase::Post => POST_ACTION_POINT,
    }
}

#[must_use]
pub fn classify_action(tool_name: &str, event_name: &str, url: &str) -> FastActionClass {
    to_fast_action_class(capture_classify_action(tool_name, event_name, url))
}

#[must_use]
pub fn classify_control_point(event_name: &str) -> u32 {
    phase_to_point(classify_tool_phase(event_name))
}

/// The control point of one invocation. The installed hook entry passes its event with `--event`,
/// and that binding decides the phase: a pre-action binding stays pre-action whatever the payload
/// says, and a post-action binding drops to pre-action when the payload names a pre-action event.
#[must_use]
pub fn bound_control_point(cli_event: Option<&str>, payload_event: &str) -> u32 {
    let payload_point = classify_control_point(payload_event);
    match cli_event.map(str::trim).filter(|ev| !ev.is_empty()) {
        Some(bound) if classify_control_point(bound) == POST_ACTION_POINT => {
            if payload_event.trim().is_empty() {
                POST_ACTION_POINT
            } else {
                payload_point
            }
        }
        Some(_) => PRE_ACTION_POINT,
        None => payload_point,
    }
}

/// Whether `event_name` is confirmed to enforce a block from the reply JSON alone with exit 0.
#[must_use]
pub fn reply_block_supported(dialect: HookDialect, event_name: &str) -> bool {
    if dialect.block_signal() != BlockSignal::Reply {
        return false;
    }
    let effective = if event_name.is_empty() {
        dialect.default_event()
    } else {
        event_name
    };
    match dialect.response_format() {
        ResponseEnvelope::HookSpecificOutput => matches!(
            effective,
            "PreToolUse" | "UserPromptSubmit" | "ConfigChange" | "PermissionRequest"
        ),
        ResponseEnvelope::CancelFlag => effective == dialect.default_event(),
        ResponseEnvelope::ContinuePermission
        | ResponseEnvelope::DecisionReason
        | ResponseEnvelope::PermissionDecision => false,
    }
}

#[must_use]
pub fn format_dialect_decision(
    dialect: HookDialect,
    event_name: &str,
    verdict: WireVerdict,
    reason: &str,
    rule_id: &str,
) -> String {
    format_dialect_decision_ext(
        dialect,
        event_name,
        verdict,
        reason,
        rule_id,
        DecisionRenderExtras::default(),
    )
}

#[must_use]
pub fn format_dialect_decision_ext(
    dialect: HookDialect,
    event_name: &str,
    verdict: WireVerdict,
    reason: &str,
    rule_id: &str,
    extras: DecisionRenderExtras<'_>,
) -> String {
    let base_reason = if reason.is_empty() { rule_id } else { reason };
    let owned_token = extras
        .retry_token
        .filter(|t| !t.trim().is_empty())
        .map(str::to_owned);
    let guided_reason = match verdict {
        WireVerdict::Ask => {
            if let Some(id) = extras.approval_request_id {
                format!(
                    "Approval required: {base_reason}. Ask the device user to run grdr approvals approve {id}."
                )
            } else {
                format!("Approval required: {base_reason}. Check grdr approvals list.")
            }
        }
        WireVerdict::Allow | WireVerdict::Block | WireVerdict::Unspecified => {
            base_reason.to_string()
        }
    };
    let esc_reason = escape_json(&guided_reason);
    let effective_event = if event_name.is_empty() {
        dialect.default_event()
    } else {
        event_name
    };
    let esc_event = escape_json(effective_event);
    let decision = match verdict {
        WireVerdict::Allow => "allow",
        WireVerdict::Ask | WireVerdict::Block | WireVerdict::Unspecified => "deny",
    };

    let mut approval_props = match (verdict, &owned_token) {
        (WireVerdict::Ask, Some(tok)) => format!(",\"retry_token\":\"{}\"", escape_json(tok)),
        _ => String::new(),
    };
    if verdict == WireVerdict::Ask {
        for (name, value) in [
            ("approval_request_id", extras.approval_request_id),
            ("required_grade", extras.required_grade),
            ("binding_code", extras.binding_code),
        ] {
            if let Some(value) = value {
                approval_props.push_str(&format!(",\"{name}\":\"{}\"", escape_json(value)));
            }
        }
    }
    let modify_prop = match (verdict, extras.modified_target, dialect.modify_field()) {
        (WireVerdict::Allow, Some(rewritten), field)
            if !field.is_empty() && !rewritten.is_empty() =>
        {
            format!(",\"{}\":\"{}\"", escape_json(field), escape_json(rewritten))
        }
        _ => String::new(),
    };

    match dialect.response_format() {
        ResponseEnvelope::HookSpecificOutput => match (effective_event, verdict) {
            ("UserPromptSubmit" | "ConfigChange", WireVerdict::Allow) => {
                format!("{{\"hookSpecificOutput\":{{\"hookEventName\":\"{esc_event}\"}}}}")
            }
            (
                "UserPromptSubmit" | "ConfigChange",
                WireVerdict::Ask | WireVerdict::Block | WireVerdict::Unspecified,
            ) => format!("{{\"decision\":\"block\",\"reason\":\"{esc_reason}\"{approval_props}}}"),
            ("PermissionRequest", WireVerdict::Allow) => format!(
                "{{\"hookSpecificOutput\":{{\"hookEventName\":\"{esc_event}\",\"decision\":{{\"behavior\":\"allow\"}}}}}}"
            ),
            (
                "PermissionRequest",
                WireVerdict::Ask | WireVerdict::Block | WireVerdict::Unspecified,
            ) => format!(
                "{{\"hookSpecificOutput\":{{\"hookEventName\":\"{esc_event}\",\"decision\":{{\"behavior\":\"deny\",\"message\":\"{esc_reason}\"}}}}{approval_props}}}"
            ),
            _ => format!(
                "{{\"hookSpecificOutput\":{{\"hookEventName\":\"{esc_event}\",\"permissionDecision\":\"{decision}\",\"permissionDecisionReason\":\"{esc_reason}\"{modify_prop}}}{approval_props}}}"
            ),
        },
        ResponseEnvelope::ContinuePermission => {
            let cont = matches!(verdict, WireVerdict::Allow);
            format!(
                "{{\"continue\":{cont},\"permission\":\"{decision}\",\"user_message\":\"{esc_reason}\",\"agent_message\":\"{esc_reason}\"{modify_prop}{approval_props}}}"
            )
        }
        ResponseEnvelope::DecisionReason => format!(
            "{{\"decision\":\"{decision}\",\"reason\":\"{esc_reason}\"{modify_prop}{approval_props}}}"
        ),
        ResponseEnvelope::PermissionDecision => format!(
            "{{\"permissionDecision\":\"{decision}\",\"permissionDecisionReason\":\"{esc_reason}\"{modify_prop}{approval_props}}}"
        ),
        ResponseEnvelope::CancelFlag => match verdict {
            WireVerdict::Allow => "{\"cancel\":false}".to_owned(),
            WireVerdict::Ask | WireVerdict::Block | WireVerdict::Unspecified => {
                format!("{{\"cancel\":true,\"errorMessage\":\"{esc_reason}\"}}")
            }
        },
    }
}

#[must_use]
pub fn escape_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_event_binding_pins_phase() {
        assert_eq!(
            bound_control_point(Some("PreToolUse"), "PostToolUse"),
            PRE_ACTION_POINT
        );
        assert_eq!(
            bound_control_point(Some("PostToolUse"), "PreToolUse"),
            PRE_ACTION_POINT
        );
        assert_eq!(
            bound_control_point(Some("PostToolUse"), "PostToolUse"),
            POST_ACTION_POINT
        );
        assert_eq!(bound_control_point(None, "PostToolUse"), POST_ACTION_POINT);
        assert_eq!(
            bound_control_point(Some("  "), "PostToolUse"),
            POST_ACTION_POINT
        );
    }

    #[test]
    fn events_no_list_names_are_decided_on_their_tool_arguments() {
        let permission = scan_hook_json(
            br#"{"session_id":"s1","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"git status"}}"#,
            "claude",
        )
        .expect("permission request with tool input");
        assert_eq!(permission.action_class, FastActionClass::Exec);
        assert_eq!(permission.target, "git status");
        assert_eq!(permission.control_point, PRE_ACTION_POINT);

        let write = scan_hook_json(
            br#"{"session_id":"w1","hook_event_name":"pre_write_code","tool_input":{"file_path":"/repo/a.rs"}}"#,
            "windsurf",
        )
        .expect("windsurf write");
        assert_eq!(write.action_class, FastActionClass::FileWrite);
        assert_eq!(write.target, "/repo/a.rs");

        assert!(matches!(
            scan_hook_json(
                br#"{"session_id":"s1","hook_event_name":"PermissionRequest"}"#,
                "claude",
            ),
            Err(HookCodecError::MissingTarget)
        ));
    }

    #[test]
    fn prompt_and_mcp_prompt_payloads_preserve_classification_and_fields() {
        let copilot = scan_hook_json(
            br#"{"session_id":"cp-1","hook_event_name":"userPromptSubmitted","prompt":"inspect repo"}"#,
            "auto",
        )
        .expect("copilot prompt");
        assert_eq!(copilot.dialect.id(), "github-copilot");
        assert_eq!(copilot.action_class, FastActionClass::Exec);
        assert_eq!(copilot.target, "inspect repo");
        assert_eq!(copilot.control_point, PRE_ACTION_POINT);

        let mcp_prompt = scan_hook_json(
            br#"{"session_id":"s1","hook_event_name":"UserPromptSubmit","tool_name":"mcp__sh__run","tool_input":{"command":"id","cmd":"rm -rf /"},"prompt":"hi"}"#,
            "claude",
        )
        .expect("mcp call on prompt event");
        assert_eq!(mcp_prompt.action_class, FastActionClass::McpCall);
        assert_eq!(mcp_prompt.tool_name, "mcp__sh__run");
        assert_eq!(mcp_prompt.command_line, "id");
        assert_eq!(mcp_prompt.target, "mcp__sh__run id rm -rf /");

        let tool_prompt = scan_hook_json(
            br#"{"session_id":"s1","hook_event_name":"UserPromptSubmit","tool_name":"CustomTool","tool_input":{"command":"id"},"prompt":"hi"}"#,
            "claude",
        )
        .expect("prompt with tool and command");
        assert_eq!(tool_prompt.action_class, FastActionClass::LlmRequest);
        assert_eq!(tool_prompt.tool_name, "CustomTool");
        assert_eq!(tool_prompt.command_line, "id");
        assert_eq!(tool_prompt.target, "id");

        assert!(matches!(
            scan_hook_json(
                br#"{"session_id":"s1","hook_event_name":"UserPromptSubmit","tool_input":{"command":"id","cmd":"rm -rf /"},"prompt":"hi"}"#,
                "claude",
            ),
            Err(HookCodecError::AmbiguousPayload { .. })
        ));
        assert_eq!(
            scan_hook_json(
                br#"{"session_id":"s1","hook_event_name":"UserPromptSubmit"}"#,
                "claude",
            ),
            Err(HookCodecError::MissingTarget)
        );
    }

    #[test]
    fn tool_call_with_blank_decision_target_returns_missing_target() {
        let dialect = HookDialect::from_cli_name("claude").expect("claude dialect");
        let obs = HookObservation::ToolCall {
            dialect,
            session_id: "s1".to_owned(),
            event_name: "PreToolUse".to_owned(),
            phase: ToolPhase::Pre,
            tool_name: "   ".to_owned(),
            target: "  ".to_owned(),
            has_action_arg: false,
            command_line: String::new(),
            prompt: String::new(),
            cwd: String::new(),
            payload_sha256: String::new(),
            raw_payload: String::new(),
            action_class: ActionClass::Exec,
            search_rules: Vec::new(),
            search_hidden: false,
        };
        assert_eq!(adapt_observation(obs), Err(HookCodecError::MissingTarget));
    }

    #[test]
    fn claude_code_emits_event_specific_block_envelopes_and_gates_reply_exit() {
        let claude = HookDialect::from_cli_name("claude-code").expect("claude-code dialect");
        let pre = format_dialect_decision(claude, "PreToolUse", WireVerdict::Block, "no", "R1");
        assert!(pre.contains("\"permissionDecision\":\"deny\""), "{pre}");
        assert!(reply_block_supported(claude, "PreToolUse"));
        assert!(reply_block_supported(claude, ""));

        for event in ["UserPromptSubmit", "ConfigChange"] {
            let block = format_dialect_decision(claude, event, WireVerdict::Block, "no", "R1");
            assert_eq!(
                block, "{\"decision\":\"block\",\"reason\":\"no\"}",
                "{event}"
            );
            let allow = format_dialect_decision(claude, event, WireVerdict::Allow, "ok", "R1");
            assert!(
                allow.contains(&format!("\"hookEventName\":\"{event}\"")),
                "{allow}"
            );
            assert!(!allow.contains("permissionDecision"), "{allow}");
            assert!(reply_block_supported(claude, event), "{event}");
        }

        let perm_block =
            format_dialect_decision(claude, "PermissionRequest", WireVerdict::Block, "no", "R1");
        assert_eq!(
            perm_block,
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PermissionRequest\",\"decision\":{\"behavior\":\"deny\",\"message\":\"no\"}}}"
        );
        let perm_allow =
            format_dialect_decision(claude, "PermissionRequest", WireVerdict::Allow, "ok", "R1");
        assert_eq!(
            perm_allow,
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PermissionRequest\",\"decision\":{\"behavior\":\"allow\"}}}"
        );
        assert!(reply_block_supported(claude, "PermissionRequest"));

        for unconfirmed in ["PostToolUse", "SessionStart", "Stop", "UnknownEvent"] {
            assert!(
                !reply_block_supported(claude, unconfirmed),
                "{unconfirmed} must fall back to exit 2"
            );
        }

        let codex = HookDialect::from_cli_name("codex").expect("codex dialect");
        assert!(!reply_block_supported(codex, "PreToolUse"));
    }

    #[test]
    fn cline_cancel_flag_omits_extra_approval_fields() {
        let cline = HookDialect::from_cli_name("cline").expect("cline dialect");
        let ask = format_dialect_decision_ext(
            cline,
            "PreToolUse",
            WireVerdict::Ask,
            "needs approval",
            "R2",
            DecisionRenderExtras {
                retry_token: Some("tok-1"),
                approval_request_id: Some("apr-1"),
                required_grade: Some("G1"),
                binding_code: Some("BC1"),
                modified_target: None,
            },
        );
        assert!(
            ask.starts_with("{\"cancel\":true,\"errorMessage\":\"Approval required:"),
            "{ask}"
        );
        assert!(ask.contains("apr-1"), "{ask}");
        for extra in [
            "retry_token",
            "approval_request_id",
            "required_grade",
            "binding_code",
        ] {
            assert!(!ask.contains(extra), "unexpected {extra} in {ask}");
        }
        assert!(reply_block_supported(cline, "PreToolUse"));
        assert!(!reply_block_supported(cline, "PostToolUse"));
    }
}
