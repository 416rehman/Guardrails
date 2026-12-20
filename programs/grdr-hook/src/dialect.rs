// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Data-driven agent hook dialect detection, classification, and zero-`serde_json` encoding.

use std::fmt::Write as _;

use grdr_fastpath::FastActionClass;
use grdr_wire::messages::WireVerdict;

pub use crate::dialect_pack::BlockSignal;
use crate::dialect_pack::{AUTO_AGENT, DialectRegistry, DialectSpec, ResponseEnvelope};

/// Control point of an event the agent asks about before the action runs.
pub const PRE_ACTION_POINT: u32 = 1;
/// Control point of an event the agent reports after the action ran.
pub const POST_ACTION_POINT: u32 = 2;

#[derive(Clone, Copy, Debug)]
pub struct HookDialect(&'static DialectSpec);

/// The hook format an `--agent` argument selects; `Unknown` is never mapped to another format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentSelection {
    Auto,
    Known(HookDialect),
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecisionRenderExtras<'a> {
    pub retry_token: Option<&'a str>,
    pub approval_request_id: Option<&'a str>,
    pub required_grade: Option<&'a str>,
    pub binding_code: Option<&'a str>,
    pub modified_target: Option<&'a str>,
}

impl PartialEq for HookDialect {
    fn eq(&self, other: &Self) -> bool {
        self.0.id == other.0.id
    }
}

impl Eq for HookDialect {}

impl AgentSelection {
    #[must_use]
    pub fn from_cli(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case(AUTO_AGENT) {
            return Self::Auto;
        }
        HookDialect::from_cli_name(raw).map_or(Self::Unknown, Self::Known)
    }

    #[must_use]
    pub fn known(self) -> Option<HookDialect> {
        match self {
            Self::Known(dialect) => Some(dialect),
            Self::Auto | Self::Unknown => None,
        }
    }
}

impl HookDialect {
    #[must_use]
    pub fn from_cli_name(raw: &str) -> Option<Self> {
        DialectRegistry::embedded().resolve(raw).map(Self)
    }

    #[must_use]
    pub fn as_agent_str(self) -> &'static str {
        self.0.id
    }

    #[must_use]
    pub fn id(self) -> &'static str {
        self.0.id
    }

    #[must_use]
    pub fn default_event(self) -> &'static str {
        self.0.default_event
    }

    #[must_use]
    pub fn modify_field(self) -> &'static str {
        self.0.modify_field
    }

    #[must_use]
    pub fn block_signal(self) -> BlockSignal {
        self.0.block_signal
    }
}

#[must_use]
pub fn infer_dialect(event_name: &str, tool_name: &str) -> Option<HookDialect> {
    infer_dialect_with_session_key(event_name, tool_name, "")
}

#[must_use]
pub fn infer_dialect_with_session_key(
    event_name: &str,
    tool_name: &str,
    session_key_hint: &str,
) -> Option<HookDialect> {
    DialectRegistry::embedded()
        .infer(event_name, tool_name, session_key_hint)
        .map(HookDialect)
}

#[must_use]
pub fn is_shell_tool(tool_name: &str) -> bool {
    let rules = DialectRegistry::embedded().classification;
    let lower = tool_name.trim().to_ascii_lowercase();
    rules.exec_exact.iter().any(|k| *k == lower)
        || rules.exec_substrings.iter().any(|s| lower.contains(*s))
}

#[must_use]
pub fn classify_action(tool_name: &str, event_name: &str, url: &str) -> FastActionClass {
    let rules = DialectRegistry::embedded().classification;
    let lower = tool_name.to_ascii_lowercase();
    if rules.mcp_prefixes.iter().any(|p| lower.starts_with(*p))
        || rules.mcp_events.contains(&event_name)
    {
        FastActionClass::McpCall
    } else if rules.prompt_events.contains(&event_name) {
        FastActionClass::LlmRequest
    } else if rules.exec_exact.iter().any(|k| *k == lower)
        || rules.exec_substrings.iter().any(|s| lower.contains(*s))
        || rules.exec_events.contains(&event_name)
    {
        FastActionClass::Exec
    } else if rules.delete_exact.iter().any(|k| *k == lower)
        || rules.delete_substrings.iter().any(|s| lower.contains(*s))
    {
        FastActionClass::FileDelete
    } else if rules.write_exact.iter().any(|k| *k == lower)
        || rules.write_substrings.iter().any(|s| lower.contains(*s))
        || rules.write_events.contains(&event_name)
    {
        FastActionClass::FileWrite
    } else if rules.read_substrings.iter().any(|s| lower.contains(*s))
        || rules.read_events.contains(&event_name)
    {
        FastActionClass::FileRead
    } else if !url.is_empty() || rules.net_substrings.iter().any(|s| lower.contains(*s)) {
        FastActionClass::NetRequest
    } else if rules.mcp_substrings.iter().any(|s| lower.contains(*s)) {
        FastActionClass::McpCall
    } else {
        FastActionClass::Exec
    }
}

#[must_use]
pub fn classify_control_point(event_name: &str) -> u32 {
    let rules = DialectRegistry::embedded().classification;
    if rules
        .post_event_prefixes
        .iter()
        .any(|p| event_name.starts_with(*p))
    {
        POST_ACTION_POINT
    } else {
        PRE_ACTION_POINT
    }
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
    match dialect.0.response_format {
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

    match dialect.0.response_format {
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
                let _ = write!(out, "\\u{:04x}", u32::from(c));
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
    fn installed_event_binds_the_phase_over_the_payload() {
        for (cli, payload, expected) in [
            (Some("pre"), "PostToolUse", PRE_ACTION_POINT),
            (Some("PreToolUse"), "PostToolUse", PRE_ACTION_POINT),
            (
                Some("beforeShellExecution"),
                "afterFileEdit",
                PRE_ACTION_POINT,
            ),
            (Some("post"), "", POST_ACTION_POINT),
            (Some("PostToolUse"), "PostToolUse", POST_ACTION_POINT),
            (Some("PostToolUse"), "PreToolUse", PRE_ACTION_POINT),
            (None, "PostToolUse", POST_ACTION_POINT),
            (None, "PreToolUse", PRE_ACTION_POINT),
            (Some("  "), "PostToolUse", POST_ACTION_POINT),
        ] {
            assert_eq!(
                bound_control_point(cli, payload),
                expected,
                "--event {cli:?} with payload event {payload:?}"
            );
        }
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
