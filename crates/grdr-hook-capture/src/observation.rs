// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Typed hook observations and error codes emitted by `grdr-hook-capture`.

use grdr_model::ActionClass;
use thiserror::Error;

use crate::classify::{HookDialect, ToolPhase};
use crate::dialect_pack::NativeResponse;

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
pub enum HookObservation {
    SessionStarted {
        dialect: HookDialect,
        session_id: String,
        event_name: String,
        cwd: String,
        payload_sha256: String,
        raw_payload: String,
    },
    SessionEnded {
        dialect: HookDialect,
        session_id: String,
        event_name: String,
        cwd: String,
        payload_sha256: String,
        raw_payload: String,
    },
    PromptSubmitted {
        dialect: HookDialect,
        session_id: String,
        event_name: String,
        tool_name: String,
        /// The action target the payload names besides the prompt (url, command or file path).
        target: String,
        command_line: String,
        prompt_bytes: usize,
        prompt_sha256: String,
        /// The prompt text, unredacted: the one field of this variant that carries prompt content,
        /// where the P8 capture filter redacts it.
        prompt: String,
        cwd: String,
        payload_sha256: String,
        raw_payload: String,
    },
    ToolCall {
        dialect: HookDialect,
        session_id: String,
        event_name: String,
        phase: ToolPhase,
        tool_name: String,
        /// The action target the payload names (url, command or file path), never prompt text.
        target: String,
        /// Whether a non-prompt action argument populated `target`, distinguishing an MCP argument
        /// equal to `tool_name` from a `tool_name`-only fallback.
        has_action_arg: bool,
        command_line: String,
        /// The prompt text the payload carries besides the action, unredacted: the one field of
        /// this variant that holds prompt content, where the P8 capture filter redacts it.
        prompt: String,
        cwd: String,
        payload_sha256: String,
        raw_payload: String,
        action_class: ActionClass,
        /// Ordered search-tool glob/exclude rules (`"+"` include, `"-"` exclude), captured before
        /// `raw_payload` truncation.
        search_rules: Vec<String>,
        /// Whether any search hidden flag was enabled (ORed across keys), captured before
        /// `raw_payload` truncation.
        search_hidden: bool,
    },
    /// An event no tool list or phase prefix names. It keeps the tool fields the payload carries,
    /// so a deciding hook can still send it for a verdict; telemetry reports no tool call for it.
    Other {
        dialect: HookDialect,
        session_id: String,
        event_name: String,
        tool_name: String,
        /// The action target the payload names (url, command or file path), never prompt text.
        target: String,
        /// Whether a non-prompt action argument populated `target`, distinguishing an MCP argument
        /// equal to `tool_name` from a `tool_name`-only fallback.
        has_action_arg: bool,
        command_line: String,
        /// The prompt text the payload carries besides the action, unredacted: the one field of
        /// this variant that holds prompt content, where the P8 capture filter redacts it.
        prompt: String,
        cwd: String,
        payload_sha256: String,
        raw_payload: String,
        action_class: ActionClass,
        search_rules: Vec<String>,
        search_hidden: bool,
    },
}

impl HookObservation {
    /// What a decision is made on: the action target, else the prompt text, else the tool name.
    /// An MCP call keeps its `tool argument` form when no non-prompt action argument matched and
    /// the prompt text is used instead. `None` for session events, which are not decided.
    #[must_use]
    pub fn decision_target(&self) -> Option<String> {
        let (target, prompt, tool_name, mcp_needs_prompt) = match self {
            Self::PromptSubmitted {
                target,
                prompt,
                tool_name,
                ..
            } => (target, prompt, tool_name, false),
            Self::ToolCall {
                target,
                has_action_arg,
                prompt,
                tool_name,
                action_class,
                ..
            }
            | Self::Other {
                target,
                has_action_arg,
                prompt,
                tool_name,
                action_class,
                ..
            } => (
                target,
                prompt,
                tool_name,
                matches!(action_class, ActionClass::McpCall | ActionClass::McpConnect)
                    && !*has_action_arg,
            ),
            Self::SessionStarted { .. } | Self::SessionEnded { .. } => return None,
        };
        let blank = |text: &str| text.trim().is_empty();
        if mcp_needs_prompt && !blank(tool_name) && !blank(prompt) {
            return Some(if prompt == tool_name {
                tool_name.clone()
            } else {
                format!("{tool_name} {prompt}")
            });
        }
        [target, prompt, tool_name]
            .into_iter()
            .find(|text| !blank(text))
            .cloned()
    }

    /// What the deciding hook sends for this event: the decision target and its action class.
    /// Session events and events with no target are not decided (`GRDR-HOOK-0004`).
    ///
    /// # Errors
    /// `HookCodecError::MissingTarget` when the event is not decided.
    pub fn decided(&self) -> Result<(String, ActionClass), HookCodecError> {
        let target = self
            .decision_target()
            .filter(|target| !target.trim().is_empty())
            .ok_or(HookCodecError::MissingTarget)?;
        let action_class = match self {
            Self::ToolCall { action_class, .. } | Self::Other { action_class, .. } => *action_class,
            Self::PromptSubmitted { .. } => ActionClass::LlmRequest,
            Self::SessionStarted { .. } | Self::SessionEnded { .. } => {
                return Err(HookCodecError::MissingTarget);
            }
        };
        Ok((target, action_class))
    }

    #[must_use]
    pub const fn dialect(&self) -> HookDialect {
        match self {
            Self::SessionStarted { dialect, .. }
            | Self::SessionEnded { dialect, .. }
            | Self::PromptSubmitted { dialect, .. }
            | Self::ToolCall { dialect, .. }
            | Self::Other { dialect, .. } => *dialect,
        }
    }

    #[must_use]
    pub const fn dialect_id(&self) -> &'static str {
        self.dialect().id()
    }

    #[must_use]
    pub const fn agent_id(&self) -> &'static str {
        self.dialect().id()
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        match self {
            Self::SessionStarted { session_id, .. }
            | Self::SessionEnded { session_id, .. }
            | Self::PromptSubmitted { session_id, .. }
            | Self::ToolCall { session_id, .. }
            | Self::Other { session_id, .. } => session_id,
        }
    }

    #[must_use]
    pub fn event_name(&self) -> &str {
        match self {
            Self::SessionStarted { event_name, .. }
            | Self::SessionEnded { event_name, .. }
            | Self::PromptSubmitted { event_name, .. }
            | Self::ToolCall { event_name, .. }
            | Self::Other { event_name, .. } => event_name,
        }
    }

    #[must_use]
    pub fn cwd(&self) -> &str {
        match self {
            Self::SessionStarted { cwd, .. }
            | Self::SessionEnded { cwd, .. }
            | Self::PromptSubmitted { cwd, .. }
            | Self::ToolCall { cwd, .. }
            | Self::Other { cwd, .. } => cwd,
        }
    }

    #[must_use]
    pub fn payload_sha256(&self) -> &str {
        match self {
            Self::SessionStarted { payload_sha256, .. }
            | Self::SessionEnded { payload_sha256, .. }
            | Self::PromptSubmitted { payload_sha256, .. }
            | Self::ToolCall { payload_sha256, .. }
            | Self::Other { payload_sha256, .. } => payload_sha256,
        }
    }

    #[must_use]
    pub fn raw_payload(&self) -> &str {
        match self {
            Self::SessionStarted { raw_payload, .. }
            | Self::SessionEnded { raw_payload, .. }
            | Self::PromptSubmitted { raw_payload, .. }
            | Self::ToolCall { raw_payload, .. }
            | Self::Other { raw_payload, .. } => raw_payload,
        }
    }

    #[must_use]
    pub const fn observe_response(&self) -> NativeResponse {
        self.dialect().observe_response()
    }

    #[must_use]
    pub fn search_rules(&self) -> &[String] {
        match self {
            Self::ToolCall { search_rules, .. } | Self::Other { search_rules, .. } => search_rules,
            Self::SessionStarted { .. }
            | Self::SessionEnded { .. }
            | Self::PromptSubmitted { .. } => &[],
        }
    }

    #[must_use]
    pub const fn search_hidden(&self) -> bool {
        match self {
            Self::ToolCall { search_hidden, .. } | Self::Other { search_hidden, .. } => {
                *search_hidden
            }
            Self::SessionStarted { .. }
            | Self::SessionEnded { .. }
            | Self::PromptSubmitted { .. } => false,
        }
    }
}
