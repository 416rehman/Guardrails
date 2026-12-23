// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Data-driven hook dialect selection, phase classification, `ActionClass` mapping, and native
//! "no opinion" response lookup compiled from `packs/catalogue/`.

use grdr_model::ActionClass;

use crate::dialect_pack::{
    AUTO_AGENT, BlockSignal, DialectRegistry, DialectSpec, NativeResponse, ResponseEnvelope,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolPhase {
    Pre,
    Post,
}

#[derive(Clone, Copy, Debug)]
pub struct HookDialect(&'static DialectSpec);

/// The hook format an `--agent` argument selects; `Unknown` never maps to another format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentSelection {
    Auto,
    Known(HookDialect),
    Unknown,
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
    pub const fn id(self) -> &'static str {
        self.0.id
    }

    #[must_use]
    pub const fn default_event(self) -> &'static str {
        self.0.default_event
    }

    #[must_use]
    pub const fn modify_field(self) -> &'static str {
        self.0.modify_field
    }

    #[must_use]
    pub const fn response_format(self) -> ResponseEnvelope {
        self.0.response_format
    }

    #[must_use]
    pub const fn block_signal(self) -> BlockSignal {
        self.0.block_signal
    }

    #[must_use]
    pub const fn observe_response(self) -> NativeResponse {
        self.0.observe_response
    }

    #[must_use]
    pub const fn events(self) -> &'static [&'static str] {
        self.0.events
    }

    #[must_use]
    pub const fn hook_events(self) -> &'static [&'static str] {
        self.0.hook_events
    }
}

/// Returns the agent's native "no opinion" answer (`stdout` body and exit code).
#[must_use]
pub const fn observe_response(dialect: HookDialect) -> NativeResponse {
    dialect.observe_response()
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

/// Whether the catalogue lists `tool_name` as a search or list tool.
#[must_use]
pub fn is_search_tool(tool_name: &str) -> bool {
    let rules = DialectRegistry::embedded().classification;
    let lower = tool_name.trim().to_ascii_lowercase();
    !lower.is_empty() && rules.read_exact.iter().any(|k| *k == lower)
}

#[must_use]
pub fn is_skill_tool(tool_name: &str) -> bool {
    let rules = DialectRegistry::embedded().classification;
    let lower = tool_name.trim().to_ascii_lowercase();
    rules.skill_exact.iter().any(|k| *k == lower)
}

#[must_use]
pub fn classify_action(tool_name: &str, event_name: &str, url: &str) -> ActionClass {
    let rules = DialectRegistry::embedded().classification;
    let lower = tool_name.to_ascii_lowercase();
    if rules.mcp_prefixes.iter().any(|p| lower.starts_with(*p))
        || rules.mcp_events.contains(&event_name)
    {
        ActionClass::McpCall
    } else if rules.prompt_events.contains(&event_name) {
        ActionClass::LlmRequest
    } else if rules.exec_exact.iter().any(|k| *k == lower)
        || rules.exec_substrings.iter().any(|s| lower.contains(*s))
        || rules.exec_events.contains(&event_name)
    {
        ActionClass::Exec
    } else if rules.delete_exact.iter().any(|k| *k == lower)
        || rules.delete_substrings.iter().any(|s| lower.contains(*s))
    {
        ActionClass::FileDelete
    } else if rules.write_exact.iter().any(|k| *k == lower)
        || rules.write_substrings.iter().any(|s| lower.contains(*s))
        || rules.write_events.contains(&event_name)
    {
        ActionClass::FileWrite
    } else if rules.spawn_exact.iter().any(|k| *k == lower)
        || rules.skill_exact.iter().any(|k| *k == lower)
    {
        ActionClass::AgentSpawn
    } else if rules.read_exact.iter().any(|k| *k == lower)
        || rules.read_substrings.iter().any(|s| lower.contains(*s))
        || rules.read_events.contains(&event_name)
    {
        ActionClass::FileRead
    } else if !url.is_empty() || rules.net_substrings.iter().any(|s| lower.contains(*s)) {
        ActionClass::NetRequest
    } else if rules.mcp_substrings.iter().any(|s| lower.contains(*s)) {
        ActionClass::McpCall
    } else {
        ActionClass::Exec
    }
}

#[must_use]
pub fn classify_tool_phase(event_name: &str) -> ToolPhase {
    let rules = DialectRegistry::embedded().classification;
    if rules
        .post_event_prefixes
        .iter()
        .any(|p| event_name.starts_with(*p))
    {
        ToolPhase::Post
    } else {
        ToolPhase::Pre
    }
}
