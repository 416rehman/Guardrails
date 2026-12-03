// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Hook format and action classification table, compiled from `packs/catalogue/hook-dialects.yaml`
//! by `build.rs` through the catalogue loader. There is no default format: a name or payload no
//! entry declares resolves to nothing.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseEnvelope {
    HookSpecificOutput,
    ContinuePermission,
    DecisionReason,
    PermissionDecision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialectSpec {
    pub id: &'static str,
    pub agent_id: &'static str,
    pub aliases: &'static [&'static str],
    pub session_keys: &'static [&'static str],
    pub event_hints: &'static [&'static str],
    pub tool_hints: &'static [&'static str],
    pub response_format: ResponseEnvelope,
    pub modify_field: &'static str,
    pub default_event: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionClassificationSpec {
    pub mcp_prefixes: &'static [&'static str],
    pub mcp_events: &'static [&'static str],
    pub prompt_events: &'static [&'static str],
    pub post_event_prefixes: &'static [&'static str],
    pub exec_exact: &'static [&'static str],
    pub exec_substrings: &'static [&'static str],
    pub exec_events: &'static [&'static str],
    pub delete_exact: &'static [&'static str],
    pub delete_substrings: &'static [&'static str],
    pub write_exact: &'static [&'static str],
    pub write_substrings: &'static [&'static str],
    pub write_events: &'static [&'static str],
    pub read_substrings: &'static [&'static str],
    pub read_events: &'static [&'static str],
    pub net_substrings: &'static [&'static str],
    pub mcp_substrings: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialectRegistry {
    pub classification: &'static ActionClassificationSpec,
    pub dialects: &'static [DialectSpec],
}

include!(concat!(env!("OUT_DIR"), "/hook_dialects.rs"));

static EMBEDDED_REGISTRY: DialectRegistry = DialectRegistry {
    classification: &CLASSIFICATION,
    dialects: DIALECTS,
};

impl DialectSpec {
    fn answers_to(&self, needle: &str) -> bool {
        self.id.eq_ignore_ascii_case(needle)
            || self.agent_id.eq_ignore_ascii_case(needle)
            || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(needle))
    }
}

impl DialectRegistry {
    #[must_use]
    pub fn embedded() -> &'static Self {
        &EMBEDDED_REGISTRY
    }

    #[must_use]
    pub fn resolve(&self, name: &str) -> Option<&'static DialectSpec> {
        let needle = name.trim();
        if needle.is_empty() {
            return None;
        }
        self.dialects.iter().find(|d| d.answers_to(needle))
    }

    #[must_use]
    pub fn infer(
        &self,
        event_name: &str,
        tool_name: &str,
        session_key_hint: &str,
    ) -> Option<&'static DialectSpec> {
        let by_event = || {
            self.dialects
                .iter()
                .find(|d| d.event_hints.contains(&event_name))
        };
        let by_tool = || {
            self.dialects
                .iter()
                .find(|d| d.tool_hints.contains(&tool_name))
        };
        let by_session_key = || {
            self.dialects
                .iter()
                .find(|d| d.session_keys.contains(&session_key_hint))
        };
        (!event_name.is_empty())
            .then(by_event)
            .flatten()
            .or_else(|| (!tool_name.is_empty()).then(by_tool).flatten())
            .or_else(|| {
                (!session_key_hint.is_empty())
                    .then(by_session_key)
                    .flatten()
            })
    }
}
