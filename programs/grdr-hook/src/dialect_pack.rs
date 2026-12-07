// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Hook format and action classification table, compiled by `build.rs` from the catalogue agent
//! entries and `packs/catalogue/hook-classification.yaml`. There is no default format: a name or
//! payload no entry declares resolves to nothing.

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
    pub aliases: &'static [&'static str],
    pub session_keys: &'static [&'static str],
    pub events: &'static [&'static str],
    pub event_hints: &'static [&'static str],
    pub tool_hints: &'static [&'static str],
    pub response_format: ResponseEnvelope,
    pub modify_field: &'static str,
    pub default_event: &'static str,
}

/// One fact a hook payload carries; every key the table declares for it fills the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldSlot {
    ToolInput,
    Event,
    FallbackEvent,
    Tool,
    Session,
    Command,
    FilePath,
    Url,
    Cwd,
    Prompt,
}

/// The keys that name one fact at the payload root and inside the tool's input object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldKeysSpec {
    pub slot: FieldSlot,
    pub root: &'static [&'static str],
    pub tool_input: &'static [&'static str],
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
    pub fields: &'static [FieldKeysSpec],
    pub dialects: &'static [DialectSpec],
}

include!(concat!(env!("OUT_DIR"), "/hook_dialects.rs"));

static EMBEDDED_REGISTRY: DialectRegistry = DialectRegistry {
    classification: &CLASSIFICATION,
    fields: FIELD_KEYS,
    dialects: DIALECTS,
};

impl DialectSpec {
    fn answers_to(&self, needle: &str) -> bool {
        self.id.eq_ignore_ascii_case(needle)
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

    /// The fact `key` names at the payload root, or inside the tool's input object. Every
    /// dialect's session keys name the session at the root.
    #[must_use]
    pub fn field_slot(&self, in_tool_input: bool, key: &str) -> Option<FieldSlot> {
        let declared = self.fields.iter().find(|spec| {
            let keys = if in_tool_input {
                spec.tool_input
            } else {
                spec.root
            };
            keys.contains(&key)
        });
        declared.map(|spec| spec.slot).or_else(|| {
            (!in_tool_input && self.dialects.iter().any(|d| d.session_keys.contains(&key)))
                .then_some(FieldSlot::Session)
        })
    }

    /// Whether `key` is a session key only some dialects use, which hints at the dialect.
    #[must_use]
    pub fn is_dialect_session_key(&self, key: &str) -> bool {
        let generic = self
            .fields
            .iter()
            .any(|spec| spec.slot == FieldSlot::Session && spec.root.contains(&key));
        !generic && self.dialects.iter().any(|d| d.session_keys.contains(&key))
    }

    /// The format a payload sent without `--agent` is in: the most specific hint only one format
    /// declares decides (tool name, then event name, then a session key only some agents use).
    /// A payload several formats could claim gets none, so it is refused rather than answered in
    /// another agent's format.
    #[must_use]
    pub fn infer(
        &self,
        event_name: &str,
        tool_name: &str,
        session_key_hint: &str,
    ) -> Option<&'static DialectSpec> {
        let sole = |hint: &str, pick: fn(&DialectSpec) -> &'static [&'static str]| {
            if hint.is_empty() {
                return None;
            }
            let mut found = self.dialects.iter().filter(|d| pick(d).contains(&hint));
            let first = found.next()?;
            found.next().is_none().then_some(first)
        };
        sole(tool_name, |d| d.tool_hints)
            .or_else(|| sole(event_name, |d| d.event_hints))
            .or_else(|| {
                if session_key_hint.is_empty() {
                    return None;
                }
                let mut found = self.dialects.iter().filter(|d| {
                    d.session_keys.contains(&session_key_hint)
                        && (event_name.is_empty() || d.events.contains(&event_name))
                });
                let first = found.next()?;
                found.next().is_none().then_some(first)
            })
    }
}
