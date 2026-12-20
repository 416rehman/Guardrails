// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Hook format and action classification table, generated into `hook_dialects.generated.rs`
//! from the catalogue agent entries and `packs/catalogue/hook-classification.yaml` (the drift test
//! in `tests/table_drift_tests.rs` keeps it equal). There is no default format: a name or payload
//! no entry declares resolves to nothing.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseEnvelope {
    HookSpecificOutput,
    ContinuePermission,
    DecisionReason,
    PermissionDecision,
    CancelFlag,
}

/// How the agent learns that its action is blocked; the exit status or the reply alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSignal {
    ExitCode,
    Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeResponse {
    pub stdout: &'static str,
    pub exit_code: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialectSpec {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub session_keys: &'static [&'static str],
    pub events: &'static [&'static str],
    pub hook_events: &'static [&'static str],
    pub event_hints: &'static [&'static str],
    pub tool_hints: &'static [&'static str],
    pub response_format: ResponseEnvelope,
    pub block_signal: BlockSignal,
    pub observe_response: NativeResponse,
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
    McpServer,
    Session,
    Command,
    FilePath,
    Url,
    Cwd,
    Prompt,
    SearchGlob,
    SearchExclude,
    SearchHidden,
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
    pub session_start_events: &'static [&'static str],
    pub session_end_events: &'static [&'static str],
    pub post_event_prefixes: &'static [&'static str],
    pub exec_exact: &'static [&'static str],
    pub exec_substrings: &'static [&'static str],
    pub exec_events: &'static [&'static str],
    pub delete_exact: &'static [&'static str],
    pub delete_substrings: &'static [&'static str],
    pub write_exact: &'static [&'static str],
    pub write_substrings: &'static [&'static str],
    pub write_events: &'static [&'static str],
    pub read_exact: &'static [&'static str],
    pub read_substrings: &'static [&'static str],
    pub read_events: &'static [&'static str],
    pub net_substrings: &'static [&'static str],
    pub mcp_substrings: &'static [&'static str],
    pub spawn_exact: &'static [&'static str],
    pub skill_exact: &'static [&'static str],
    pub non_tool_events: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialectRegistry {
    pub classification: &'static ActionClassificationSpec,
    pub fields: &'static [FieldKeysSpec],
    pub dialects: &'static [DialectSpec],
    pub unformatted_supported_events: &'static [&'static str],
}

include!("hook_dialects.generated.rs");

static EMBEDDED_REGISTRY: DialectRegistry = DialectRegistry {
    classification: &CLASSIFICATION,
    fields: FIELD_KEYS,
    dialects: DIALECTS,
    unformatted_supported_events: UNFORMATTED_SUPPORTED_EVENTS,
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
    /// declares decides (tool hint, uncontested event hint, event with dialect session key, unique
    /// declared event among all hook-supported agents, or dialect session key when no event is
    /// present). A payload several supported agents could claim gets none, so it is refused rather
    /// than answered in another agent's format.
    #[must_use]
    pub fn infer(
        &self,
        event_name: &str,
        tool_name: &str,
        session_key_hint: &str,
    ) -> Option<&'static DialectSpec> {
        let sole = |pick: &dyn Fn(&DialectSpec) -> bool| {
            let mut found = self.dialects.iter().filter(|d| pick(d));
            let first = found.next()?;
            found.next().is_none().then_some(first)
        };
        let no_other_supported = |matched: &DialectSpec, ev: &str| {
            !self.unformatted_supported_events.contains(&ev)
                && !self
                    .dialects
                    .iter()
                    .any(|other| other.id != matched.id && other.events.contains(&ev))
        };
        if !tool_name.is_empty()
            && let Some(matched) = sole(&|d| d.tool_hints.contains(&tool_name))
        {
            return Some(matched);
        }
        let dialect_session_key = (!session_key_hint.is_empty()
            && self.is_dialect_session_key(session_key_hint))
        .then_some(session_key_hint);
        if !event_name.is_empty() {
            if let Some(matched) = sole(&|d| d.event_hints.contains(&event_name))
                .filter(|matched| no_other_supported(matched, event_name))
            {
                return Some(matched);
            }
            if let Some(key) = dialect_session_key
                && let Some(matched) =
                    sole(&|d| d.events.contains(&event_name) && d.session_keys.contains(&key))
            {
                return Some(matched);
            }
            return sole(&|d| d.events.contains(&event_name))
                .filter(|matched| no_other_supported(matched, event_name));
        }
        if let Some(key) = dialect_session_key {
            return sole(&|d| d.session_keys.contains(&key));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_respects_unique_events_and_unformatted_supported_agents() {
        let reg = DialectRegistry::embedded();
        static EMPTY_LIST: &[&str] = &[];
        static CLINE_EVENTS: &[&str] = &["PreToolUse", "TaskStart"];
        static SHARED_HINT: &[&str] = &["UniqueHint"];
        static UNFORMATTED_EVENTS: &[&str] = &["UniqueHint", "UnformattedSharedEvent"];
        static TEST_DIALECTS: &[DialectSpec] = &[
            DialectSpec {
                id: "cline",
                aliases: EMPTY_LIST,
                session_keys: EMPTY_LIST,
                events: CLINE_EVENTS,
                hook_events: &["PreToolUse"],
                event_hints: EMPTY_LIST,
                tool_hints: EMPTY_LIST,
                response_format: ResponseEnvelope::DecisionReason,
                block_signal: BlockSignal::ExitCode,
                observe_response: NativeResponse {
                    stdout: "",
                    exit_code: 0,
                },
                modify_field: "",
                default_event: "PreToolUse",
            },
            DialectSpec {
                id: "acme",
                aliases: EMPTY_LIST,
                session_keys: EMPTY_LIST,
                events: &["PreToolUse", "UnformattedSharedEvent"],
                hook_events: &["PreToolUse"],
                event_hints: SHARED_HINT,
                tool_hints: EMPTY_LIST,
                response_format: ResponseEnvelope::DecisionReason,
                block_signal: BlockSignal::ExitCode,
                observe_response: NativeResponse {
                    stdout: "",
                    exit_code: 0,
                },
                modify_field: "",
                default_event: "PreToolUse",
            },
        ];
        let reg = DialectRegistry {
            classification: reg.classification,
            fields: reg.fields,
            dialects: TEST_DIALECTS,
            unformatted_supported_events: UNFORMATTED_EVENTS,
        };
        assert_eq!(reg.infer("TaskStart", "", "").map(|d| d.id), Some("cline"));
        assert!(reg.infer("UniqueHint", "", "").is_none());
        assert!(reg.infer("UnformattedSharedEvent", "", "").is_none());
        assert!(reg.infer("PreToolUse", "", "").is_none());
    }
}
