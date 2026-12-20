// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Hook payload fields: which keys name the same fact (`fields` in
//! `packs/catalogue/hook-classification.yaml`), and the per-object check that refuses a repeated key or
//! two keys for one fact, so no payload can say two things at once. Inside the tool's input the
//! argument names belong to the tool, so a second key for one fact is kept as another candidate;
//! only a tool the shim reads for itself (not an MCP tool) is refused for it.

use std::collections::HashSet;

use crate::dialect_pack::DialectRegistry;
pub(crate) use crate::dialect_pack::FieldSlot;
use crate::json_scan::HookCodecError;

/// Where in the payload a key sits: the root object, the tool's input object, or anywhere else.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtractScope {
    Root,
    ToolInput,
    Ignored,
}

/// The keys one JSON object has used so far.
#[derive(Default)]
pub(crate) struct ObjectKeys {
    names: HashSet<String>,
    slots: Vec<FieldSlot>,
}

#[derive(Default)]
pub(crate) struct ExtractedFields {
    pub(crate) session_id: String,
    pub(crate) session_key_hint: String,
    pub(crate) event_name: String,
    pub(crate) fallback_event: String,
    pub(crate) tool_name: String,
    root: RootValues,
    input: InputValues,
    /// A fact the tool's input names under two keys.
    pub(crate) input_conflict: Option<FieldSlot>,
}

#[derive(Default)]
struct RootValues {
    command: String,
    file_path: String,
    url: String,
    cwd: String,
    prompt: String,
}

pub(crate) const MAX_SEARCH_RULES: usize = 64;
pub(crate) const MAX_SEARCH_RULE_BYTES: usize = 1024;

/// Every non-blank value the tool's input gives for each fact, in payload order.
#[derive(Default)]
struct InputValues {
    command: Vec<String>,
    file_path: Vec<String>,
    url: Vec<String>,
    cwd: Vec<String>,
    prompt: Vec<String>,
    search_rules: Vec<String>,
    search_hidden: bool,
    search_overflow: bool,
}

impl FieldSlot {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::ToolInput => "tool input",
            Self::Event => "event name",
            Self::FallbackEvent => "event",
            Self::Tool => "tool name",
            Self::Session => "session",
            Self::Command => "command",
            Self::FilePath => "file path",
            Self::Url => "url",
            Self::Cwd => "working directory",
            Self::Prompt => "prompt",
            Self::SearchGlob => "search glob",
            Self::SearchExclude => "search exclude",
            Self::SearchHidden => "search hidden",
        }
    }

    pub(crate) const fn is_repeatable(self) -> bool {
        matches!(
            self,
            Self::SearchGlob | Self::SearchExclude | Self::SearchHidden
        )
    }
}

impl ObjectKeys {
    /// Records `key` and returns the fact it names in `scope`. A repeated key is refused
    /// everywhere; a second key for one fact is refused at the root and reported inside the tool's
    /// input, where the caller decides once it knows the tool.
    pub(crate) fn admit(
        &mut self,
        scope: ExtractScope,
        key: &str,
        fields: &mut ExtractedFields,
    ) -> Result<Option<FieldSlot>, HookCodecError> {
        if !self.names.insert(key.to_owned()) {
            return Err(HookCodecError::AmbiguousPayload {
                detail: "a key appears twice in one JSON object".to_owned(),
            });
        }
        let slot = field_slot(scope, key);
        if let Some(slot) = slot {
            if !slot.is_repeatable() && self.slots.contains(&slot) {
                if scope != ExtractScope::ToolInput {
                    return Err(HookCodecError::AmbiguousPayload {
                        detail: format!("two keys give the {}", slot.label()),
                    });
                }
                fields.input_conflict.get_or_insert(slot);
            }
            self.slots.push(slot);
        }
        Ok(slot)
    }
}

impl ExtractedFields {
    pub(crate) fn assign(&mut self, scope: ExtractScope, key: &str, val: String) {
        let Some(slot) = field_slot(scope, key) else {
            return;
        };
        if scope == ExtractScope::ToolInput {
            match slot {
                FieldSlot::SearchGlob | FieldSlot::SearchExclude => {
                    if !val.trim().is_empty() {
                        let prefix = if slot == FieldSlot::SearchExclude {
                            '-'
                        } else {
                            '+'
                        };
                        self.input.push_search_rule(prefix, &val);
                    }
                    return;
                }
                FieldSlot::SearchHidden => {
                    self.record_search_hidden(val.eq_ignore_ascii_case("true"));
                    return;
                }
                _ => {}
            }
            if let Some(values) = self.input.values_mut(slot)
                && !val.trim().is_empty()
            {
                values.push(val);
            }
            return;
        }
        let target = match slot {
            FieldSlot::ToolInput => return,
            FieldSlot::Session => {
                if DialectRegistry::embedded().is_dialect_session_key(key) {
                    key.clone_into(&mut self.session_key_hint);
                }
                &mut self.session_id
            }
            FieldSlot::Event => &mut self.event_name,
            FieldSlot::FallbackEvent => &mut self.fallback_event,
            FieldSlot::Tool => &mut self.tool_name,
            FieldSlot::Command => &mut self.root.command,
            FieldSlot::FilePath => &mut self.root.file_path,
            FieldSlot::Url => &mut self.root.url,
            FieldSlot::Cwd => &mut self.root.cwd,
            FieldSlot::Prompt => &mut self.root.prompt,
            FieldSlot::SearchGlob | FieldSlot::SearchExclude | FieldSlot::SearchHidden => return,
        };
        if !val.trim().is_empty() {
            *target = val;
        }
    }

    /// The explicit hook event name, or the generic `event` key when the payload has no other.
    pub(crate) fn resolved_event(&self) -> &str {
        if self.event_name.trim().is_empty() {
            &self.fallback_event
        } else {
            &self.event_name
        }
    }

    /// The fact's value: the tool's input first, then the payload root.
    pub(crate) fn value(&self, slot: FieldSlot) -> &str {
        self.input
            .values(slot)
            .and_then(|values| values.first())
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| self.root.value(slot))
    }

    /// Every value the tool's input gives for the fact, space-joined, or the root value.
    pub(crate) fn all_values(&self, slot: FieldSlot) -> String {
        match self.input.values(slot) {
            Some(values) if !values.is_empty() => values.join(" "),
            _ => self.root.value(slot).to_owned(),
        }
    }

    pub(crate) fn record_search_hidden(&mut self, value: bool) {
        self.input.search_hidden |= value;
    }

    pub(crate) fn search_rules(&self) -> Vec<String> {
        if self.input.search_overflow {
            Vec::new()
        } else {
            self.input.search_rules.clone()
        }
    }

    pub(crate) const fn search_hidden(&self) -> bool {
        self.input.search_hidden || self.input.search_overflow
    }
}

impl RootValues {
    fn value(&self, slot: FieldSlot) -> &str {
        match slot {
            FieldSlot::Command => &self.command,
            FieldSlot::FilePath => &self.file_path,
            FieldSlot::Url => &self.url,
            FieldSlot::Cwd => &self.cwd,
            FieldSlot::Prompt => &self.prompt,
            FieldSlot::ToolInput
            | FieldSlot::Event
            | FieldSlot::FallbackEvent
            | FieldSlot::Tool
            | FieldSlot::Session
            | FieldSlot::SearchGlob
            | FieldSlot::SearchExclude
            | FieldSlot::SearchHidden => "",
        }
    }
}

impl InputValues {
    fn push_search_rule(&mut self, prefix: char, pattern: &str) {
        if self.search_overflow
            || self.search_rules.len() >= MAX_SEARCH_RULES
            || pattern.len() > MAX_SEARCH_RULE_BYTES
        {
            self.search_overflow = true;
            self.search_rules.clear();
            return;
        }
        let mut entry = String::with_capacity(pattern.len().saturating_add(1));
        entry.push(prefix);
        entry.push_str(pattern);
        self.search_rules.push(entry);
    }

    fn values(&self, slot: FieldSlot) -> Option<&Vec<String>> {
        match slot {
            FieldSlot::Command => Some(&self.command),
            FieldSlot::FilePath => Some(&self.file_path),
            FieldSlot::Url => Some(&self.url),
            FieldSlot::Cwd => Some(&self.cwd),
            FieldSlot::Prompt => Some(&self.prompt),
            FieldSlot::SearchGlob
            | FieldSlot::SearchExclude
            | FieldSlot::SearchHidden
            | FieldSlot::ToolInput
            | FieldSlot::Event
            | FieldSlot::FallbackEvent
            | FieldSlot::Tool
            | FieldSlot::Session => None,
        }
    }

    fn values_mut(&mut self, slot: FieldSlot) -> Option<&mut Vec<String>> {
        match slot {
            FieldSlot::Command => Some(&mut self.command),
            FieldSlot::FilePath => Some(&mut self.file_path),
            FieldSlot::Url => Some(&mut self.url),
            FieldSlot::Cwd => Some(&mut self.cwd),
            FieldSlot::Prompt => Some(&mut self.prompt),
            FieldSlot::SearchGlob
            | FieldSlot::SearchExclude
            | FieldSlot::SearchHidden
            | FieldSlot::ToolInput
            | FieldSlot::Event
            | FieldSlot::FallbackEvent
            | FieldSlot::Tool
            | FieldSlot::Session => None,
        }
    }
}

pub(crate) fn field_slot(scope: ExtractScope, key: &str) -> Option<FieldSlot> {
    let registry = DialectRegistry::embedded();
    match scope {
        ExtractScope::Root => registry.field_slot(false, key),
        ExtractScope::ToolInput => registry.field_slot(true, key),
        ExtractScope::Ignored => None,
    }
}
