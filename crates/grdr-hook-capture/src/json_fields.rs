// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Hook payload fields: which keys name the same fact (`fields` in
//! `packs/catalogue/hook-classification.yaml`), and the per-object and cross-scope checks that
//! refuse repeated keys or two keys for one fact. Inside an MCP tool's own arguments every
//! distinct value is preserved instead.

use std::collections::HashSet;

use crate::dialect_pack::DialectRegistry;
pub(crate) use crate::dialect_pack::FieldSlot;
use crate::json_scan::HookCodecError;

/// Where in the payload a key sits: root, direct `tool_input`, nested `parameters`, or ignored.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtractScope {
    Root,
    ToolInput,
    ToolParams,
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
    root_tool: Option<String>,
    input_tool: Option<String>,
    params_tool: Option<String>,
    direct_tool_conflict: bool,
    params_tool_conflict: bool,
    root: RootValues,
    input: ScopeValues,
    params: ScopeValues,
    /// A fact named twice in one input scope or across `tool_input` and nested `parameters`.
    pub(crate) input_conflict: Option<FieldSlot>,
}

#[derive(Default)]
struct RootValues {
    mcp_server: String,
    command: String,
    file_path: String,
    url: String,
    cwd: String,
    prompt: String,
}

pub(crate) const MAX_SEARCH_RULES: usize = 64;
pub(crate) const MAX_SEARCH_RULE_BYTES: usize = 1024;

/// Every non-blank value and present slot inside one input scope (`tool_input` or `parameters`).
#[derive(Default)]
struct ScopeValues {
    slots_seen: Vec<FieldSlot>,
    mcp_server: Vec<String>,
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
            Self::McpServer => "MCP server",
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
    /// Records `key` and returns the fact it names in `scope`. Repeated keys are refused
    /// everywhere; alias conflicts are refused at the root and recorded inside tool input scopes,
    /// where the caller decides once it knows whether the tool is MCP.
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
                match scope {
                    ExtractScope::Root | ExtractScope::Ignored => {
                        return Err(HookCodecError::AmbiguousPayload {
                            detail: format!("two keys give the {}", slot.label()),
                        });
                    }
                    ExtractScope::ToolInput => {
                        if slot == FieldSlot::Tool {
                            fields.direct_tool_conflict = true;
                        } else {
                            fields.input_conflict.get_or_insert(slot);
                        }
                    }
                    ExtractScope::ToolParams => {
                        if slot == FieldSlot::Tool {
                            fields.params_tool_conflict = true;
                        } else {
                            fields.input_conflict.get_or_insert(slot);
                        }
                    }
                }
            }
            self.slots.push(slot);
            if scope == ExtractScope::ToolInput
                && slot != FieldSlot::Tool
                && slot != FieldSlot::ToolInput
            {
                fields.record_scope_slot(ExtractScope::ToolInput, slot);
            } else if scope == ExtractScope::ToolParams
                && slot != FieldSlot::Tool
                && slot != FieldSlot::ToolInput
            {
                fields.record_scope_slot(ExtractScope::ToolParams, slot);
            }
        }
        Ok(slot)
    }
}

impl ExtractedFields {
    fn record_scope_slot(&mut self, scope: ExtractScope, slot: FieldSlot) {
        let (ours, other) = match scope {
            ExtractScope::ToolInput => (&mut self.input.slots_seen, &self.params.slots_seen),
            ExtractScope::ToolParams => (&mut self.params.slots_seen, &self.input.slots_seen),
            ExtractScope::Root | ExtractScope::Ignored => return,
        };
        if !ours.contains(&slot) {
            ours.push(slot);
        }
        if other.contains(&slot) {
            self.input_conflict.get_or_insert(slot);
        }
    }

    pub(crate) fn assign(&mut self, scope: ExtractScope, key: &str, val: String) {
        let Some(slot) = field_slot(scope, key) else {
            return;
        };
        match scope {
            ExtractScope::ToolInput | ExtractScope::ToolParams => {
                if slot == FieldSlot::Tool {
                    self.assign_input_tool(scope, val);
                    return;
                }
                let bag = if scope == ExtractScope::ToolInput {
                    &mut self.input
                } else {
                    &mut self.params
                };
                match slot {
                    FieldSlot::SearchGlob | FieldSlot::SearchExclude => {
                        if !val.trim().is_empty() {
                            let prefix = if slot == FieldSlot::SearchExclude {
                                '-'
                            } else {
                                '+'
                            };
                            bag.push_search_rule(prefix, &val);
                        }
                        return;
                    }
                    FieldSlot::SearchHidden => {
                        self.record_search_hidden(val.eq_ignore_ascii_case("true"));
                        return;
                    }
                    _ => {}
                }
                if let Some(values) = bag.values_mut(slot)
                    && !val.trim().is_empty()
                {
                    values.push(val);
                }
            }
            ExtractScope::Root => self.assign_root(slot, key, val),
            ExtractScope::Ignored => {}
        }
    }

    fn assign_root(&mut self, slot: FieldSlot, key: &str, val: String) {
        if val.trim().is_empty() {
            return;
        }
        match slot {
            FieldSlot::ToolInput => {}
            FieldSlot::Session => {
                if DialectRegistry::embedded().is_dialect_session_key(key) {
                    key.clone_into(&mut self.session_key_hint);
                }
                self.session_id = val;
            }
            FieldSlot::Event => self.event_name = val,
            FieldSlot::FallbackEvent => self.fallback_event = val,
            FieldSlot::Tool => self.root_tool = Some(val),
            FieldSlot::McpServer => self.root.mcp_server = val,
            FieldSlot::Command => self.root.command = val,
            FieldSlot::FilePath => self.root.file_path = val,
            FieldSlot::Url => self.root.url = val,
            FieldSlot::Cwd => self.root.cwd = val,
            FieldSlot::Prompt => self.root.prompt = val,
            FieldSlot::SearchGlob | FieldSlot::SearchExclude | FieldSlot::SearchHidden => {}
        }
    }

    fn assign_input_tool(&mut self, scope: ExtractScope, val: String) {
        if val.trim().is_empty() {
            return;
        }
        let (target, conflict) = if scope == ExtractScope::ToolInput {
            (&mut self.input_tool, &mut self.direct_tool_conflict)
        } else {
            (&mut self.params_tool, &mut self.params_tool_conflict)
        };
        match target {
            None => *target = Some(val),
            Some(prev) if *prev != val => *conflict = true,
            Some(_) => {}
        }
    }

    /// Root wins, then direct `tool_input`, then nested `parameters`, independent of JSON order.
    pub(crate) fn resolved_tool(&self) -> &str {
        self.root_tool
            .as_deref()
            .or(self.input_tool.as_deref())
            .or(self.params_tool.as_deref())
            .unwrap_or("")
    }

    /// Two direct `tool_input` keys conflicted, or `parameters` gave two tool keys with no outer tool.
    pub(crate) fn direct_tool_conflict(&self) -> bool {
        self.root_tool.is_none()
            && (self.direct_tool_conflict
                || (self.input_tool.is_none() && self.params_tool_conflict))
    }

    /// Cross-scope or nested `parameters` tool conflict, only refused for non-MCP calls.
    pub(crate) fn nested_tool_conflict(&self) -> bool {
        if self.root_tool.is_some() {
            return false;
        }
        self.params_tool_conflict
            || matches!(
                (self.input_tool.as_deref(), self.params_tool.as_deref()),
                (Some(outer), Some(inner)) if outer != inner
            )
    }

    /// The explicit hook event name, or the generic `event` key when the payload has no other.
    pub(crate) fn resolved_event(&self) -> &str {
        if self.event_name.trim().is_empty() {
            &self.fallback_event
        } else {
            &self.event_name
        }
    }

    /// First non-blank value: direct `tool_input`, then nested `parameters`, then payload root.
    pub(crate) fn value(&self, slot: FieldSlot) -> &str {
        self.input
            .values(slot)
            .and_then(|values| values.first())
            .or_else(|| self.params.values(slot).and_then(|values| values.first()))
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| self.root.value(slot))
    }

    /// Every distinct non-blank value across `tool_input` and `parameters`, or the root value.
    pub(crate) fn all_values(&self, slot: FieldSlot) -> String {
        let mut out: Vec<&str> = Vec::new();
        for bag in [&self.input, &self.params] {
            if let Some(values) = bag.values(slot) {
                for val in values {
                    if !val.trim().is_empty() && !out.contains(&val.as_str()) {
                        out.push(val.as_str());
                    }
                }
            }
        }
        if out.is_empty() {
            self.root.value(slot).to_owned()
        } else {
            out.join(" ")
        }
    }

    pub(crate) fn record_search_hidden(&mut self, value: bool) {
        self.input.search_hidden |= value;
    }

    fn search_overflow(&self) -> bool {
        self.input.search_overflow
            || self.params.search_overflow
            || self
                .input
                .search_rules
                .len()
                .saturating_add(self.params.search_rules.len())
                > MAX_SEARCH_RULES
    }

    pub(crate) fn search_rules(&self) -> Vec<String> {
        if self.search_overflow() {
            return Vec::new();
        }
        let mut merged = self.input.search_rules.clone();
        merged.extend(self.params.search_rules.iter().cloned());
        merged
    }

    pub(crate) fn search_hidden(&self) -> bool {
        self.input.search_hidden || self.params.search_hidden || self.search_overflow()
    }
}

impl RootValues {
    fn value(&self, slot: FieldSlot) -> &str {
        match slot {
            FieldSlot::McpServer => &self.mcp_server,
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

impl ScopeValues {
    fn push_search_rule(&mut self, prefix: char, pattern: &str) {
        if self.search_overflow
            || self.search_rules.len() >= MAX_SEARCH_RULES
            || pattern.len().saturating_add(1) > MAX_SEARCH_RULE_BYTES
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
            FieldSlot::McpServer => Some(&self.mcp_server),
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
            FieldSlot::McpServer => Some(&mut self.mcp_server),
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
        ExtractScope::ToolInput | ExtractScope::ToolParams => registry.field_slot(true, key),
        ExtractScope::Ignored => None,
    }
}
