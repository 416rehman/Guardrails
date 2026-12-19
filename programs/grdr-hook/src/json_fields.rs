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

/// Where `tool_name` came from. A name at the payload root wins; for agents that send none, the
/// name inside the tool's input is used, and two different names there cannot be told apart.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ToolSource {
    #[default]
    Unset,
    Root,
    Input,
    Conflicting,
}

#[derive(Default)]
pub(crate) struct ExtractedFields {
    pub(crate) session_id: String,
    pub(crate) session_key_hint: String,
    pub(crate) event_name: String,
    pub(crate) fallback_event: String,
    pub(crate) tool_name: String,
    pub(crate) mcp_server: String,
    tool_source: ToolSource,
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

/// Every non-blank value the tool's input gives for each fact, in payload order.
#[derive(Default)]
struct InputValues {
    command: Vec<String>,
    file_path: Vec<String>,
    url: Vec<String>,
    cwd: Vec<String>,
    prompt: Vec<String>,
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
        }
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
            if self.slots.contains(&slot) {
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
            if matches!(slot, FieldSlot::Tool | FieldSlot::McpServer) {
                self.assign_input_name(slot, val);
                return;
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
            FieldSlot::Tool => {
                self.tool_source = ToolSource::Root;
                &mut self.tool_name
            }
            FieldSlot::McpServer => &mut self.mcp_server,
            FieldSlot::Command => &mut self.root.command,
            FieldSlot::FilePath => &mut self.root.file_path,
            FieldSlot::Url => &mut self.root.url,
            FieldSlot::Cwd => &mut self.root.cwd,
            FieldSlot::Prompt => &mut self.root.prompt,
        };
        if !val.trim().is_empty() {
            *target = val;
        }
    }

    fn assign_input_name(&mut self, slot: FieldSlot, val: String) {
        if val.trim().is_empty() {
            return;
        }
        if slot == FieldSlot::McpServer {
            if self.mcp_server.is_empty() {
                self.mcp_server = val;
            }
        } else if self.tool_name.is_empty() {
            self.tool_name = val;
            self.tool_source = ToolSource::Input;
        } else if self.tool_source == ToolSource::Input && self.tool_name != val {
            self.tool_source = ToolSource::Conflicting;
        }
    }

    pub(crate) fn tool_conflicts(&self) -> bool {
        self.tool_source == ToolSource::Conflicting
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
            | FieldSlot::McpServer
            | FieldSlot::Session => "",
        }
    }
}

impl InputValues {
    fn values(&self, slot: FieldSlot) -> Option<&Vec<String>> {
        match slot {
            FieldSlot::Command => Some(&self.command),
            FieldSlot::FilePath => Some(&self.file_path),
            FieldSlot::Url => Some(&self.url),
            FieldSlot::Cwd => Some(&self.cwd),
            FieldSlot::Prompt => Some(&self.prompt),
            FieldSlot::ToolInput
            | FieldSlot::Event
            | FieldSlot::FallbackEvent
            | FieldSlot::Tool
            | FieldSlot::McpServer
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
            FieldSlot::ToolInput
            | FieldSlot::Event
            | FieldSlot::FallbackEvent
            | FieldSlot::Tool
            | FieldSlot::McpServer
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
