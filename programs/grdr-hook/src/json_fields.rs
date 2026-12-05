// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Hook payload field slots: which keys name the same fact, and the per-object check that
//! refuses a repeated key or two aliases of one fact, so no payload can say two things at once.

use std::collections::HashSet;

use crate::dialect_pack::DialectRegistry;
use crate::json_scan::HookCodecError;

/// Where in the payload a key sits: the root object, the tool's input object, or anywhere else.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtractScope {
    Root,
    ToolInput,
    Ignored,
}

/// One fact a hook payload carries; every alias of a fact fills the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FieldSlot {
    ToolInput,
    Event,
    FallbackEvent,
    Tool,
    Command,
    FilePath,
    Url,
    Cwd,
    Prompt,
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
    pub(crate) root_command: String,
    pub(crate) input_command: String,
    pub(crate) root_file_path: String,
    pub(crate) input_file_path: String,
    pub(crate) root_url: String,
    pub(crate) input_url: String,
    pub(crate) root_cwd: String,
    pub(crate) input_cwd: String,
    pub(crate) root_prompt: String,
    pub(crate) input_prompt: String,
}

impl FieldSlot {
    const fn label(self) -> &'static str {
        match self {
            Self::ToolInput => "tool input",
            Self::Event => "event name",
            Self::FallbackEvent => "event",
            Self::Tool => "tool name",
            Self::Command => "command",
            Self::FilePath => "file path",
            Self::Url => "url",
            Self::Cwd => "working directory",
            Self::Prompt => "prompt",
        }
    }
}

impl ObjectKeys {
    /// Records `key` and returns the fact it names in `scope`, refusing a repeat or an alias clash.
    pub(crate) fn admit(
        &mut self,
        scope: ExtractScope,
        key: &str,
    ) -> Result<Option<FieldSlot>, HookCodecError> {
        if !self.names.insert(key.to_owned()) {
            return Err(HookCodecError::AmbiguousPayload {
                detail: "a key appears twice in one JSON object".to_owned(),
            });
        }
        let slot = field_slot(scope, key);
        if let Some(slot) = slot {
            if self.slots.contains(&slot) {
                return Err(HookCodecError::AmbiguousPayload {
                    detail: format!("two keys give the {}", slot.label()),
                });
            }
            self.slots.push(slot);
        }
        Ok(slot)
    }
}

impl ExtractedFields {
    pub(crate) fn assign(&mut self, scope: ExtractScope, key: &str, val: String) {
        if scope == ExtractScope::Root && is_session_key(key) {
            if self.session_key_hint.is_empty() && key != "session_id" && key != "sessionId" {
                self.session_key_hint = key.to_owned();
            }
            set_non_blank(&mut self.session_id, val);
            return;
        }
        let Some(slot) = field_slot(scope, key) else {
            return;
        };
        let input = scope == ExtractScope::ToolInput;
        let target = match slot {
            FieldSlot::ToolInput => return,
            FieldSlot::Event => &mut self.event_name,
            FieldSlot::FallbackEvent => &mut self.fallback_event,
            FieldSlot::Tool => &mut self.tool_name,
            FieldSlot::Command if input => &mut self.input_command,
            FieldSlot::Command => &mut self.root_command,
            FieldSlot::FilePath if input => &mut self.input_file_path,
            FieldSlot::FilePath => &mut self.root_file_path,
            FieldSlot::Url if input => &mut self.input_url,
            FieldSlot::Url => &mut self.root_url,
            FieldSlot::Cwd if input => &mut self.input_cwd,
            FieldSlot::Cwd => &mut self.root_cwd,
            FieldSlot::Prompt if input => &mut self.input_prompt,
            FieldSlot::Prompt => &mut self.root_prompt,
        };
        set_non_blank(target, val);
    }

    /// The explicit hook event name, or the generic `event` key when the payload has no other.
    pub(crate) fn resolved_event(&self) -> &str {
        if self.event_name.trim().is_empty() {
            &self.fallback_event
        } else {
            &self.event_name
        }
    }
}

pub(crate) fn field_slot(scope: ExtractScope, key: &str) -> Option<FieldSlot> {
    match (scope, key) {
        (
            ExtractScope::Root,
            "tool_input" | "toolInput" | "toolArgs" | "tool_args" | "arguments" | "args",
        ) => Some(FieldSlot::ToolInput),
        (ExtractScope::Root, "hook_event_name" | "hookEventName" | "event_name" | "eventName") => {
            Some(FieldSlot::Event)
        }
        (ExtractScope::Root, "event") => Some(FieldSlot::FallbackEvent),
        (ExtractScope::Root, "tool_name" | "toolName" | "tool") => Some(FieldSlot::Tool),
        (ExtractScope::Root, "command" | "cmd" | "CommandLine" | "command_line")
        | (
            ExtractScope::ToolInput,
            "command" | "cmd" | "CommandLine" | "script" | "command_line",
        ) => Some(FieldSlot::Command),
        (
            ExtractScope::Root,
            "file_path" | "filePath" | "path" | "TargetFile" | "target_file" | "AbsolutePath",
        )
        | (
            ExtractScope::ToolInput,
            "file_path" | "filePath" | "path" | "TargetFile" | "target_file" | "AbsolutePath"
            | "target",
        ) => Some(FieldSlot::FilePath),
        (ExtractScope::Root | ExtractScope::ToolInput, "url" | "uri" | "ServerUrl" | "Url") => {
            Some(FieldSlot::Url)
        }
        (ExtractScope::Root | ExtractScope::ToolInput, "cwd" | "working_directory") => {
            Some(FieldSlot::Cwd)
        }
        (ExtractScope::Root | ExtractScope::ToolInput, "prompt") => Some(FieldSlot::Prompt),
        _ => None,
    }
}

fn is_session_key(key: &str) -> bool {
    key == "session_id"
        || key == "sessionId"
        || DialectRegistry::embedded()
            .dialects
            .iter()
            .any(|d| d.session_keys.contains(&key))
}

fn set_non_blank(slot: &mut String, val: String) {
    if !val.trim().is_empty() {
        *slot = val;
    }
}
