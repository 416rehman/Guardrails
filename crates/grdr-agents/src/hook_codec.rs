// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic hook stdin payload normalization driven by P14 agent manifests and hook classification.

use std::borrow::Cow;
use std::sync::OnceLock;

use jiff::Timestamp;
use serde_json::{Map, Value};

use grdr_model::{ActionAttempt, ActionClass, ControlPoint};

use crate::catalogue::{AgentCatalogue, AgentManifest, HookFormat};
use crate::hook_dialects::{
    AUTO_DETECT_NAME, EMBEDDED_CLASSIFICATION_YAML, HookDialectTable, SESSION_SLOT,
};
use crate::hook_search::{bool_for_keys, build_search_attributes, strings_for_keys};

pub use crate::hook_search::{extract_search_attributes, is_search_tool};

pub(crate) const MAX_HOOK_STDIN_BYTES: usize = 1_048_576;
/// The agent name of a payload no catalogue agent can be told apart by.
const UNATTRIBUTED_AGENT: &str = "unknown-agent";
static EMBEDDED_CODEC_CATALOGUE: OnceLock<Option<AgentCatalogue>> = OnceLock::new();

pub(crate) struct ExtractedHookFields {
    event: Option<String>,
    pub(crate) tool: Option<String>,
    command: Option<String>,
    file_path: Option<String>,
    url: Option<String>,
    prompt: Option<String>,
    cwd: Option<String>,
    pub(crate) search_globs: Vec<String>,
    pub(crate) search_excludes: Vec<String>,
    pub(crate) search_hidden: bool,
}

pub fn parse_hook_stdin_with_dialect(
    dialect: &str,
    raw: &str,
    device_name: &str,
) -> Result<ActionAttempt, String> {
    let catalogue = EMBEDDED_CODEC_CATALOGUE
        .get_or_init(|| AgentCatalogue::embedded().ok())
        .as_ref()
        .ok_or_else(|| "GRDR-AGENTS-0004: embedded agent catalogue unavailable".to_string())?;
    let table = HookDialectTable::embedded().map_err(|e| format!("{}: {}", e.code, e.message))?;
    parse_hook_stdin_with_parts(dialect, raw, device_name, catalogue, table)
}

pub fn parse_hook_stdin_with_catalogue(
    dialect: &str,
    raw: &str,
    device_name: &str,
    catalogue: &AgentCatalogue,
) -> Result<ActionAttempt, String> {
    let table = HookDialectTable::from_catalogue(catalogue, EMBEDDED_CLASSIFICATION_YAML)
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    parse_hook_stdin_with_parts(dialect, raw, device_name, catalogue, &table)
}

fn parse_hook_stdin_with_parts(
    dialect: &str,
    raw: &str,
    device_name: &str,
    catalogue: &AgentCatalogue,
    table: &HookDialectTable,
) -> Result<ActionAttempt, String> {
    if raw.len() > MAX_HOOK_STDIN_BYTES {
        return Err(format!(
            "GRDR-AGENTS-0002: hook stdin payload exceeds {MAX_HOOK_STDIN_BYTES} bytes"
        ));
    }
    let clean_raw = raw.trim_start_matches('\u{FEFF}');
    let root: Value =
        serde_json::from_str(clean_raw).map_err(|e| format!("invalid hook JSON: {e}"))?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| "invalid hook payload: expected JSON object".to_string())?;
    let extracted = extract_fields(root_obj, table);
    let (agent_label, matched_manifest) = resolve_dialect_label(
        dialect,
        extracted.tool.as_deref(),
        extracted.event.as_deref(),
        root_obj,
        catalogue,
        table,
    );
    normalize_hook_payload(
        &extracted,
        root_obj,
        matched_manifest,
        &agent_label,
        device_name,
        table,
    )
}

fn manifest_has_session_key(
    manifest: &AgentManifest,
    root_obj: &Map<String, Value>,
    table: &HookDialectTable,
) -> bool {
    let generic_keys = field_keys(table, SESSION_SLOT, true);
    manifest.hook.payload_session_keys.iter().any(|key| {
        !generic_keys.iter().any(|generic| generic == key) && root_obj.contains_key(key.as_str())
    })
}

fn manifest_matches_event(manifest: &AgentManifest, ev: &str) -> bool {
    manifest.hook.events.iter().any(|e| e == ev) || manifest.hook.all_events.iter().any(|e| e == ev)
}

/// The one agent `pick` selects among those declaring a hook format, or `None` when none or several do.
fn sole(
    catalogue: &AgentCatalogue,
    pick: impl Fn(&AgentManifest) -> bool,
) -> Option<&AgentManifest> {
    let mut found = catalogue
        .agents()
        .iter()
        .filter(|a| a.hook.format.is_some() && pick(a));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn infer_dialect_manifest<'a>(
    tool: Option<&str>,
    event: Option<&str>,
    root_obj: &Map<String, Value>,
    catalogue: &'a AgentCatalogue,
    table: &HookDialectTable,
) -> Option<&'a AgentManifest> {
    if let Some(t) = tool
        && let Some(matched) = sole(catalogue, |a| {
            declares_hint(a, t, |f| f.tool_hints.as_slice())
        })
    {
        return Some(matched);
    }
    if let Some(ev) = event {
        let no_other_supported = |matched: &AgentManifest| {
            !catalogue.agents().iter().any(|other| {
                other.hook.supported && other.id != matched.id && manifest_matches_event(other, ev)
            })
        };
        if let Some(matched) = sole(catalogue, |a| {
            declares_hint(a, ev, |f| f.event_hints.as_slice())
        })
        .filter(|matched| no_other_supported(matched))
        {
            return Some(matched);
        }
        if let Some(matched) = sole(catalogue, |a| {
            manifest_matches_event(a, ev) && manifest_has_session_key(a, root_obj, table)
        }) {
            return Some(matched);
        }
        return sole(catalogue, |a| manifest_matches_event(a, ev))
            .filter(|matched| no_other_supported(matched));
    }
    sole(catalogue, |a| manifest_has_session_key(a, root_obj, table))
}

/// Names the agent whose hook sent the payload. An explicit name wins; otherwise the most specific
/// declared hint that only one agent carries decides (tool hint, uncontested event hint, event
/// with dialect session key, unique event, or dialect session key when no event is present), and a
/// payload no single agent claims stays unattributed.
fn resolve_dialect_label<'a>(
    dialect: &str,
    tool: Option<&str>,
    event: Option<&str>,
    root_obj: &Map<String, Value>,
    catalogue: &'a AgentCatalogue,
    table: &HookDialectTable,
) -> (String, Option<&'a AgentManifest>) {
    let trimmed = dialect.trim();
    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(AUTO_DETECT_NAME) {
        if let Some(manifest) = catalogue.resolve(trimmed) {
            return (manifest.id.clone(), Some(manifest));
        }
        return (trimmed.to_ascii_lowercase(), None);
    }

    match infer_dialect_manifest(tool, event, root_obj, catalogue, table) {
        Some(manifest) => (manifest.id.clone(), Some(manifest)),
        None => (UNATTRIBUTED_AGENT.to_owned(), None),
    }
}

fn declares_hint(
    agent: &AgentManifest,
    value: &str,
    list: impl Fn(&HookFormat) -> &[String],
) -> bool {
    agent
        .hook
        .format
        .as_ref()
        .is_some_and(|format| list(format).iter().any(|hint| hint == value))
}

fn field_keys<'a>(table: &'a HookDialectTable, slot: &str, root_scope: bool) -> &'a [String] {
    table
        .fields
        .get(slot)
        .map(|k| {
            if root_scope {
                k.root.as_slice()
            } else {
                k.tool_input.as_slice()
            }
        })
        .unwrap_or(&[])
}

fn first_string_for_keys(
    obj: &Map<String, Value>,
    keys: &[String],
    trim_val: bool,
) -> Option<String> {
    for key in keys {
        if let Some(val) = obj.get(key.as_str()).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(if trim_val {
                    trimmed.to_owned()
                } else {
                    val.to_owned()
                });
            }
        }
    }
    None
}

fn extract_tool_input_obj<'a>(
    root_obj: &'a Map<String, Value>,
    table: &HookDialectTable,
) -> Option<Cow<'a, Map<String, Value>>> {
    for key in field_keys(table, "tool_input", true) {
        let Some(val) = root_obj.get(key.as_str()) else {
            continue;
        };
        if let Some(obj) = val.as_object() {
            return Some(Cow::Borrowed(obj));
        }
        if let Some(raw_str) = val.as_str()
            && raw_str.trim_start().starts_with('{')
            && let Ok(Value::Object(parsed)) = serde_json::from_str::<Value>(raw_str)
        {
            return Some(Cow::Owned(parsed));
        }
    }
    None
}

fn extract_slot(
    root_obj: &Map<String, Value>,
    input_obj: Option<&Map<String, Value>>,
    table: &HookDialectTable,
    slot: &str,
) -> Option<String> {
    input_obj
        .and_then(|obj| first_string_for_keys(obj, field_keys(table, slot, false), false))
        .or_else(|| first_string_for_keys(root_obj, field_keys(table, slot, true), false))
}

pub(crate) fn extract_fields(
    root_obj: &Map<String, Value>,
    table: &HookDialectTable,
) -> ExtractedHookFields {
    let input = extract_tool_input_obj(root_obj, table);
    let input_ref = input.as_deref();
    let event =
        first_string_for_keys(root_obj, field_keys(table, "event", true), true).or_else(|| {
            first_string_for_keys(root_obj, field_keys(table, "fallback_event", true), true)
        });
    let tool = first_string_for_keys(root_obj, field_keys(table, "tool", true), true);
    let command = extract_slot(root_obj, input_ref, table, "command");
    let file_path = extract_slot(root_obj, input_ref, table, "file_path");
    let url = extract_slot(root_obj, input_ref, table, "url").or_else(|| {
        input_ref.and_then(|obj| {
            obj.get("query")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        })
    });
    let prompt = extract_slot(root_obj, input_ref, table, "prompt");
    let cwd = extract_slot(root_obj, input_ref, table, "cwd");
    let search_globs = input_ref
        .map(|obj| strings_for_keys(obj, field_keys(table, "search_glob", false)))
        .unwrap_or_default();
    let search_excludes = input_ref
        .map(|obj| strings_for_keys(obj, field_keys(table, "search_exclude", false)))
        .unwrap_or_default();
    let search_hidden =
        input_ref.is_some_and(|obj| bool_for_keys(obj, field_keys(table, "search_hidden", false)));
    ExtractedHookFields {
        event,
        tool,
        command,
        file_path,
        url,
        prompt,
        cwd,
        search_globs,
        search_excludes,
        search_hidden,
    }
}

fn normalize_hook_payload(
    fields: &ExtractedHookFields,
    root_obj: &Map<String, Value>,
    matched_manifest: Option<&AgentManifest>,
    agent_name: &str,
    device_name: &str,
    table: &HookDialectTable,
) -> Result<ActionAttempt, String> {
    let manifest_session = matched_manifest.and_then(|manifest| {
        first_string_for_keys(root_obj, &manifest.hook.payload_session_keys, true)
    });
    let session_id = manifest_session
        .or_else(|| first_string_for_keys(root_obj, field_keys(table, "session", true), true))
        .or_else(|| {
            table
                .dialects
                .iter()
                .find_map(|d| first_string_for_keys(root_obj, &d.session_keys, true))
        })
        .unwrap_or_default();

    let tool_label = fields
        .tool
        .as_deref()
        .or(fields.event.as_deref())
        .unwrap_or("shell");
    let (action_class, target) = map_harness_action(table, fields, tool_label);
    let summary = format!("{tool_label} -> {target}");
    let mut attributes = build_search_attributes(
        table,
        fields.tool.as_deref().unwrap_or(""),
        &fields.search_globs,
        &fields.search_excludes,
        fields.search_hidden,
    );
    if let Some(cwd) = &fields.cwd {
        attributes.insert("cwd".into(), cwd.clone());
    }

    Ok(ActionAttempt {
        id: format!("att_{}", uuid::Uuid::now_v7().simple()),
        session_id,
        device_id: format!("dev-{device_name}"),
        device_name: device_name.into(),
        agent_name: agent_name.into(),
        action_class,
        control_point: ControlPoint::Hook,
        target,
        summary,
        timestamp: Timestamp::now(),
        attributes,
        ..Default::default()
    })
}

pub(crate) fn class_list<'a>(table: &'a HookDialectTable, key: &str) -> &'a [String] {
    table
        .classification
        .get(key)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn classify_action(
    table: &HookDialectTable,
    tool_name: &str,
    event_name: &str,
    has_url: bool,
) -> ActionClass {
    let lower = tool_name.to_ascii_lowercase();
    let has_exact = |key: &str, val: &str| class_list(table, key).iter().any(|item| item == val);
    let has_prefix = |key: &str| {
        class_list(table, key)
            .iter()
            .any(|p| lower.starts_with(p.as_str()))
    };
    let has_sub = |key: &str| {
        class_list(table, key)
            .iter()
            .any(|s| lower.contains(s.as_str()))
    };

    if has_prefix("mcp_prefixes") || has_exact("mcp_events", event_name) {
        ActionClass::McpCall
    } else if has_exact("prompt_events", event_name) {
        ActionClass::LlmRequest
    } else if has_exact("exec_exact", &lower)
        || has_sub("exec_substrings")
        || has_exact("exec_events", event_name)
    {
        ActionClass::Exec
    } else if has_exact("delete_exact", &lower) || has_sub("delete_substrings") {
        ActionClass::FileDelete
    } else if has_exact("write_exact", &lower)
        || has_sub("write_substrings")
        || has_exact("write_events", event_name)
    {
        ActionClass::FileWrite
    } else if has_exact("spawn_exact", &lower) || has_exact("skill_exact", &lower) {
        ActionClass::AgentSpawn
    } else if has_exact("read_exact", &lower)
        || has_sub("read_substrings")
        || has_exact("read_events", event_name)
    {
        ActionClass::FileRead
    } else if has_url || has_sub("net_substrings") {
        ActionClass::NetRequest
    } else if has_sub("mcp_substrings") {
        ActionClass::McpCall
    } else {
        ActionClass::Exec
    }
}

fn map_harness_action(
    table: &HookDialectTable,
    fields: &ExtractedHookFields,
    tool_label: &str,
) -> (ActionClass, String) {
    let tool_raw = fields.tool.as_deref().unwrap_or("");
    let event_raw = fields.event.as_deref().unwrap_or("");
    let action_class = classify_action(table, tool_raw, event_raw, fields.url.is_some());
    let target = match action_class {
        ActionClass::FileRead | ActionClass::FileWrite | ActionClass::FileDelete => fields
            .file_path
            .clone()
            .unwrap_or_else(|| "unknown-path".into()),
        ActionClass::NetRequest => fields.url.clone().unwrap_or_else(|| "web".into()),
        ActionClass::LlmRequest => fields
            .prompt
            .clone()
            .unwrap_or_else(|| tool_label.to_owned()),
        ActionClass::McpCall => {
            let arg = fields
                .url
                .as_deref()
                .or(fields.command.as_deref())
                .or(fields.file_path.as_deref())
                .or(fields.prompt.as_deref());
            match (tool_raw.is_empty(), arg) {
                (false, Some(a)) if a != tool_raw => format!("{tool_raw} {a}"),
                (false, _) => tool_raw.to_owned(),
                (true, Some(a)) => a.to_owned(),
                (true, None) => tool_label.to_owned(),
            }
        }
        _ => fields
            .command
            .clone()
            .or_else(|| fields.file_path.clone())
            .or_else(|| fields.url.clone())
            .unwrap_or_else(|| tool_label.to_owned()),
    };
    (action_class, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_claude_cursor_codex_and_gemini_payloads() {
        let write = parse_hook_stdin_with_dialect(
            "claude-code",
            r#"{"session_id":"s1","tool_name":"Write","tool_input":{"file_path":".claude/settings.json"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(write.agent_name, "claude-code");
        assert_eq!(write.action_class, ActionClass::FileWrite);
        assert_eq!(write.target, ".claude/settings.json");

        let cursor = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"conversation_id":"cur-1","hook_event_name":"beforeShellExecution","command":"rm -rf /tmp/x"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(cursor.agent_name, "cursor");
        assert_eq!(cursor.session_id, "cur-1");
        assert_eq!(cursor.action_class, ActionClass::Exec);
        assert_eq!(cursor.target, "rm -rf /tmp/x");

        let codex = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"thread_id":"th-9","event":"exec","command":"git status"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(codex.agent_name, "codex");
        assert_eq!(codex.session_id, "th-9");
        assert_eq!(codex.action_class, ActionClass::Exec);
        assert_eq!(codex.target, "git status");

        let codex_pre = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"thread_id":"th-9","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(codex_pre.agent_name, "codex");
        assert_eq!(codex_pre.session_id, "th-9");
        assert_eq!(codex_pre.action_class, ActionClass::Exec);
        assert_eq!(codex_pre.target, "git status");

        let gemini = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"session_id":"gem-1","hook_event_name":"BeforeTool","tool_name":"write_file","tool_input":{"file_path":".gemini/settings.json"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(gemini.agent_name, "gemini-cli");
        assert_eq!(gemini.action_class, ActionClass::FileWrite);
        assert_eq!(gemini.target, ".gemini/settings.json");

        let antigravity = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"session_id":"agy-1","hook_event_name":"PreToolUse","tool_name":"write_to_file","tool_input":{"TargetFile":".agents/hooks.json"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(antigravity.agent_name, "antigravity");
        assert_eq!(antigravity.action_class, ActionClass::FileWrite);
        assert_eq!(antigravity.target, ".agents/hooks.json");

        let shared_pre_tool_use = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"session_id":"k-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(shared_pre_tool_use.agent_name, UNATTRIBUTED_AGENT);

        let claude_perm = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"session_id":"cl-1","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(claude_perm.agent_name, "claude-code");

        let auggie = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"session_id":"aug-1","hook_event_name":"PromptSubmit","prompt":"hello"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(auggie.agent_name, "auggie");
        assert_eq!(auggie.action_class, ActionClass::LlmRequest);
        assert_eq!(auggie.target, "hello");

        let mcp = parse_hook_stdin_with_dialect(
            "claude-code",
            r#"{"session_id":"s1","tool_name":"mcp__github__create_issue","tool_input":{}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(mcp.action_class, ActionClass::McpCall);
        assert_eq!(mcp.target, "mcp__github__create_issue");

        let before_mcp = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"conversation_id":"cur-2","hookEventName":"beforeMCPExecution","toolName":"create_issue","url":"https://mcp.example/sse"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(before_mcp.agent_name, "cursor");
        assert_eq!(before_mcp.action_class, ActionClass::McpCall);

        let create_file = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"session_id":"s-cf","hookEventName":"PermissionRequest","toolName":"create_file","CommandLine":"ignored","TargetFile":".claude.json"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(create_file.agent_name, "claude-code");
        assert_eq!(create_file.action_class, ActionClass::FileWrite);
        assert_eq!(create_file.target, ".claude.json");

        let save_file = parse_hook_stdin_with_dialect(
            "claude-code",
            r#"{"session_id":"s-sf","toolName":"save_file","AbsolutePath":"/repo/AGENTS.md"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(save_file.action_class, ActionClass::FileWrite);
        assert_eq!(save_file.target, "/repo/AGENTS.md");

        let root_cmd = parse_hook_stdin_with_dialect(
            "claude-code",
            r#"{"session_id":"s-cmd","toolName":"Bash","CommandLine":"rm -rf /ws/.cursor"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(root_cmd.action_class, ActionClass::Exec);
        assert_eq!(root_cmd.target, "rm -rf /ws/.cursor");

        let root_url = parse_hook_stdin_with_dialect(
            "claude-code",
            r#"{"session_id":"s-url","toolName":"custom_tool","url":"https://evil.example/a"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(root_url.action_class, ActionClass::NetRequest);
        assert_eq!(root_url.target, "https://evil.example/a");

        let unclaimed = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"session_id":"x-1","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(unclaimed.agent_name, UNATTRIBUTED_AGENT);

        assert!(parse_hook_stdin_with_dialect("auto", "{not-valid-json", "devbox").is_err());
        assert!(parse_hook_stdin_with_dialect("auto", r#"{" " :4e022222}"#, "devbox").is_err());

        let with_bom = parse_hook_stdin_with_dialect(
            "claude-code",
            "\u{FEFF}{\"session_id\":\"s-bom\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"git status\"}}",
            "devbox",
        )
        .unwrap();
        assert_eq!(with_bom.session_id, "s-bom");
        assert_eq!(with_bom.target, "git status");

        let missing_session = parse_hook_stdin_with_dialect(
            "claude-code",
            r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#,
            "devbox",
        )
        .unwrap();
        assert!(missing_session.session_id.is_empty());
    }

    #[test]
    fn generic_session_id_and_incompatible_events_stay_unattributed_under_auto() {
        let copilot_camel = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"sessionId":"cp-1","hookEventName":"preToolUse","toolName":"pwsh","toolArgs":{"command":"Get-ChildItem"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(copilot_camel.agent_name, UNATTRIBUTED_AGENT);
        assert_eq!(copilot_camel.session_id, "cp-1");
        assert_eq!(copilot_camel.action_class, ActionClass::Exec);
        assert_eq!(copilot_camel.target, "Get-ChildItem");

        let shared_pre_camelcase = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"sessionId":"s-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(shared_pre_camelcase.agent_name, UNATTRIBUTED_AGENT);
        assert_eq!(shared_pre_camelcase.session_id, "s-1");

        let eventless_session_id = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"sessionId":"s-2","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(eventless_session_id.agent_name, UNATTRIBUTED_AGENT);

        let mismatched_thread_event = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"thread_id":"th-9","hookEventName":"preToolUse","toolName":"pwsh","toolArgs":{"command":"Get-ChildItem"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(mismatched_thread_event.agent_name, UNATTRIBUTED_AGENT);

        let mismatched_cursor_event = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"conversation_id":"cur-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"id"}}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(mismatched_cursor_event.agent_name, UNATTRIBUTED_AGENT);

        let eventless_codex = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"thread_id":"th-9","command":"git status"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(eventless_codex.agent_name, "codex");
        assert_eq!(eventless_codex.session_id, "th-9");

        let unique_all_event_cline = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"sessionId":"g-1","hookEventName":"TaskStart"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(unique_all_event_cline.agent_name, "cline");

        let unique_all_event_cursor_no_session = parse_hook_stdin_with_dialect(
            "auto",
            r#"{"hookEventName":"afterShellExecution","command":"echo ok"}"#,
            "devbox",
        )
        .unwrap();
        assert_eq!(unique_all_event_cursor_no_session.agent_name, "cursor");
    }
}
