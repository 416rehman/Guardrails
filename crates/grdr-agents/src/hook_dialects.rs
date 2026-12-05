// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strict loader for the hook format table `packs/catalogue/hook-dialects.yaml` (`docs/design/07`).
//!
//! The installer, `grdr hook status`, `grdr doctor` and the `grdr-hook` build script all read the
//! table through this loader, so an agent is answered only in a format the table declares.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_core::detect::yaml::{YamlValue, parse_yaml};
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use crate::catalogue::AgentManifest;

pub const HOOK_DIALECTS_SCHEMA: &str = "grdr.hook-dialects/v1alpha1";
/// The `grdr-hook --agent` value that asks the shim to detect the format from the payload.
pub const AUTO_DETECT_NAME: &str = "auto";

pub const CLASSIFICATION_KEYS: [&str; 16] = [
    "mcp_prefixes",
    "mcp_events",
    "prompt_events",
    "post_event_prefixes",
    "exec_exact",
    "exec_substrings",
    "exec_events",
    "delete_exact",
    "delete_substrings",
    "write_exact",
    "write_substrings",
    "write_events",
    "read_substrings",
    "read_events",
    "net_substrings",
    "mcp_substrings",
];

/// The facts a hook payload carries; `fields` in the table names the keys of each.
pub const FIELD_SLOTS: [&str; 10] = [
    "tool_input",
    "event",
    "fallback_event",
    "tool",
    "session",
    "command",
    "file_path",
    "url",
    "cwd",
    "prompt",
];
/// The fact every dialect's `session_keys` also name.
pub const SESSION_SLOT: &str = "session";

const CODE_TABLE_INVALID: &str = "GRDR-AGENTS-0007";
const FIELD_SCOPE_KEYS: [&str; 2] = ["root", "tool_input"];
const CODE_NO_HOOK_FORMAT: &str = "GRDR-AGENTS-0008";
const DIALECT_KEYS: [&str; 9] = [
    "id",
    "agent_id",
    "aliases",
    "session_keys",
    "event_hints",
    "tool_hints",
    "response_format",
    "modify_field",
    "default_event",
];
const EMBEDDED_HOOK_DIALECTS_YAML: &str =
    include_str!("../../../packs/catalogue/hook-dialects.yaml");

static EMBEDDED_TABLE: OnceLock<Result<HookDialectTable, CodedError>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookResponseFormat {
    HookSpecificOutput,
    ContinuePermission,
    DecisionReason,
    PermissionDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDialectSpec {
    pub id: String,
    pub agent_id: String,
    pub aliases: Vec<String>,
    pub session_keys: Vec<String>,
    pub event_hints: Vec<String>,
    pub tool_hints: Vec<String>,
    pub response_format: HookResponseFormat,
    pub modify_field: String,
    pub default_event: String,
}

/// The keys that name one fact: at the payload root and inside the tool's input object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookFieldKeys {
    pub root: Vec<String>,
    pub tool_input: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDialectTable {
    pub classification: BTreeMap<&'static str, Vec<String>>,
    pub fields: BTreeMap<&'static str, HookFieldKeys>,
    pub dialects: Vec<HookDialectSpec>,
}

/// Whether a catalogued agent can be answered by the hook shim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum HookFormatState {
    Declared { dialect_id: String },
    NoHookFormat { declared_dialect: String },
    NoNativeHook,
}

impl HookResponseFormat {
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw {
            "hook-specific-output" => Some(Self::HookSpecificOutput),
            "continue-permission" => Some(Self::ContinuePermission),
            "decision-reason" => Some(Self::DecisionReason),
            "permission-decision" => Some(Self::PermissionDecision),
            _ => None,
        }
    }
}

impl HookDialectSpec {
    fn answers_to(&self, needle: &str) -> bool {
        self.id.eq_ignore_ascii_case(needle)
            || self.agent_id.eq_ignore_ascii_case(needle)
            || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(needle))
    }
}

impl HookDialectTable {
    pub fn embedded() -> Result<&'static Self, CodedError> {
        EMBEDDED_TABLE
            .get_or_init(|| Self::from_yaml(EMBEDDED_HOOK_DIALECTS_YAML))
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn from_yaml(raw: &str) -> Result<Self, CodedError> {
        let root = parse_yaml(raw).map_err(|e| table_err(e.to_string()))?;
        let map = root
            .as_map()
            .ok_or_else(|| table_err("hook format table root must be a YAML map"))?;
        reject_unknown_keys(
            map,
            &["schema", "classification", "fields", "dialects"],
            "table",
        )?;
        let schema = map.get("schema").and_then(YamlValue::as_str).unwrap_or("");
        if schema != HOOK_DIALECTS_SCHEMA {
            return Err(table_err(format!(
                "schema must be `{HOOK_DIALECTS_SCHEMA}`, found `{schema}`"
            )));
        }
        let classification = match map.get("classification") {
            None => BTreeMap::new(),
            Some(val) => parse_classification(val)?,
        };
        let items = map
            .get("dialects")
            .and_then(YamlValue::as_seq)
            .ok_or_else(|| table_err("`dialects` must be a YAML sequence"))?;
        let mut dialects = Vec::with_capacity(items.len());
        let mut names = BTreeSet::new();
        for item in items {
            let spec = parse_dialect(item)?;
            let own: BTreeSet<String> = std::iter::once(&spec.id)
                .chain(std::iter::once(&spec.agent_id))
                .chain(spec.aliases.iter())
                .map(|n| n.to_ascii_lowercase())
                .collect();
            if own.contains(AUTO_DETECT_NAME) {
                return Err(table_err(format!(
                    "hook format `{}` uses the reserved name `{AUTO_DETECT_NAME}`",
                    spec.id
                )));
            }
            if let Some(name) = own.iter().find(|n| names.contains(*n)) {
                return Err(table_err(format!(
                    "name `{name}` of hook format `{}` is already used by another format",
                    spec.id
                )));
            }
            names.extend(own);
            dialects.push(spec);
        }
        let fields = match map.get("fields") {
            None => BTreeMap::new(),
            Some(val) => parse_fields(val)?,
        };
        reject_shared_field_keys(&fields, &dialects)?;
        Ok(Self {
            classification,
            fields,
            dialects,
        })
    }

    #[must_use]
    pub fn resolve(&self, name: &str) -> Option<&HookDialectSpec> {
        let needle = name.trim();
        if needle.is_empty() {
            return None;
        }
        self.dialects.iter().find(|d| d.answers_to(needle))
    }

    #[must_use]
    pub fn format_state(&self, manifest: &AgentManifest) -> HookFormatState {
        if !manifest.hook.supported {
            return HookFormatState::NoNativeHook;
        }
        match self.resolve(&manifest.hook.dialect) {
            Some(spec) => HookFormatState::Declared {
                dialect_id: spec.id.clone(),
            },
            None => HookFormatState::NoHookFormat {
                declared_dialect: manifest.hook.dialect.clone(),
            },
        }
    }

    pub fn require_format(&self, manifest: &AgentManifest) -> Result<&HookDialectSpec, String> {
        self.resolve(&manifest.hook.dialect).ok_or_else(|| {
            let declared = if manifest.hook.dialect.is_empty() {
                "none".to_owned()
            } else {
                format!("`{}`", manifest.hook.dialect)
            };
            format!(
                "{CODE_NO_HOOK_FORMAT}: agent `{}` has no hook format: its catalogue entry names hook format {declared}, which packs/catalogue/hook-dialects.yaml does not declare, so the product cannot answer its hook calls",
                manifest.id
            )
        })
    }
}

fn table_err(msg: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_TABLE_INVALID,
        msg,
        "Fix packs/catalogue/hook-dialects.yaml: every field must be known and every hook format must name a supported response format.",
    )
}

fn reject_unknown_keys(
    map: &BTreeMap<String, YamlValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), CodedError> {
    match map.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(key) => Err(table_err(format!("unknown field `{key}` in {context}"))),
        None => Ok(()),
    }
}

fn parse_classification(
    val: &YamlValue,
) -> Result<BTreeMap<&'static str, Vec<String>>, CodedError> {
    let map = val
        .as_map()
        .ok_or_else(|| table_err("`classification` must be a YAML map"))?;
    reject_unknown_keys(map, &CLASSIFICATION_KEYS, "classification")?;
    let mut out = BTreeMap::new();
    for key in CLASSIFICATION_KEYS {
        out.insert(key, string_list(map, key)?);
    }
    Ok(out)
}

fn parse_fields(val: &YamlValue) -> Result<BTreeMap<&'static str, HookFieldKeys>, CodedError> {
    let map = val
        .as_map()
        .ok_or_else(|| table_err("`fields` must be a YAML map"))?;
    reject_unknown_keys(map, &FIELD_SLOTS, "fields")?;
    let mut out = BTreeMap::new();
    for slot in FIELD_SLOTS {
        let Some(entry) = map.get(slot) else {
            continue;
        };
        let scopes = entry
            .as_map()
            .ok_or_else(|| table_err(format!("field `{slot}` must be a YAML map")))?;
        reject_unknown_keys(scopes, &FIELD_SCOPE_KEYS, &format!("field `{slot}`"))?;
        out.insert(
            slot,
            HookFieldKeys {
                root: string_list(scopes, "root")?,
                tool_input: string_list(scopes, "tool_input")?,
            },
        );
    }
    Ok(out)
}

/// One key must name one fact in each scope, or a payload could not be read unambiguously.
/// Every dialect's `session_keys` count as root keys of the session fact.
fn reject_shared_field_keys(
    fields: &BTreeMap<&'static str, HookFieldKeys>,
    dialects: &[HookDialectSpec],
) -> Result<(), CodedError> {
    let session_keys = dialects.iter().flat_map(|d| d.session_keys.iter());
    let mut root: BTreeMap<&str, &str> = session_keys.map(|k| (k.as_str(), SESSION_SLOT)).collect();
    let mut tool_input: BTreeMap<&str, &str> = BTreeMap::new();
    for (slot, keys) in fields {
        for (scope, seen, list) in [
            ("root", &mut root, &keys.root),
            ("tool_input", &mut tool_input, &keys.tool_input),
        ] {
            for key in list {
                if let Some(other) = seen.insert(key.as_str(), slot)
                    && other != *slot
                {
                    return Err(table_err(format!(
                        "{scope} key `{key}` names both `{other}` and `{slot}`"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn parse_dialect(item: &YamlValue) -> Result<HookDialectSpec, CodedError> {
    let map = item
        .as_map()
        .ok_or_else(|| table_err("each hook format must be a YAML map"))?;
    let id = required_str(map, "id", "hook format")?;
    let context = format!("hook format `{id}`");
    reject_unknown_keys(map, &DIALECT_KEYS, &context)?;
    let format_raw = required_str(map, "response_format", &context)?;
    let response_format = HookResponseFormat::from_id(&format_raw).ok_or_else(|| {
        table_err(format!(
            "{context} names unknown response_format `{format_raw}`"
        ))
    })?;
    Ok(HookDialectSpec {
        agent_id: required_str(map, "agent_id", &context)?,
        aliases: string_list(map, "aliases")?,
        session_keys: string_list(map, "session_keys")?,
        event_hints: string_list(map, "event_hints")?,
        tool_hints: string_list(map, "tool_hints")?,
        response_format,
        modify_field: optional_str(map, "modify_field", &context)?,
        default_event: required_str(map, "default_event", &context)?,
        id,
    })
}

fn required_str(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    context: &str,
) -> Result<String, CodedError> {
    let value = optional_str(map, key, context)?;
    if value.is_empty() {
        return Err(table_err(format!("{context} is missing `{key}`")));
    }
    Ok(value)
}

fn optional_str(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    context: &str,
) -> Result<String, CodedError> {
    let Some(val) = map.get(key) else {
        return Ok(String::new());
    };
    let text = val
        .as_str()
        .ok_or_else(|| table_err(format!("{context} field `{key}` must be a string")))?;
    if text.chars().any(char::is_control) {
        return Err(table_err(format!(
            "{context} field `{key}` contains a control character"
        )));
    }
    Ok(text.to_owned())
}

fn string_list(map: &BTreeMap<String, YamlValue>, key: &str) -> Result<Vec<String>, CodedError> {
    let Some(val) = map.get(key) else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_seq()
        .ok_or_else(|| table_err(format!("field `{key}` must be a YAML sequence")))?;
    seq.iter()
        .map(|item| {
            item.as_str()
                .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
                .map(str::to_owned)
                .ok_or_else(|| {
                    table_err(format!("field `{key}` must hold non-empty plain strings"))
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "schema: grdr.hook-dialects/v1alpha1\ndialects:\n  - id: acme-bot\n    agent_id: acme-bot\n    aliases: [acme, bot99]\n    response_format: decision-reason\n    modify_field: rewrittenInput\n    default_event: AcmePreTool\n";

    #[test]
    fn embedded_table_loads_and_has_no_default_format() {
        let table = HookDialectTable::embedded().unwrap();
        assert!(table.resolve("claude").is_some());
        assert!(table.resolve("roo-code").is_none());
        assert!(table.resolve("auto").is_none());
        assert_eq!(
            table.classification["mcp_prefixes"],
            vec!["mcp__".to_owned()]
        );
    }

    #[test]
    fn custom_table_resolves_by_alias() {
        let table = HookDialectTable::from_yaml(MINIMAL).unwrap();
        let spec = table.resolve("BOT99").unwrap();
        assert_eq!(spec.id, "acme-bot");
        assert_eq!(spec.response_format, HookResponseFormat::DecisionReason);
    }

    #[test]
    fn unknown_response_format_fails_to_load() {
        let bad = MINIMAL.replace("decision-reason", "claude-ish");
        let err = HookDialectTable::from_yaml(&bad).unwrap_err();
        assert_eq!(err.code, CODE_TABLE_INVALID);
        assert!(err.message.contains("claude-ish"), "{}", err.message);
    }

    #[test]
    fn unknown_fields_wrong_schema_and_default_dialect_fail_to_load() {
        let with_default = MINIMAL.replace("dialects:", "default_dialect: acme-bot\ndialects:");
        assert!(HookDialectTable::from_yaml(&with_default).is_err());
        let typo = MINIMAL.replace("modify_field", "modify_feild");
        assert!(HookDialectTable::from_yaml(&typo).is_err());
        let schema = MINIMAL.replace("v1alpha1", "v9");
        assert!(HookDialectTable::from_yaml(&schema).is_err());
        let missing = MINIMAL.replace("    response_format: decision-reason\n", "");
        assert!(HookDialectTable::from_yaml(&missing).is_err());
    }

    #[test]
    fn embedded_fields_declare_every_alias_once() {
        let table = HookDialectTable::embedded().unwrap();
        assert!(
            table.fields["command"]
                .tool_input
                .contains(&"cmd".to_owned())
        );
        assert!(
            table.fields["session"]
                .root
                .contains(&"sessionId".to_owned())
        );
        let shared = MINIMAL.replace(
            "dialects:",
            "fields:
  command:
    root: [cmd]
  url:
    root: [cmd]
dialects:",
        );
        let err = HookDialectTable::from_yaml(&shared).unwrap_err();
        assert!(err.message.contains("`cmd`"), "{}", err.message);
        let session_clash = MINIMAL
            .replace(
                "dialects:",
                "fields:
  tool:
    root: [thread]
dialects:",
            )
            .replace(
                "    aliases: [acme, bot99]
",
                "    aliases: [acme, bot99]
    session_keys: [thread]
",
            );
        assert!(HookDialectTable::from_yaml(&session_clash).is_err());
        let unknown = MINIMAL.replace(
            "dialects:",
            "fields:
  argv:
    root: [a]
dialects:",
        );
        assert!(HookDialectTable::from_yaml(&unknown).is_err());
    }

    #[test]
    fn a_name_shared_by_two_formats_fails_to_load() {
        let dup = format!(
            "{MINIMAL}  - id: other\n    agent_id: other\n    aliases: [acme]\n    response_format: decision-reason\n    default_event: X\n"
        );
        let err = HookDialectTable::from_yaml(&dup).unwrap_err();
        assert!(err.message.contains("acme"), "{}", err.message);
    }
}
