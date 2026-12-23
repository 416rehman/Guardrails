// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The hook format table (`docs/design/07`): one format per catalogue agent whose entry declares a
//! `hook.response_format`, plus the agent-agnostic action classification in
//! `packs/catalogue/hook-classification.yaml`.
//!
//! The installer, `grdr hook status`, `grdr doctor` and the `grdr-hook` build script all read the
//! table through this module, so an agent is answered only in the format its catalogue entry
//! declares.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_discover::yaml::{YamlValue, parse_yaml};
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use crate::catalogue::{AgentCatalogue, AgentManifest, ObserveResponse};

pub const HOOK_CLASSIFICATION_SCHEMA: &str = "grdr.hook-classification/v1alpha1";
/// The `grdr-hook --agent` value that asks the shim to detect the format from the payload.
pub const AUTO_DETECT_NAME: &str = "auto";

pub const CLASSIFICATION_KEYS: [&str; 22] = [
    "mcp_prefixes",
    "mcp_events",
    "prompt_events",
    "session_start_events",
    "session_end_events",
    "post_event_prefixes",
    "exec_exact",
    "exec_substrings",
    "exec_events",
    "delete_exact",
    "delete_substrings",
    "write_exact",
    "write_substrings",
    "write_events",
    "read_exact",
    "read_substrings",
    "read_events",
    "net_substrings",
    "mcp_substrings",
    "spawn_exact",
    "skill_exact",
    "non_tool_events",
];
const REQUIRED_CLASSIFICATION_KEYS: [&str; 2] = ["session_start_events", "session_end_events"];
const EVENT_CLASSIFICATION_KEYS: [&str; 8] = [
    "mcp_events",
    "prompt_events",
    "session_start_events",
    "session_end_events",
    "exec_events",
    "write_events",
    "read_events",
    "non_tool_events",
];

/// The facts a hook payload carries; `fields` in the classification document names the keys of each.
pub const FIELD_SLOTS: [&str; 14] = [
    "tool_input",
    "event",
    "fallback_event",
    "tool",
    "mcp_server",
    "session",
    "command",
    "file_path",
    "url",
    "cwd",
    "prompt",
    "search_glob",
    "search_exclude",
    "search_hidden",
];
/// The fact every agent's `hook.payload_session_keys` also name.
pub const SESSION_SLOT: &str = "session";

const CODE_TABLE_INVALID: &str = "GRDR-AGENTS-0007";
const FIELD_SCOPE_KEYS: [&str; 2] = ["root", "tool_input"];
const CODE_NO_HOOK_FORMAT: &str = "GRDR-AGENTS-0008";
pub(crate) const EMBEDDED_CLASSIFICATION_YAML: &str =
    include_str!("../../../packs/catalogue/hook-classification.yaml");

static EMBEDDED_TABLE: OnceLock<Result<HookDialectTable, CodedError>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookResponseFormat {
    HookSpecificOutput,
    ContinuePermission,
    DecisionReason,
    PermissionDecision,
    /// `{"cancel": true, "errorMessage": ...}`, the only answer Cline acts on.
    CancelFlag,
}

/// How the agent learns that its action is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockSignal {
    /// The agent blocks on exit status 2, so the shim ends with it; the reply is advisory.
    #[default]
    ExitCode,
    /// The agent acts on the reply alone and reads a non-zero exit as a failed hook, so a block
    /// ends with status 0 and only a hard shim failure ends with 2.
    Reply,
}

/// One agent's hook format, keyed by its catalogue id and answering to its catalogue aliases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDialectSpec {
    pub id: String,
    pub aliases: Vec<String>,
    pub session_keys: Vec<String>,
    pub events: Vec<String>,
    pub hook_events: Vec<String>,
    pub event_hints: Vec<String>,
    pub tool_hints: Vec<String>,
    pub response_format: HookResponseFormat,
    pub block_signal: BlockSignal,
    pub observe_response: ObserveResponse,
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
    pub unformatted_supported_events: Vec<String>,
}

/// Whether a catalogued agent can be answered by the hook shim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum HookFormatState {
    Declared { dialect_id: String },
    NoHookFormat,
    NoNativeHook,
}

struct ClassificationDoc {
    classification: BTreeMap<&'static str, Vec<String>>,
    fields: BTreeMap<&'static str, HookFieldKeys>,
}

impl HookResponseFormat {
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw {
            "hook-specific-output" => Some(Self::HookSpecificOutput),
            "continue-permission" => Some(Self::ContinuePermission),
            "decision-reason" => Some(Self::DecisionReason),
            "permission-decision" => Some(Self::PermissionDecision),
            "cancel-flag" => Some(Self::CancelFlag),
            _ => None,
        }
    }

    #[must_use]
    pub const fn expects_json_stdout(self) -> bool {
        match self {
            Self::HookSpecificOutput
            | Self::ContinuePermission
            | Self::DecisionReason
            | Self::PermissionDecision
            | Self::CancelFlag => true,
        }
    }
}

impl BlockSignal {
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw {
            "exit-code" => Some(Self::ExitCode),
            "reply" => Some(Self::Reply),
            _ => None,
        }
    }
}

impl HookDialectSpec {
    fn answers_to(&self, needle: &str) -> bool {
        self.id.eq_ignore_ascii_case(needle)
            || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(needle))
    }
}

impl HookDialectTable {
    /// The table built from the embedded catalogue and classification.
    pub fn embedded() -> Result<&'static Self, CodedError> {
        EMBEDDED_TABLE
            .get_or_init(|| {
                let catalogue = AgentCatalogue::embedded()?;
                Self::from_catalogue(&catalogue, EMBEDDED_CLASSIFICATION_YAML)
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Builds the table from catalogue entries and the classification document.
    pub fn from_catalogue(
        catalogue: &AgentCatalogue,
        classification_yaml: &str,
    ) -> Result<Self, CodedError> {
        let ClassificationDoc {
            classification,
            fields,
        } = parse_classification_doc(classification_yaml)?;
        let mut dialects = Vec::new();
        let mut unformatted_events = BTreeSet::new();
        for agent in catalogue.agents() {
            let reserved = std::iter::once(&agent.id)
                .chain(&agent.aliases)
                .find(|n| n.eq_ignore_ascii_case(AUTO_DETECT_NAME));
            if let Some(name) = reserved {
                return Err(table_err(format!(
                    "agent `{}` uses the reserved hook name `{name}`",
                    agent.id
                )));
            }
            let Some(format) = agent.hook.format.as_ref() else {
                if agent.hook.supported {
                    unformatted_events.extend(
                        agent
                            .hook
                            .events
                            .iter()
                            .chain(&agent.hook.all_events)
                            .cloned(),
                    );
                }
                continue;
            };
            let mut events = agent.hook.events.clone();
            for ev in &agent.hook.all_events {
                if !events.contains(ev) {
                    events.push(ev.clone());
                }
            }
            dialects.push(HookDialectSpec {
                id: agent.id.clone(),
                aliases: agent.aliases.clone(),
                session_keys: agent.hook.payload_session_keys.clone(),
                events,
                hook_events: agent.hook.events.clone(),
                event_hints: format.event_hints.clone(),
                tool_hints: format.tool_hints.clone(),
                response_format: format.response_format,
                block_signal: format.block_signal,
                observe_response: format.observe_response.clone(),
                modify_field: format.modify_field.clone(),
                default_event: format.default_event.clone(),
            });
        }
        reject_shared_field_keys(&fields, &dialects)?;
        reject_shared_event_hints(catalogue, &dialects)?;
        Ok(Self {
            classification,
            fields,
            dialects,
            unformatted_supported_events: unformatted_events.into_iter().collect(),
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
}

impl HookFormatState {
    /// Whether the shim can answer this agent: read from its catalogue entry alone.
    #[must_use]
    pub fn of(manifest: &AgentManifest) -> Self {
        match (manifest.hook.supported, manifest.hook.format.is_some()) {
            (false, _) => Self::NoNativeHook,
            (true, true) => Self::Declared {
                dialect_id: manifest.id.clone(),
            },
            (true, false) => Self::NoHookFormat,
        }
    }

    /// Refuses an agent the shim cannot answer, naming the missing catalogue field.
    pub fn require(manifest: &AgentManifest) -> Result<(), String> {
        match Self::of(manifest) {
            Self::Declared { .. } => Ok(()),
            Self::NoHookFormat | Self::NoNativeHook => Err(format!(
                "{CODE_NO_HOOK_FORMAT}: agent `{}` has no hook format: its catalogue entry declares no hook.response_format, so the product cannot answer its hook calls",
                manifest.id
            )),
        }
    }
}

fn table_err(msg: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_TABLE_INVALID,
        msg,
        "Fix packs/catalogue/hook-classification.yaml or the agent entry: every field must be known.",
    )
}

fn parse_classification_doc(raw: &str) -> Result<ClassificationDoc, CodedError> {
    let root = parse_yaml(raw).map_err(|e| table_err(e.to_string()))?;
    let map = root
        .as_map()
        .ok_or_else(|| table_err("hook classification root must be a YAML map"))?;
    reject_unknown_keys(
        map,
        &["schema", "classification", "fields"],
        "classification document",
    )?;
    let schema = map.get("schema").and_then(YamlValue::as_str).unwrap_or("");
    if schema != HOOK_CLASSIFICATION_SCHEMA {
        return Err(table_err(format!(
            "schema must be `{HOOK_CLASSIFICATION_SCHEMA}`, found `{schema}`"
        )));
    }
    let body = map
        .get("classification")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| table_err("`classification` must be a YAML map"))?;
    reject_unknown_keys(body, &CLASSIFICATION_KEYS, "classification")?;
    let mut classification = BTreeMap::new();
    for key in CLASSIFICATION_KEYS {
        let items = if REQUIRED_CLASSIFICATION_KEYS.contains(&key) {
            req_non_empty_string_list(body, key)?
        } else {
            string_list(body, key)?
        };
        classification.insert(key, items);
    }
    reject_overlapping_classification_events(&classification)?;
    let fields = match map.get("fields") {
        None => BTreeMap::new(),
        Some(val) => parse_fields(val)?,
    };
    Ok(ClassificationDoc {
        classification,
        fields,
    })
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

/// One event name must belong to at most one classification event set so lifecycle, prompt, and
/// tool routing cannot conflict or silently shadow each other.
fn reject_overlapping_classification_events(
    classification: &BTreeMap<&'static str, Vec<String>>,
) -> Result<(), CodedError> {
    let mut seen: BTreeMap<&str, &'static str> = BTreeMap::new();
    for key in EVENT_CLASSIFICATION_KEYS {
        let Some(items) = classification.get(key) else {
            continue;
        };
        for event in items {
            if let Some(prev_key) = seen.insert(event.as_str(), key) {
                if prev_key == key {
                    return Err(table_err(format!(
                        "classification `{key}` repeats event `{event}`"
                    )));
                }
                return Err(table_err(format!(
                    "event `{event}` appears in both `{prev_key}` and `{key}`"
                )));
            }
        }
    }
    Ok(())
}

/// One key must name one fact in each scope, or a payload could not be read unambiguously.
/// Every agent's `payload_session_keys` count as root keys of the session fact.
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

/// An `event_hints` entry claimed by a single dialect would win `--agent auto` unconditionally, so
/// it cannot also appear in another hook-supported agent's declared events.
fn reject_shared_event_hints(
    catalogue: &AgentCatalogue,
    dialects: &[HookDialectSpec],
) -> Result<(), CodedError> {
    let mut claimers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for dialect in dialects {
        for hint in &dialect.event_hints {
            claimers
                .entry(hint.as_str())
                .or_default()
                .push(dialect.id.as_str());
        }
    }
    for (hint, owners) in claimers {
        let [owner] = owners.as_slice() else {
            continue;
        };
        let owner = *owner;
        for agent in catalogue.agents() {
            if !agent.hook.supported || agent.id == owner {
                continue;
            }
            if agent.hook.events.iter().any(|e| e == hint)
                || agent.hook.all_events.iter().any(|e| e == hint)
            {
                return Err(table_err(format!(
                    "agent `{owner}` declares unique event_hints `{hint}`, which is also declared by `{}`",
                    agent.id
                )));
            }
        }
    }
    Ok(())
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

fn req_non_empty_string_list(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<Vec<String>, CodedError> {
    if !map.contains_key(key) {
        return Err(table_err(format!(
            "classification missing required `{key}`"
        )));
    }
    let items = string_list(map, key)?;
    if items.is_empty() {
        return Err(table_err(format!("classification `{key}` cannot be empty")));
    }
    Ok(items)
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

    const CLASSIFICATION: &str = "schema: grdr.hook-classification/v1alpha1\nclassification:\n  mcp_prefixes: [\"mcp__\"]\n  session_start_events: [\"SessionStart\"]\n  session_end_events: [\"SessionEnd\"]\n";
    const ACME: &str = "schema: grdr.catalogue/v1alpha1\nid: acme-bot\nkind: cli\nenforcement_routes: [hook, sensor]\naliases: [acme, bot99]\nname: Acme Bot\nroutes:
  binaries: [acme]\nhook:\n  supported: true\n  config_rel: .acme/hooks.json\n  payload_session_keys: [run_id]\n  response_format: decision-reason\n  observe_response:\n    stdout: \"\"\n    exit_code: 0\n  modify_field: rewrittenInput\n  default_event: AcmePreTool\n";

    fn table_for(docs: &[&str]) -> Result<HookDialectTable, CodedError> {
        let catalogue = AgentCatalogue::from_agent_yamls(docs.iter().copied())?;
        HookDialectTable::from_catalogue(&catalogue, CLASSIFICATION)
    }

    #[test]
    fn embedded_table_keys_formats_by_catalogue_id() {
        let table = HookDialectTable::embedded().unwrap();
        assert_eq!(table.resolve("claude").unwrap().id, "claude-code");
        assert_eq!(table.resolve("gemini").unwrap().id, "gemini-cli");
        assert_eq!(table.resolve("copilot").unwrap().id, "github-copilot");
        assert_eq!(table.resolve("agy").unwrap().id, "antigravity");
        assert!(table.resolve("roo-code").is_none());
        assert_eq!(table.resolve("copilot-cli").unwrap().id, "github-copilot");
        assert_eq!(table.resolve("droid").unwrap().id, "factory-droid");
        assert!(table.resolve("auto").is_none());
        assert_eq!(
            table.classification["mcp_prefixes"],
            vec!["mcp__".to_owned()]
        );
    }

    #[test]
    fn a_new_catalogue_entry_is_a_hook_format_with_no_other_edit() {
        let table = table_for(&[ACME]).unwrap();
        let spec = table.resolve("BOT99").unwrap();
        assert_eq!(spec.id, "acme-bot");
        assert_eq!(spec.response_format, HookResponseFormat::DecisionReason);
        assert_eq!(spec.session_keys, vec!["run_id".to_owned()]);
    }

    #[test]
    fn an_entry_without_a_response_format_has_no_hook_format() {
        let bare = ACME
            .replace("  response_format: decision-reason\n", "")
            .replace(
                "  observe_response:\n    stdout: \"\"\n    exit_code: 0\n",
                "",
            )
            .replace("  modify_field: rewrittenInput\n", "")
            .replace("  default_event: AcmePreTool\n", "");
        let table = table_for(&[&bare]).unwrap();
        assert!(table.resolve("acme-bot").is_none());
        let catalogue = AgentCatalogue::from_agent_yamls([bare.as_str()]).unwrap();
        let manifest = catalogue.resolve("acme-bot").unwrap();
        assert_eq!(HookFormatState::of(manifest), HookFormatState::NoHookFormat);
        let err = HookFormatState::require(manifest).unwrap_err();
        assert!(err.starts_with(CODE_NO_HOOK_FORMAT), "{err}");
    }

    #[test]
    fn unknown_or_partial_formats_fail_to_load() {
        let bad = ACME.replace("decision-reason", "claude-ish");
        let err = AgentCatalogue::from_agent_yamls([bad.as_str()]).unwrap_err();
        assert!(err.message.contains("claude-ish"), "{}", err.message);
        let no_event = ACME.replace("  default_event: AcmePreTool\n", "");
        assert!(AgentCatalogue::from_agent_yamls([no_event.as_str()]).is_err());
        let no_observe = ACME.replace(
            "  observe_response:\n    stdout: \"\"\n    exit_code: 0\n",
            "",
        );
        assert!(AgentCatalogue::from_agent_yamls([no_observe.as_str()]).is_err());
        let no_stdout = ACME.replace("    stdout: \"\"\n", "");
        assert!(AgentCatalogue::from_agent_yamls([no_stdout.as_str()]).is_err());
        let no_exit = ACME.replace("    exit_code: 0\n", "");
        assert!(AgentCatalogue::from_agent_yamls([no_exit.as_str()]).is_err());
        let bad_exit = ACME.replace("    exit_code: 0\n", "    exit_code: 300\n");
        assert!(AgentCatalogue::from_agent_yamls([bad_exit.as_str()]).is_err());
        let nonzero_exit = ACME.replace("    exit_code: 0\n", "    exit_code: 1\n");
        assert!(AgentCatalogue::from_agent_yamls([nonzero_exit.as_str()]).is_err());
        for bad_stdout in ["\"{not-json\"", "\"[]\"", "\"   \""] {
            let bad_obs =
                ACME.replace("    stdout: \"\"\n", &format!("    stdout: {bad_stdout}\n"));
            assert!(
                AgentCatalogue::from_agent_yamls([bad_obs.as_str()]).is_err(),
                "expected invalid observe_response stdout rejection for {bad_stdout}"
            );
        }
        for verdict_stdout in [
            "\"{\\\"decision\\\":\\\"allow\\\"}\"",
            "\"{\\\"continue\\\":true}\"",
            "\"allow\"",
            "\"{\\\"\\\\u0064ecision\\\":\\\"\\\\u0061llow\\\"}\"",
            r#"'{"\u0064ecision":"\u0061llow"}'"#,
            r#"'{"permission\u0044ecision":"\u0064eny"}'"#,
            r#"'{"nested":{"\u0062lock":true}}'"#,
            r#"'{"items":["\u0061sk"]}'"#,
            r#"'{"\u0063ontinue":true}'"#,
            r#"'{"suppressOutput":"\u0061llow","suppressOutput":"ok"}'"#,
            r#"'{"note":"permission"}'"#,
            r#"'{"\u0070ermission":true}'"#,
        ] {
            let bad_obs = ACME.replace(
                "    stdout: \"\"\n",
                &format!("    stdout: {verdict_stdout}\n"),
            );
            let err = AgentCatalogue::from_agent_yamls([bad_obs.as_str()]).unwrap_err();
            assert_eq!(err.code, "GRDR-AGENTS-0004");
            assert!(
                err.message.contains("contains verdict token"),
                "expected verdict token rejection for {verdict_stdout}, got: {}",
                err.message
            );
        }
        for dup_stdout in [
            r#"'{"suppressOutput":true,"suppressOutput":false}'"#,
            r#"'{"\u0061":1,"a":2}'"#,
        ] {
            let bad_obs =
                ACME.replace("    stdout: \"\"\n", &format!("    stdout: {dup_stdout}\n"));
            let err = AgentCatalogue::from_agent_yamls([bad_obs.as_str()]).unwrap_err();
            assert_eq!(err.code, "GRDR-AGENTS-0004");
            assert!(
                err.message.contains("duplicate JSON key"),
                "expected duplicate JSON key rejection for {dup_stdout}, got: {}",
                err.message
            );
        }
        for ok_stdout in [
            "\"{\\\"suppressOutput\\\":true}\"",
            r#"'{"\u0073uppressOutput":true}'"#,
        ] {
            let ok_json = ACME.replace("    stdout: \"\"\n", &format!("    stdout: {ok_stdout}\n"));
            assert!(
                AgentCatalogue::from_agent_yamls([ok_json.as_str()]).is_ok(),
                "expected valid observe_response stdout for {ok_stdout}"
            );
        }
        let stray = ACME.replace("  response_format: decision-reason\n", "");
        assert!(AgentCatalogue::from_agent_yamls([stray.as_str()]).is_err());
        let unsupported = ACME.replace("supported: true", "supported: false");
        assert!(AgentCatalogue::from_agent_yamls([unsupported.as_str()]).is_err());
    }

    #[test]
    fn the_block_signal_defaults_to_the_exit_status_and_is_checked() {
        let table = table_for(&[ACME]).unwrap();
        assert_eq!(
            table.resolve("acme").unwrap().block_signal,
            BlockSignal::ExitCode
        );

        let reply = format!("{ACME}  block_signal: reply\n");
        let table = table_for(&[&reply]).unwrap();
        assert_eq!(
            table.resolve("acme").unwrap().block_signal,
            BlockSignal::Reply
        );

        let unknown = format!("{ACME}  block_signal: shout\n");
        let err = AgentCatalogue::from_agent_yamls([unknown.as_str()]).unwrap_err();
        assert!(err.message.contains("shout"), "{}", err.message);

        let without_format = ACME
            .replace("  response_format: decision-reason\n", "")
            .replace(
                "  observe_response:\n    stdout: \"\"\n    exit_code: 0\n",
                "",
            )
            .replace("  modify_field: rewrittenInput\n", "")
            .replace("  default_event: AcmePreTool\n", "");
        let stray = format!("{without_format}  block_signal: reply\n");
        assert!(AgentCatalogue::from_agent_yamls([stray.as_str()]).is_err());
    }

    #[test]
    fn a_listed_installed_event_is_not_listed_twice_in_all_events() {
        let doc = format!("{ACME}  events: [PreA, PreB]\n  all_events: [PreB, PostA]\n");
        let catalogue = AgentCatalogue::from_agent_yamls([doc.as_str()]).unwrap();
        let hook = &catalogue.resolve("acme").unwrap().hook;
        assert_eq!(hook.all_events, ["PreA", "PreB", "PostA"]);
    }

    #[test]
    fn classification_rejects_unknown_fields_and_schema() {
        let catalogue = AgentCatalogue::from_agent_yamls([ACME]).unwrap();
        let typo = CLASSIFICATION.replace("mcp_prefixes", "mcp_prefix");
        assert!(HookDialectTable::from_catalogue(&catalogue, &typo).is_err());
        let schema = CLASSIFICATION.replace("v1alpha1", "v9");
        assert!(HookDialectTable::from_catalogue(&catalogue, &schema).is_err());
        let missing_start =
            CLASSIFICATION.replace("  session_start_events: [\"SessionStart\"]\n", "");
        assert!(HookDialectTable::from_catalogue(&catalogue, &missing_start).is_err());
        let missing_end = CLASSIFICATION.replace("  session_end_events: [\"SessionEnd\"]\n", "");
        assert!(HookDialectTable::from_catalogue(&catalogue, &missing_end).is_err());
        let empty_start = CLASSIFICATION.replace("[\"SessionStart\"]", "[]");
        assert!(HookDialectTable::from_catalogue(&catalogue, &empty_start).is_err());
        let overlap = format!(
            "{CLASSIFICATION}  prompt_events: [\"UserPromptSubmit\"]\n  exec_events: [\"UserPromptSubmit\"]\n"
        );
        let overlap_err = HookDialectTable::from_catalogue(&catalogue, &overlap).unwrap_err();
        assert!(
            overlap_err.message.contains("UserPromptSubmit"),
            "{}",
            overlap_err.message
        );
        let dup_same = format!("{CLASSIFICATION}  prompt_events: [\"SameEv\", \"SameEv\"]\n");
        let dup_err = HookDialectTable::from_catalogue(&catalogue, &dup_same).unwrap_err();
        assert!(dup_err.message.contains("SameEv"), "{}", dup_err.message);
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
        let catalogue = AgentCatalogue::from_agent_yamls([ACME]).unwrap();
        let with_fields = |fields: &str| {
            format!(
                "{CLASSIFICATION}fields:
{fields}"
            )
        };
        let shared = with_fields(
            "  command:
    root: [cmd]
  url:
    root: [cmd]
",
        );
        let err = HookDialectTable::from_catalogue(&catalogue, &shared).unwrap_err();
        assert!(err.message.contains("`cmd`"), "{}", err.message);
        let session_clash = with_fields(
            "  tool:
    root: [run_id]
",
        );
        assert!(HookDialectTable::from_catalogue(&catalogue, &session_clash).is_err());
        let unknown = with_fields(
            "  argv:
    root: [a]
",
        );
        assert!(HookDialectTable::from_catalogue(&catalogue, &unknown).is_err());
        let scope = with_fields(
            "  url:
    body: [a]
",
        );
        assert!(HookDialectTable::from_catalogue(&catalogue, &scope).is_err());
    }

    #[test]
    fn reserved_or_shared_names_fail_to_load() {
        let auto = ACME.replace("[acme, bot99]", "[acme, auto]");
        assert_eq!(table_for(&[&auto]).unwrap_err().code, "GRDR-AGENTS-0004");
        let other = ACME
            .replace("id: acme-bot", "id: other-bot")
            .replace("bot99", "x9");
        let err = table_for(&[ACME, &other]).unwrap_err();
        assert!(err.message.contains("acme"), "{}", err.message);

        let shared_claim = format!("{ACME}  events: [PreToolUse]\n  event_hints: [PreToolUse]\n");
        let peer_shared = ACME
            .replace("id: acme-bot", "id: kiro-bot")
            .replace("[acme, bot99]", "[kiro-b]")
            .replace("name: Acme Bot", "name: Kiro Bot")
            .replace("run_id", "session_id");
        let peer_shared = format!("{peer_shared}  events: [PreToolUse]\n");
        let shared_err = table_for(&[&shared_claim, &peer_shared]).unwrap_err();
        assert!(
            shared_err.message.contains("PreToolUse"),
            "{}",
            shared_err.message
        );
    }
}
