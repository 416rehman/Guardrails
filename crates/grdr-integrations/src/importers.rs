// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_core::detect::yaml::{YamlValue, parse_yaml};
use grdr_core::policy::{CompileOptions, compile_down_claude_code, compile_packs_with_options};
use grdr_model::{
    ActionClass, ApprovalGrade, AssuranceLevel, Mode, PolicyPack, PolicyRule, ProvenanceSource,
    RuleMatch,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::IntegrationError;
use crate::saas::sanitize_inert_text;

const MAX_IMPORT_ITEMS: usize = 2048;
const MAX_IMPORT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "exactness", rename_all = "snake_case")]
pub enum ImportExactness {
    Exact,
    Approximate { requires_replay: bool, note: String },
    Unconverted { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedItemReport {
    pub source_id: String,
    pub rule_id: Option<String>,
    pub exactness: ImportExactness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignHookEntry {
    pub event_name: String,
    pub command_preview: String,
    pub source_vendor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredSourceEntity {
    pub entity_id: String,
    pub source_vendor: String,
    pub kind: String,
    pub name: String,
    pub assurance: AssuranceLevel,
    pub provenance: ProvenanceSource,
    pub attributes: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOutcome {
    pub draft_pack: PolicyPack,
    pub report: Vec<ImportedItemReport>,
    pub foreign_hooks: Vec<ForeignHookEntry>,
    pub declared_sources: Vec<DeclaredSourceEntity>,
    pub unknown_fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompileTargetKind {
    OpenShellYaml,
    DefenseClawFragment,
    NumbatRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileTargetOutput {
    pub target: CompileTargetKind,
    pub compiled_rule_ids: Vec<String>,
    pub skipped_rule_ids: Vec<(String, String)>,
    pub artifact_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetThreatContext {
    pub principal_id: String,
    pub asset_criticality: String,
    pub business_unit: String,
    pub known_malicious_targets: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichedFinding {
    pub target: String,
    pub principal_id: String,
    pub asset_criticality: String,
    pub business_unit: String,
    pub threat_intel_matched: bool,
    pub priority_bump: u8,
}

pub fn import_claude_code_settings(raw_json: &str) -> Result<ImportOutcome, IntegrationError> {
    enforce_import_size(raw_json, "Claude settings JSON")?;
    let root: Value = serde_json::from_str(raw_json)
        .map_err(|e| IntegrationError::MalformedPayload(format!("Claude settings JSON: {e}")))?;
    let mut rules = Vec::new();
    let mut report = Vec::new();
    let mut hooks = Vec::new();

    if let Some(denies) = root
        .get("permissions")
        .and_then(|p| p.get("deny"))
        .and_then(Value::as_array)
    {
        for (idx, item) in denies.iter().take(MAX_IMPORT_ITEMS).enumerate() {
            let pat = item.as_str().unwrap_or("").trim();
            if pat.is_empty() {
                continue;
            }
            let rule_id = format!("import.claude.deny.{idx}");
            let is_path_or_host = !pat.contains('(') || pat.starts_with("WebFetch");
            let exactness = if is_path_or_host {
                ImportExactness::Exact
            } else {
                ImportExactness::Approximate {
                    requires_replay: true,
                    note: "tool command pattern imported as substring Watch rule".to_owned(),
                }
            };
            rules.push(build_watch_rule(&rule_id, "Claude Code imported deny", pat));
            report.push(ImportedItemReport {
                source_id: pat.to_owned(),
                rule_id: Some(rule_id),
                exactness,
            });
        }
    }
    collect_foreign_hooks(&root, "claude-code", &mut hooks);

    Ok(ImportOutcome {
        draft_pack: watch_pack("import-claude-code", "Claude Code Imported Rules", rules),
        report,
        foreign_hooks: hooks,
        declared_sources: Vec::new(),
        unknown_fields: BTreeMap::new(),
    })
}

pub fn import_codex_requirements(raw_toml: &str) -> Result<ImportOutcome, IntegrationError> {
    enforce_import_size(raw_toml, "Codex requirements TOML")?;
    let mut rules = Vec::new();
    let mut report = Vec::new();
    let mut unknown = BTreeMap::new();

    for (idx, raw_line) in raw_toml.lines().take(MAX_IMPORT_ITEMS).enumerate() {
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key.contains("deny") || key.contains("disallow") || key.contains("mcp") {
                let rule_id = format!("import.codex.{idx}");
                rules.push(build_watch_rule(&rule_id, "Codex requirement rule", val));
                report.push(ImportedItemReport {
                    source_id: format!("{key}={val}"),
                    rule_id: Some(rule_id),
                    exactness: if key.contains("mcp") || key.contains("host") {
                        ImportExactness::Exact
                    } else {
                        ImportExactness::Approximate {
                            requires_replay: true,
                            note: "command constraint requires replay verification".to_owned(),
                        }
                    },
                });
            } else {
                unknown.insert(key.to_owned(), Value::String(val.to_owned()));
            }
        }
    }

    Ok(ImportOutcome {
        draft_pack: watch_pack("import-codex", "Codex Requirements Draft", rules),
        report,
        foreign_hooks: Vec::new(),
        declared_sources: Vec::new(),
        unknown_fields: unknown,
    })
}

pub fn import_copilot_settings(raw_json: &str) -> Result<ImportOutcome, IntegrationError> {
    enforce_import_size(raw_json, "Copilot settings JSON")?;
    let root: Value = serde_json::from_str(raw_json)
        .map_err(|e| IntegrationError::MalformedPayload(format!("Copilot settings JSON: {e}")))?;
    let mut rules = Vec::new();
    let mut report = Vec::new();
    let mut hooks = Vec::new();

    if let Some(mcp_deny) = root.get("mcp_deny").and_then(Value::as_array) {
        for (idx, item) in mcp_deny.iter().take(MAX_IMPORT_ITEMS).enumerate() {
            if let Some(server) = item.as_str() {
                let rule_id = format!("import.copilot.mcp.{idx}");
                rules.push(build_watch_rule(
                    &rule_id,
                    "Copilot denied MCP server",
                    server,
                ));
                report.push(ImportedItemReport {
                    source_id: server.to_owned(),
                    rule_id: Some(rule_id),
                    exactness: ImportExactness::Exact,
                });
            }
        }
    }
    collect_foreign_hooks(&root, "copilot", &mut hooks);

    Ok(ImportOutcome {
        draft_pack: watch_pack("import-copilot", "Copilot Policy Draft", rules),
        report,
        foreign_hooks: hooks,
        declared_sources: Vec::new(),
        unknown_fields: BTreeMap::new(),
    })
}

pub fn parse_openshell_yaml(raw_yaml: &str) -> Result<ImportOutcome, IntegrationError> {
    enforce_import_size(raw_yaml, "OpenShell YAML")?;
    let val = parse_yaml(raw_yaml)
        .map_err(|e| IntegrationError::MalformedPayload(format!("OpenShell YAML: {e}")))?;
    let mut rules = Vec::new();
    let mut report = Vec::new();
    let mut unknown = BTreeMap::new();

    if let Some(map) = val.as_map() {
        for (k, v) in map {
            if matches!(
                k.as_str(),
                "filesystem" | "network" | "endpoints" | "deny_paths" | "deny_hosts"
            ) {
                for (idx, item) in v
                    .to_string_list()
                    .into_iter()
                    .take(MAX_IMPORT_ITEMS)
                    .enumerate()
                {
                    let rule_id = format!("import.openshell.{k}.{idx}");
                    rules.push(build_watch_rule(
                        &rule_id,
                        "OpenShell imported policy",
                        &item,
                    ));
                    report.push(ImportedItemReport {
                        source_id: item,
                        rule_id: Some(rule_id),
                        exactness: ImportExactness::Exact,
                    });
                }
            } else {
                unknown.insert(k.clone(), yaml_to_json(v));
            }
        }
    }

    Ok(ImportOutcome {
        draft_pack: watch_pack("import-openshell", "NVIDIA OpenShell Draft", rules),
        report,
        foreign_hooks: Vec::new(),
        declared_sources: Vec::new(),
        unknown_fields: unknown,
    })
}

pub fn parse_numbat_ndjson(
    raw_ndjson: &str,
) -> Result<Vec<DeclaredSourceEntity>, IntegrationError> {
    enforce_import_size(raw_ndjson, "Numbat NDJSON")?;
    let mut out = Vec::new();
    for (idx, line) in raw_ndjson.lines().take(MAX_IMPORT_ITEMS).enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|e| IntegrationError::MalformedPayload(format!("Numbat line {idx}: {e}")))?;
        let schema = val.get("schema").and_then(Value::as_str).unwrap_or("");
        if !schema.starts_with("0.5") && !schema.is_empty() {
            return Err(IntegrationError::MalformedPayload(format!(
                "unsupported Numbat schema `{schema}`"
            )));
        }
        let session_id = val
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("numbat-session");
        out.push(DeclaredSourceEntity {
            entity_id: format!("numbat-{idx}-{session_id}"),
            source_vendor: "numbat".to_owned(),
            kind: "reported_verdict".to_owned(),
            name: sanitize_inert_text(session_id, 96),
            assurance: AssuranceLevel::Al1Observed,
            provenance: ProvenanceSource::Claimed,
            attributes: BTreeMap::new(),
        });
    }
    Ok(out)
}

#[must_use]
pub fn compile_down_to_target(
    packs: &[PolicyPack],
    target: CompileTargetKind,
) -> CompileTargetOutput {
    let mut compiled = Vec::new();
    let mut skipped = Vec::new();
    let mut lines = Vec::new();

    let (d12_eligible, d12_skipped) = match compile_packs_with_options(
        packs,
        &grdr_model::KillSwitchState::Inactive,
        "",
        "",
        &CompileOptions::default(),
        jiff::Timestamp::UNIX_EPOCH,
    ) {
        Ok(bundle) => {
            let metas: Vec<_> = bundle.meta_by_policy_id.values().cloned().collect();
            let cd = compile_down_claude_code(packs, &metas);
            let ok_set: BTreeSet<String> = cd.compiled_rule_ids.into_iter().collect();
            let skip_map: BTreeMap<String, String> = cd
                .skipped
                .into_iter()
                .map(|s| (s.rule_id, format!("{:?}", s.reason)))
                .collect();
            (ok_set, skip_map)
        }
        Err(_) => (BTreeSet::new(), BTreeMap::new()),
    };

    for pack in packs {
        for rule in &pack.rules {
            if !rule.enabled || rule.mode == Mode::Off {
                continue;
            }
            if let Some(reason) = d12_skipped.get(&rule.id) {
                skipped.push((rule.id.clone(), reason.clone()));
                continue;
            }
            if !d12_eligible.contains(&rule.id) {
                skipped.push((rule.id.clone(), "d12_subset_ineligible".to_owned()));
                continue;
            }
            let unsupported_action = rule.matcher.action_classes.iter().any(|ac| {
                !matches!(
                    ac,
                    ActionClass::FileRead
                        | ActionClass::FileWrite
                        | ActionClass::FileDelete
                        | ActionClass::NetConnect
                        | ActionClass::NetRequest
                        | ActionClass::McpConnect
                        | ActionClass::McpCall
                )
            });
            if unsupported_action {
                skipped.push((rule.id.clone(), "unsupported_action_class".to_owned()));
                continue;
            }
            let targets: Vec<&str> = rule
                .matcher
                .target_prefixes
                .iter()
                .chain(rule.matcher.target_contains.iter())
                .map(String::as_str)
                .collect();
            if targets.is_empty() {
                skipped.push((rule.id.clone(), "no_static_path_or_host_match".to_owned()));
                continue;
            }
            compiled.push(rule.id.clone());
            let safe_rule_id = sanitize_inert_text(&rule.id, 64);
            for pat in targets {
                let escaped = escape_compiled_literal(pat);
                match target {
                    CompileTargetKind::OpenShellYaml => lines.push(format!("  - \"{escaped}\"")),
                    CompileTargetKind::DefenseClawFragment => {
                        lines.push(format!("deny_pattern = \"{escaped}\""))
                    }
                    CompileTargetKind::NumbatRule => lines.push(format!(
                        "forbid target matches \"{escaped}\" // {safe_rule_id}"
                    )),
                }
            }
        }
    }

    let header = match target {
        CompileTargetKind::OpenShellYaml => "deny_paths_and_hosts:\n",
        CompileTargetKind::DefenseClawFragment => "# DefenseClaw unconditional fragment\n",
        CompileTargetKind::NumbatRule => "# Numbat unconditional forbid subset\n",
    };
    CompileTargetOutput {
        target,
        compiled_rule_ids: compiled,
        skipped_rule_ids: skipped,
        artifact_text: format!("{header}{}", lines.join("\n")),
    }
}

#[must_use]
pub fn enrich_finding_context(
    target: &str,
    principal_id: &str,
    ctx: &AssetThreatContext,
) -> EnrichedFinding {
    let threat_intel_matched = ctx
        .known_malicious_targets
        .iter()
        .any(|ioc| target.contains(ioc.as_str()));
    let criticality_bump: u8 = match ctx.asset_criticality.as_str() {
        "critical" | "tier0" => 2,
        "high" => 1,
        _ => 0,
    };
    let priority_bump = if threat_intel_matched {
        criticality_bump.saturating_add(2)
    } else {
        criticality_bump
    };

    EnrichedFinding {
        target: target.to_owned(),
        principal_id: principal_id.to_owned(),
        asset_criticality: ctx.asset_criticality.clone(),
        business_unit: ctx.business_unit.clone(),
        threat_intel_matched,
        priority_bump,
    }
}

fn build_watch_rule(id: &str, title: &str, pattern: &str) -> PolicyRule {
    PolicyRule {
        id: id.to_owned(),
        title: title.to_owned(),
        description: "Imported in Watch mode pending operator replay verification".to_owned(),
        mode: Mode::Watch,
        min_grade: ApprovalGrade::G1,
        enabled: true,
        locked: false,
        matcher: RuleMatch {
            action_classes: vec![
                ActionClass::FileRead,
                ActionClass::NetRequest,
                ActionClass::McpConnect,
            ],
            target_prefixes: vec![pattern.to_owned()],
            target_contains: vec![pattern.to_owned()],
            agents: Vec::new(),
        },
        hits: 0,
        would_ask_hits: 0,
        would_block_hits: 0,
        reason_template: format!("Imported rule matched `{pattern}`"),
        cedar: None,
    }
}

fn watch_pack(id: &str, name: &str, rules: Vec<PolicyRule>) -> PolicyPack {
    PolicyPack {
        id: id.to_owned(),
        name: name.to_owned(),
        description: "Draft pack imported in Watch mode (P14)".to_owned(),
        version: "0.1.0-draft".to_owned(),
        channel: "organisation".to_owned(),
        rules,
        key_id: None,
        signature: None,
    }
}

fn enforce_import_size(raw: &str, label: &str) -> Result<(), IntegrationError> {
    if raw.len() > MAX_IMPORT_BYTES {
        return Err(IntegrationError::MalformedPayload(format!(
            "{label} exceeds {} byte import cap",
            MAX_IMPORT_BYTES
        )));
    }
    Ok(())
}

fn escape_compiled_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

fn collect_foreign_hooks(root: &Value, vendor: &str, out: &mut Vec<ForeignHookEntry>) {
    if let Some(hooks_obj) = root.get("hooks").and_then(Value::as_object) {
        for (event_name, val) in hooks_obj.iter().take(MAX_IMPORT_ITEMS) {
            out.push(ForeignHookEntry {
                event_name: sanitize_inert_text(event_name, 64),
                command_preview: sanitize_inert_text(&val.to_string(), 120),
                source_vendor: vendor.to_owned(),
            });
        }
    }
}

fn yaml_to_json(v: &YamlValue) -> Value {
    match v {
        YamlValue::Null => Value::Null,
        YamlValue::Bool(b) => Value::Bool(*b),
        YamlValue::Int(i) => Value::Number((*i).into()),
        YamlValue::Str(s) => Value::String(s.clone()),
        YamlValue::Seq(items) => Value::Array(items.iter().map(yaml_to_json).collect()),
        YamlValue::Map(m) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in m {
                obj.insert(k.clone(), yaml_to_json(val));
            }
            Value::Object(obj)
        }
    }
}
