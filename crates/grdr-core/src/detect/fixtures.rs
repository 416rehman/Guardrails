// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Unified Sigma detection fixture parser, field concreteness validator, and production engine test runner (`D-09`, Design 13 s.12).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use grdr_model::ActionClass;

pub use crate::detect::fixtures_eval::{
    evaluate_fixture_with_engine, run_detection_fixtures_with_engine,
    validate_positive_fixture_concrete,
};
use crate::detect::types::{DetectError, SigmaRule};
use crate::detect::yaml::{YamlValue, parse_yaml};

pub const UNIFIED_FIXTURE_FORMAT: &str = "grdr.detection-fixtures.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureEventPayload {
    pub fields: BTreeMap<String, String>,
    pub list_fields: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionFixtureSpec {
    pub id: String,
    pub rule_id: String,
    pub expect_match: bool,
    pub events: Vec<FixtureEventPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFixtureRef {
    pub rule_id: String,
    pub positive_fixture: String,
    pub negative_fixture: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureExecutionOutcome {
    pub fixture_id: String,
    pub rule_id: String,
    pub source_file: String,
    pub expect_match: bool,
    pub matched: bool,
    pub passed: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcreteFieldError {
    pub rule_id: String,
    pub fixture_id: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureSuiteReport {
    pub pack_id: String,
    pub total_rules: usize,
    pub total_fixtures: usize,
    pub passed_fixtures: usize,
    pub failed_fixtures: usize,
    pub results: Vec<FixtureExecutionOutcome>,
    pub concrete_errors: Vec<ConcreteFieldError>,
    pub rule_errors: Vec<String>,
}

/// Parses a `ActionClass` strictly by its canonical wire name (`file.write`, `config.change`, etc.).
pub fn parse_action_class_strict(raw: &str) -> Result<ActionClass, String> {
    match raw.trim() {
        "exec" => Ok(ActionClass::Exec),
        "file.read" => Ok(ActionClass::FileRead),
        "file.write" => Ok(ActionClass::FileWrite),
        "file.delete" => Ok(ActionClass::FileDelete),
        "net.connect" => Ok(ActionClass::NetConnect),
        "net.request" => Ok(ActionClass::NetRequest),
        "llm.request" => Ok(ActionClass::LlmRequest),
        "mcp.connect" => Ok(ActionClass::McpConnect),
        "mcp.call" => Ok(ActionClass::McpCall),
        "cred.use" => Ok(ActionClass::CredUse),
        "agent.spawn" => Ok(ActionClass::AgentSpawn),
        "config.change" => Ok(ActionClass::ConfigChange),
        "elevate" => Ok(ActionClass::Elevate),
        "ui.act" => Ok(ActionClass::UiAct),
        "data.flow" => Ok(ActionClass::DataFlow),
        other => Err(format!("unknown action_class `{other}`")),
    }
}

/// Parses a unified detection fixture YAML file (`format: grdr.detection-fixtures.v1`).
pub fn parse_detection_fixtures_yaml(
    raw: &str,
    expected_pack_id: Option<&str>,
    source_label: &str,
) -> Result<(String, Vec<DetectionFixtureSpec>), DetectError> {
    let doc = parse_yaml(raw)?;
    let fmt = doc
        .get("format")
        .and_then(YamlValue::as_str)
        .ok_or_else(|| DetectError::InvalidRule(format!("missing `format` in `{source_label}`")))?;
    if fmt != UNIFIED_FIXTURE_FORMAT {
        return Err(DetectError::InvalidRule(format!(
            "unsupported fixture format `{fmt}` in `{source_label}` (expected `{UNIFIED_FIXTURE_FORMAT}`)"
        )));
    }
    let pack_id = doc
        .get("pack_id")
        .and_then(YamlValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DetectError::InvalidRule(format!("missing `pack_id` in `{source_label}`")))?
        .to_owned();
    if let Some(exp) = expected_pack_id
        && pack_id != exp
    {
        return Err(DetectError::InvalidRule(format!(
            "fixture pack_id `{pack_id}` != expected `{exp}` in `{source_label}`"
        )));
    }
    let items = doc
        .get("fixtures")
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| {
            DetectError::InvalidRule(format!("missing `fixtures` sequence in `{source_label}`"))
        })?;

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let map = item.as_map().ok_or_else(|| {
            DetectError::InvalidRule(format!("fixture entry must be mapping in `{source_label}`"))
        })?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "id" | "rule_id" | "expect_match" | "payload" | "events" | "description"
            ) {
                return Err(DetectError::InvalidRule(format!(
                    "unexpected top-level key `{key}` in fixture inside `{source_label}` (must place fields inside `payload` or `events`)"
                )));
            }
        }
        let id = req_fixture_str(map, "id", source_label)?;
        let rule_id = req_fixture_str(map, "rule_id", &id)?;
        let expect_match = map
            .get("expect_match")
            .and_then(YamlValue::as_bool)
            .ok_or_else(|| {
                DetectError::InvalidRule(format!(
                    "missing boolean `expect_match` in fixture `{id}`"
                ))
            })?;

        let events = parse_fixture_events(map, &id)?;
        out.push(DetectionFixtureSpec {
            id,
            rule_id,
            expect_match,
            events,
        });
    }
    Ok((pack_id, out))
}

/// Extracts `x_grdr.rule_id` and `x_grdr.tests.{positive, negative}` from a Sigma rule YAML document.
pub fn parse_rule_test_refs(raw: &str, source_label: &str) -> Result<RuleFixtureRef, DetectError> {
    let doc = parse_yaml(raw)?;
    let x_grdr = doc.get("x_grdr").ok_or_else(|| {
        DetectError::InvalidRule(format!(
            "missing `x_grdr` metadata block in `{source_label}`"
        ))
    })?;
    let rule_id = x_grdr
        .get("rule_id")
        .and_then(YamlValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DetectError::InvalidRule(format!("missing `x_grdr.rule_id` in `{source_label}`"))
        })?
        .to_owned();
    let tests = x_grdr.get("tests").ok_or_else(|| {
        DetectError::InvalidRule(format!("missing `x_grdr.tests` in `{source_label}`"))
    })?;
    let positive_fixture = tests
        .get("positive")
        .and_then(YamlValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DetectError::InvalidRule(format!(
                "missing `x_grdr.tests.positive` in `{source_label}`"
            ))
        })?
        .to_owned();
    let negative_fixture = tests
        .get("negative")
        .and_then(YamlValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DetectError::InvalidRule(format!(
                "missing `x_grdr.tests.negative` in `{source_label}`"
            ))
        })?
        .to_owned();
    Ok(RuleFixtureRef {
        rule_id,
        positive_fixture,
        negative_fixture,
    })
}

/// Computes the sorted set of telemetry field names read by a Sigma rule (`detection` + `correlation`).
#[must_use]
pub fn compute_rule_read_fields(rule: &SigmaRule) -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    for block in rule.selections.values() {
        for pred in &block.predicates {
            fields.insert(pred.field.clone());
        }
    }
    if let Some(corr) = &rule.correlation {
        for field in &corr.group_by {
            fields.insert(field.clone());
        }
        if let Some(cf) = &corr.count_field {
            fields.insert(cf.clone());
        }
        if let Some(df) = &corr.distinct_field {
            fields.insert(df.clone());
        }
    }
    fields
}

fn req_fixture_str(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    label: &str,
) -> Result<String, DetectError> {
    map.get(key)
        .and_then(YamlValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| DetectError::InvalidRule(format!("missing `{key}` in `{label}`")))
}

fn parse_fixture_events(
    map: &BTreeMap<String, YamlValue>,
    fixture_id: &str,
) -> Result<Vec<FixtureEventPayload>, DetectError> {
    match (map.get("payload"), map.get("events")) {
        (Some(payload_val), None) => Ok(vec![parse_event_map(payload_val, fixture_id)?]),
        (None, Some(events_val)) => {
            let seq = events_val.as_seq().ok_or_else(|| {
                DetectError::InvalidRule(format!("`events` must be a sequence in `{fixture_id}`"))
            })?;
            if seq.is_empty() {
                return Err(DetectError::InvalidRule(format!(
                    "`events` cannot be empty in `{fixture_id}`"
                )));
            }
            let mut parsed = Vec::with_capacity(seq.len());
            for item in seq {
                parsed.push(parse_event_map(item, fixture_id)?);
            }
            Ok(parsed)
        }
        (Some(_), Some(_)) => Err(DetectError::InvalidRule(format!(
            "fixture `{fixture_id}` cannot specify both `payload` and `events`"
        ))),
        (None, None) => Err(DetectError::InvalidRule(format!(
            "fixture `{fixture_id}` must specify either `payload` or `events`"
        ))),
    }
}

fn parse_event_map(val: &YamlValue, fixture_id: &str) -> Result<FixtureEventPayload, DetectError> {
    let map = val.as_map().ok_or_else(|| {
        DetectError::InvalidRule(format!(
            "fixture payload must be a mapping in `{fixture_id}`"
        ))
    })?;
    let mut fields = BTreeMap::new();
    let mut list_fields = BTreeMap::new();
    for (k, v) in map {
        match v {
            YamlValue::Seq(seq) => {
                let mut list = Vec::with_capacity(seq.len());
                for elem in seq {
                    let s = yaml_scalar_str(elem).ok_or_else(|| {
                        DetectError::InvalidRule(format!(
                            "non-scalar list item for field `{k}` in fixture `{fixture_id}`"
                        ))
                    })?;
                    list.push(s);
                }
                list_fields.insert(k.clone(), list);
            }
            other => {
                let s = yaml_scalar_str(other).ok_or_else(|| {
                    DetectError::InvalidRule(format!(
                        "unsupported value for field `{k}` in fixture `{fixture_id}`"
                    ))
                })?;
                fields.insert(k.clone(), s);
            }
        }
    }
    Ok(FixtureEventPayload {
        fields,
        list_fields,
    })
}

fn yaml_scalar_str(v: &YamlValue) -> Option<String> {
    match v {
        YamlValue::Str(s) => Some(s.clone()),
        YamlValue::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        YamlValue::Int(i) => Some(i.to_string()),
        YamlValue::Null | YamlValue::Seq(_) | YamlValue::Map(_) => None,
    }
}
