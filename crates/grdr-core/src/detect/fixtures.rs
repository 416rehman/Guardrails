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
use grdr_discover::yaml::{YamlValue, parse_yaml};

pub const UNIFIED_FIXTURE_FORMAT: &str = "grdr.detection-fixtures.v1";
/// Shipped flat shape: event fields sit beside `id`, `rule_id` and `expect_match`; a sequence uses `events`.
pub const FLAT_FIXTURE_FORMAT: &str = "grdr.detection-fixtures-ext.v1";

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

/// Parses an `ActionClass` strictly by its canonical wire name (`file.write`, `config.change`, etc.).
pub fn parse_action_class_strict(raw: &str) -> Result<ActionClass, String> {
    let name = raw.trim();
    serde_json::from_value(serde_json::Value::String(name.to_owned()))
        .map_err(|_| format!("unknown action_class `{name}`"))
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
    let flat = fmt == FLAT_FIXTURE_FORMAT;
    if !flat && fmt != UNIFIED_FIXTURE_FORMAT {
        return Err(DetectError::InvalidRule(format!(
            "unsupported fixture format `{fmt}` in `{source_label}` (expected `{UNIFIED_FIXTURE_FORMAT}` or `{FLAT_FIXTURE_FORMAT}`)"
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
        for key in map.keys().filter(|_| !flat || map.contains_key("events")) {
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

        let events = if flat && !map.contains_key("events") {
            vec![parse_flat_event(map, &id)?]
        } else {
            parse_fixture_events(map, &id)?
        };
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

fn parse_flat_event(
    map: &BTreeMap<String, YamlValue>,
    fixture_id: &str,
) -> Result<FixtureEventPayload, DetectError> {
    let fields: BTreeMap<String, YamlValue> = map
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "id" | "rule_id" | "expect_match" | "description"
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    parse_event_map(&YamlValue::Map(fields), fixture_id)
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

#[cfg(test)]
mod tests {
    use super::{parse_action_class_strict, parse_detection_fixtures_yaml};

    fn check(cond: bool, what: &str) -> Result<(), String> {
        if cond {
            Ok(())
        } else {
            Err(format!("expected {what}"))
        }
    }
    use grdr_model::ActionClass;

    #[test]
    fn action_class_names_follow_the_model_wire_names() {
        assert_eq!(
            parse_action_class_strict(" file.write "),
            Ok(ActionClass::FileWrite)
        );
        assert_eq!(
            parse_action_class_strict("config.change"),
            Ok(ActionClass::ConfigChange)
        );
        assert_eq!(parse_action_class_strict("exec"), Ok(ActionClass::Exec));
        assert!(parse_action_class_strict("config.scan").is_err());
        assert!(parse_action_class_strict("FileWrite").is_err());
    }

    #[test]
    fn shipped_flat_fixtures_parse_as_single_events_and_sequences() -> Result<(), String> {
        let raw = "format: grdr.detection-fixtures-ext.v1\npack_id: p\nfixtures:\n  - id: a\n    rule_id: r\n    expect_match: true\n    action_class: exec\n    target.classes: [x, y]\n  - id: b\n    rule_id: r\n    expect_match: false\n    events:\n      - { action_class: exec }\n      - { action_class: file.read }\n";
        let (pack_id, specs) =
            parse_detection_fixtures_yaml(raw, Some("p"), "flat").map_err(|e| e.to_string())?;
        check(pack_id == "p", "pack id")?;
        check(specs.len() == 2, "two fixtures")?;
        check(specs[0].events.len() == 1, "one event")?;
        check(
            specs[0].events[0]
                .fields
                .get("action_class")
                .map(String::as_str)
                == Some("exec"),
            "action_class field",
        )?;
        check(
            specs[0].events[0]
                .list_fields
                .get("target.classes")
                .map(Vec::len)
                == Some(2),
            "list field",
        )?;
        check(
            !specs[0].events[0].fields.contains_key("rule_id"),
            "rule_id is not an event field",
        )?;
        check(specs[1].events.len() == 2, "sequence of two")?;
        Ok(())
    }
}
