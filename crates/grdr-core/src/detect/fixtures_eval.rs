// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Concrete field validation and production engine fixture evaluation (`D-09`, Design 13 s.12).

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;

use grdr_model::{ActionClass, Mode, ProvenanceSource};

use crate::detect::engine::SigmaDetectionEngine;
use crate::detect::eval::{compile_sigma_rule, eval_compiled_selection};
use crate::detect::fixtures::{
    ConcreteFieldError, DetectionFixtureSpec, FixtureEventPayload, FixtureExecutionOutcome,
    FixtureSuiteReport, RuleFixtureRef, parse_action_class_strict, parse_rule_test_refs,
};
use crate::detect::types::{
    DetectError, DetectOutput, DetectionEngine as _, EventView, HostProfile, SigmaModifier,
    SigmaRule, SigmaStatus, VerifiedDetectionContent,
};

const DEFAULT_BASE_TS_SEC: i64 = 1_700_000_000;
const DEFAULT_FIXTURE_SESSION_PREFIX: &str = "fix-sess";
const DEFAULT_FIXTURE_ROOT_PREFIX: &str = "fix-root";
const DEFAULT_FIXTURE_ORG: &str = "default";
const DEFAULT_FIXTURE_DEVICE_ID: &str = "dev-fixture-1";
const DEFAULT_FIXTURE_DEVICE_NAME: &str = "host-fixture-1";
const DEFAULT_FIXTURE_AGENT: &str = "claude-code";

/// Verifies every constrained field in matched positive selections has a concrete non-wildcard value.
pub fn validate_positive_fixture_concrete(
    rule: &SigmaRule,
    pos: &DetectionFixtureSpec,
    host: &HostProfile,
) -> Result<(), String> {
    let compiled = compile_sigma_rule(rule, host).map_err(|e| e.to_string())?;
    let mut any_matched_selection = false;
    let mut checked_fields = BTreeSet::new();
    let mut concrete_values: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for ev_payload in &pos.events {
        for (k, v) in &ev_payload.fields {
            concrete_values
                .entry(k.clone())
                .or_default()
                .push(v.clone());
        }
        for (k, vs) in &ev_payload.list_fields {
            concrete_values
                .entry(k.clone())
                .or_default()
                .extend(vs.iter().cloned());
        }
    }

    for (idx, ev_payload) in pos.events.iter().enumerate() {
        let ev = match build_event_view(rule, &pos.id, idx, ev_payload) {
            Ok(built) => built,
            Err(_) => continue,
        };
        let mut list_refs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (k, vs) in &ev_payload.list_fields {
            list_refs.insert(k.as_str(), vs.iter().map(String::as_str).collect());
        }
        let view = ev.as_view(&list_refs);
        for (sel_name, compiled_sel) in &compiled.selections {
            if eval_compiled_selection(compiled_sel, &view)
                && let Some(raw_sel) = rule.selections.get(sel_name)
            {
                any_matched_selection = true;
                for pred in &raw_sel.predicates {
                    if !pred.modifiers.contains(&SigmaModifier::Exists) {
                        checked_fields.insert(pred.field.clone());
                    }
                }
            }
        }
    }

    if !any_matched_selection {
        return Err(format!(
            "positive fixture `{}` satisfied no selection block in `{}`",
            pos.id, rule.rule_id
        ));
    }

    for field in checked_fields {
        let Some(vals) = concrete_values.get(&field) else {
            return Err(format!(
                "positive fixture `{}` missing constrained field `{field}` for rule `{}`",
                pos.id, rule.rule_id
            ));
        };
        let has_concrete = vals
            .iter()
            .any(|v| !v.trim().is_empty() && !v.contains('*') && !v.contains('?'));
        if !has_concrete {
            return Err(format!(
                "positive fixture `{}` field `{field}` uses empty or wildcard value in rule `{}`",
                pos.id, rule.rule_id
            ));
        }
    }
    Ok(())
}

/// Executes all rules and fixtures through production `SigmaDetectionEngine`.
pub fn run_detection_fixtures_with_engine(
    raw_rules: &[(String, String)],
    fixtures_by_file: &[(String, Vec<DetectionFixtureSpec>)],
    pack_id: &str,
    pack_version: &str,
    host: &HostProfile,
) -> Result<FixtureSuiteReport, DetectError> {
    let mut raw_yaml = Vec::with_capacity(raw_rules.len());
    let mut refs_by_rule: BTreeMap<String, RuleFixtureRef> = BTreeMap::new();
    let mut rule_errors = Vec::new();

    for (label, raw) in raw_rules {
        raw_yaml.push(raw.clone());
        match parse_rule_test_refs(raw, label) {
            Ok(refs) => {
                if refs_by_rule.insert(refs.rule_id.clone(), refs).is_some() {
                    rule_errors.push(format!("duplicate detection rule_id in `{label}`"));
                }
            }
            Err(err) => rule_errors.push(err.to_string()),
        }
    }

    let content = VerifiedDetectionContent {
        pack_id: pack_id.to_owned(),
        version: pack_version.to_owned(),
        raw_rules_yaml: raw_yaml,
        pack_mode: Mode::Watch,
    };
    let (_, report) = SigmaDetectionEngine::load_for_replay(&content, BTreeMap::new(), host)?;
    for skipped in &report.skipped_rules {
        rule_errors.push(format!(
            "rule `{}` failed to load: {}",
            skipped.rule_id, skipped.reason
        ));
    }

    let mut overrides = BTreeMap::new();
    let (mut probe_engine, _) =
        SigmaDetectionEngine::load_for_replay(&content, BTreeMap::new(), host)?;
    let loaded_rules: Vec<SigmaRule> = probe_engine.loaded_rules().cloned().collect();
    for r in &loaded_rules {
        overrides.insert(r.rule_id.clone(), Mode::Watch);
    }
    let (mut engine, _) = SigmaDetectionEngine::load_for_replay(&content, overrides, host)?;
    probe_engine.reset_runtime_state();

    let mut rules_by_id: BTreeMap<String, SigmaRule> = BTreeMap::new();
    for rule in loaded_rules {
        rules_by_id.insert(rule.rule_id.clone(), rule);
    }

    let mut seen_fixture_ids = BTreeSet::new();
    let mut flat_fixtures: Vec<(&str, &DetectionFixtureSpec)> = Vec::new();
    for (file_label, list) in fixtures_by_file {
        for fix in list {
            if !seen_fixture_ids.insert(fix.id.clone()) {
                rule_errors.push(format!(
                    "duplicate fixture id `{}` in `{file_label}`",
                    fix.id
                ));
            }
            flat_fixtures.push((file_label.as_str(), fix));
        }
    }

    let fix_map: BTreeMap<&str, (&str, &DetectionFixtureSpec)> = flat_fixtures
        .iter()
        .map(|(src, f)| (f.id.as_str(), (*src, *f)))
        .collect();

    let mut concrete_errors = Vec::new();
    for (rule_id, refs) in &refs_by_rule {
        let Some(rule) = rules_by_id.get(rule_id) else {
            rule_errors.push(format!(
                "rule `{rule_id}` is not loaded in detection engine"
            ));
            continue;
        };
        if let Some((_, pos)) = fix_map.get(refs.positive_fixture.as_str()) {
            if pos.rule_id != *rule_id || !pos.expect_match {
                rule_errors.push(format!(
                    "positive fixture `{}` metadata mismatch for rule `{rule_id}`",
                    pos.id
                ));
            }
            if let Err(err) = validate_positive_fixture_concrete(rule, pos, host) {
                concrete_errors.push(ConcreteFieldError {
                    rule_id: rule_id.clone(),
                    fixture_id: pos.id.clone(),
                    message: err,
                });
            }
        } else {
            rule_errors.push(format!(
                "missing positive fixture `{}` declared by rule `{rule_id}`",
                refs.positive_fixture
            ));
        }
        if let Some((_, neg)) = fix_map.get(refs.negative_fixture.as_str()) {
            if neg.rule_id != *rule_id || neg.expect_match {
                rule_errors.push(format!(
                    "negative fixture `{}` metadata mismatch for rule `{rule_id}`",
                    neg.id
                ));
            }
        } else {
            rule_errors.push(format!(
                "missing negative fixture `{}` declared by rule `{rule_id}`",
                refs.negative_fixture
            ));
        }
    }

    let mut results = Vec::with_capacity(flat_fixtures.len());
    let mut passed_fixtures = 0_usize;
    let mut failed_fixtures = 0_usize;

    for (src, fix) in flat_fixtures {
        let outcome = match rules_by_id.get(&fix.rule_id) {
            Some(rule) => evaluate_fixture_with_engine(&mut engine, rule, fix, src),
            None => FixtureExecutionOutcome {
                fixture_id: fix.id.clone(),
                rule_id: fix.rule_id.clone(),
                source_file: src.to_owned(),
                expect_match: fix.expect_match,
                matched: false,
                passed: false,
                detail: Some(format!(
                    "rule `{}` referenced by fixture `{}` does not exist in pack",
                    fix.rule_id, fix.id
                )),
            },
        };
        if outcome.passed {
            passed_fixtures = passed_fixtures.saturating_add(1);
        } else {
            failed_fixtures = failed_fixtures.saturating_add(1);
        }
        results.push(outcome);
    }

    Ok(FixtureSuiteReport {
        pack_id: pack_id.to_owned(),
        total_rules: raw_rules.len(),
        total_fixtures: results.len(),
        passed_fixtures,
        failed_fixtures,
        results,
        concrete_errors,
        rule_errors,
    })
}

/// Evaluates one fixture (single event or ordered sequence) using production `SigmaDetectionEngine`.
pub fn evaluate_fixture_with_engine(
    engine: &mut SigmaDetectionEngine,
    rule: &SigmaRule,
    fixture: &DetectionFixtureSpec,
    source_file: &str,
) -> FixtureExecutionOutcome {
    engine.reset_runtime_state();
    let mut out = DetectOutput::default();
    for (idx, ev_payload) in fixture.events.iter().enumerate() {
        let built = match build_event_view(rule, &fixture.id, idx, ev_payload) {
            Ok(b) => b,
            Err(err) => {
                return FixtureExecutionOutcome {
                    fixture_id: fixture.id.clone(),
                    rule_id: rule.rule_id.clone(),
                    source_file: source_file.to_owned(),
                    expect_match: fixture.expect_match,
                    matched: false,
                    passed: false,
                    detail: Some(format!(
                        "rule `{}` fixture `{}` invalid event[{idx}]: {err}",
                        rule.rule_id, fixture.id
                    )),
                };
            }
        };
        let mut list_refs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (k, vs) in &ev_payload.list_fields {
            list_refs.insert(k.as_str(), vs.iter().map(String::as_str).collect());
        }
        let view = built.as_view(&list_refs);
        engine.on_event(&view, &mut out);
    }

    let matched = out
        .finding_dispositions
        .iter()
        .any(|d| d.rule_id == rule.rule_id)
        || (rule.status == SigmaStatus::Deprecated
            && out.experimental_hits.contains_key(&rule.rule_id));
    let passed = matched == fixture.expect_match;
    let detail = if passed {
        None
    } else {
        Some(format!(
            "rule `{}` fixture `{}` expected match={} but engine produced match={}",
            rule.rule_id, fixture.id, fixture.expect_match, matched
        ))
    };
    FixtureExecutionOutcome {
        fixture_id: fixture.id.clone(),
        rule_id: rule.rule_id.clone(),
        source_file: source_file.to_owned(),
        expect_match: fixture.expect_match,
        matched,
        passed,
        detail,
    }
}

struct OwnedEventParts {
    event_id: String,
    session_id: String,
    root_session_id: String,
    organisation_id: String,
    device_id: String,
    device_name: String,
    agent_name: String,
    observed_at: Timestamp,
    action_class: ActionClass,
    category: String,
    service: String,
    target: String,
    provenance_grade: u8,
    fields: BTreeMap<String, String>,
}

impl OwnedEventParts {
    fn as_view<'a>(&'a self, list_refs: &'a BTreeMap<&'a str, Vec<&'a str>>) -> EventView<'a> {
        let mut fields = BTreeMap::new();
        for (k, v) in &self.fields {
            fields.insert(k.as_str(), v.as_str());
        }
        EventView {
            event_id: &self.event_id,
            session_id: &self.session_id,
            root_session_id: &self.root_session_id,
            organisation_id: &self.organisation_id,
            device_id: &self.device_id,
            device_name: &self.device_name,
            agent_name: &self.agent_name,
            observed_at: self.observed_at,
            action_class: self.action_class,
            category: &self.category,
            service: &self.service,
            target: &self.target,
            provenance_grade: self.provenance_grade,
            fields,
            list_fields: list_refs.clone(),
        }
    }
}

fn build_event_view(
    rule: &SigmaRule,
    fixture_id: &str,
    idx: usize,
    payload: &FixtureEventPayload,
) -> Result<OwnedEventParts, String> {
    let action_class = match payload.fields.get("action_class") {
        Some(raw) => parse_action_class_strict(raw)?,
        None => ActionClass::Exec,
    };
    let provenance_grade = match payload.fields.get("provenance_grade") {
        Some(raw) => raw
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("invalid provenance_grade `{raw}`"))?,
        None => ProvenanceSource::Observed.evidence_grade(),
    };
    let offset_secs = match payload.fields.get("offset_secs") {
        Some(raw) => raw
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("invalid offset_secs `{raw}`"))?,
        None => i64::try_from(idx).unwrap_or(0),
    };
    let sec = DEFAULT_BASE_TS_SEC.saturating_add(offset_secs);
    let observed_at = Timestamp::from_second(sec).map_err(|e| e.to_string())?;

    let category = payload.fields.get("category").cloned().unwrap_or_else(|| {
        rule.logsource
            .category
            .as_deref()
            .unwrap_or("any")
            .to_owned()
    });
    let service = payload.fields.get("service").cloned().unwrap_or_else(|| {
        rule.logsource
            .service
            .as_deref()
            .unwrap_or("any")
            .to_owned()
    });

    let event_id = payload
        .fields
        .get("event_id")
        .cloned()
        .unwrap_or_else(|| format!("{fixture_id}#{idx}"));
    let session_id = payload
        .fields
        .get("session_id")
        .cloned()
        .unwrap_or_else(|| format!("{DEFAULT_FIXTURE_SESSION_PREFIX}-{fixture_id}"));
    let root_session_id = payload
        .fields
        .get("root_session_id")
        .or_else(|| payload.fields.get("session.root"))
        .cloned()
        .unwrap_or_else(|| format!("{DEFAULT_FIXTURE_ROOT_PREFIX}-{fixture_id}"));
    let organisation_id = payload
        .fields
        .get("organisation_id")
        .cloned()
        .unwrap_or_else(|| DEFAULT_FIXTURE_ORG.to_owned());
    let device_id = payload
        .fields
        .get("device_id")
        .cloned()
        .unwrap_or_else(|| DEFAULT_FIXTURE_DEVICE_ID.to_owned());
    let device_name = payload
        .fields
        .get("device_name")
        .cloned()
        .unwrap_or_else(|| DEFAULT_FIXTURE_DEVICE_NAME.to_owned());
    let agent_name = payload
        .fields
        .get("agent_name")
        .cloned()
        .unwrap_or_else(|| DEFAULT_FIXTURE_AGENT.to_owned());
    let target = payload.fields.get("target").cloned().unwrap_or_default();

    Ok(OwnedEventParts {
        event_id,
        session_id,
        root_session_id,
        organisation_id,
        device_id,
        device_name,
        agent_name,
        observed_at,
        action_class,
        category,
        service,
        target,
        provenance_grade,
        fields: payload.fields.clone(),
    })
}
