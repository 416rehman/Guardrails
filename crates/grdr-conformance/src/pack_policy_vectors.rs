// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Execution of Essentials Cedar policy vectors through the `grdr_core::policy::evaluate` Cedar 4.x engine.

use std::path::Path;

use grdr_core::policy::{compile_cedar_pack_from_sources, evaluate};
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, KillSwitchState, Verdict};
use jiff::Timestamp;

use crate::ConformanceError;
use crate::pack_manifest::{conf_err, read_regular_text, unquote};

#[derive(Debug, Clone, PartialEq, Eq)]
struct EssentialsVectorSpec {
    id: String,
    expect_verdict: Verdict,
    expect_rule: Option<String>,
    action: ActionClass,
    target: String,
}

pub fn execute_essentials_vectors(
    pack_toml: &str,
    cedar_source: &str,
    vectors_path: &Path,
) -> Result<usize, ConformanceError> {
    let pack = compile_cedar_pack_from_sources(pack_toml, cedar_source)
        .map_err(|e| conf_err("ess-vectors", &e.to_string()))?;
    let vectors_raw = read_regular_text(vectors_path)?;
    let vectors = parse_essentials_vectors_yaml(&vectors_raw)?;
    if vectors.is_empty() {
        return Err(conf_err(
            "ess-vectors",
            "essentials-vectors.yaml contains zero test vectors",
        ));
    }

    let now = Timestamp::from_second(1_750_000_000).unwrap_or(Timestamp::UNIX_EPOCH);
    let packs = [pack];
    for vec_item in &vectors {
        let attempt = ActionAttempt {
            id: vec_item.id.clone(),
            session_id: "sess-pack-conformance".into(),
            device_id: "dev-pack-conformance".into(),
            device_name: "pack-runner".into(),
            agent_name: "claude-code".into(),
            action_class: vec_item.action,
            control_point: ControlPoint::Hook,
            target: vec_item.target.clone(),
            summary: vec_item.id.clone(),
            timestamp: now,
            ..Default::default()
        };
        let receipt = evaluate(&attempt, &packs, &[], &KillSwitchState::Inactive, now);
        if receipt.verdict != vec_item.expect_verdict {
            return Err(conf_err(
                "ess-vectors",
                &format!(
                    "vector `{}` expected {:?}, got {:?} (rule={:?}, reason={})",
                    vec_item.id,
                    vec_item.expect_verdict,
                    receipt.verdict,
                    receipt.rule_id,
                    receipt.reason
                ),
            ));
        }
        if let Some(expected_rule) = vec_item.expect_rule.as_deref()
            && receipt.rule_id.as_deref() != Some(expected_rule)
        {
            return Err(conf_err(
                "ess-vectors",
                &format!(
                    "vector `{}` expected rule `{expected_rule}`, got `{:?}` (reason={})",
                    vec_item.id, receipt.rule_id, receipt.reason
                ),
            ));
        }
    }
    Ok(vectors.len())
}

fn parse_essentials_vectors_yaml(raw: &str) -> Result<Vec<EssentialsVectorSpec>, ConformanceError> {
    let mut items = Vec::new();
    let mut cur_id = String::new();
    let mut cur_verdict: Option<Verdict> = None;
    let mut cur_rule: Option<String> = None;
    let mut cur_action: Option<ActionClass> = None;
    let mut cur_target = String::new();

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- id:") {
            if !cur_id.is_empty() {
                items.push(finish_vector(
                    &mut cur_id,
                    &mut cur_verdict,
                    &mut cur_rule,
                    &mut cur_action,
                    &mut cur_target,
                )?);
            }
            cur_id = unquote(rest);
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            match k.trim() {
                "expect_verdict" => {
                    cur_verdict = Some(match unquote(v).as_str() {
                        "Allow" => Verdict::Allow,
                        "Deny" => Verdict::Deny,
                        "StepUp" => Verdict::StepUp,
                        other => {
                            return Err(conf_err("ess-vectors", &format!("bad verdict `{other}`")));
                        }
                    });
                }
                "expect_rule" => cur_rule = Some(unquote(v)),
                "action" => cur_action = Some(ActionClass::from_name(&unquote(v))),
                "target" => cur_target = unquote(v),
                _ => {}
            }
        }
    }
    if !cur_id.is_empty() {
        items.push(finish_vector(
            &mut cur_id,
            &mut cur_verdict,
            &mut cur_rule,
            &mut cur_action,
            &mut cur_target,
        )?);
    }
    Ok(items)
}

fn finish_vector(
    id: &mut String,
    verdict: &mut Option<Verdict>,
    rule: &mut Option<String>,
    action: &mut Option<ActionClass>,
    target: &mut String,
) -> Result<EssentialsVectorSpec, ConformanceError> {
    Ok(EssentialsVectorSpec {
        id: std::mem::take(id),
        expect_verdict: verdict
            .take()
            .ok_or_else(|| conf_err("ess-vectors", "vector missing expect_verdict"))?,
        expect_rule: rule.take(),
        action: action
            .take()
            .ok_or_else(|| conf_err("ess-vectors", "vector missing action"))?,
        target: std::mem::take(target),
    })
}
