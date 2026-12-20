// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Benign corpus replay, fixture execution orchestration, and optional pack signature verification (`Design 13 s.12`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use grdr_model::{ActionClass, Mode, ProvenanceSource};

use crate::analyze::pack_io::{
    classify_optional_regular_file, cli_limits, read_bounded_regular_text,
};
use crate::detect::engine::SigmaDetectionEngine;
use crate::detect::fixtures::{
    DetectionFixtureSpec, parse_action_class_strict, run_detection_fixtures_with_engine,
};
use crate::detect::pack_lint::{CheckOutcome, CheckStatus, LintDiagnostic};
use crate::detect::pack_sig::load_signed_detection_pack_from_dir;
use crate::detect::types::{
    DetectOutput, DetectionEngine as _, EventView, HostProfile, LoadReport, SigmaRule, SigmaStatus,
};

const BYTES_PER_MIB: u64 = 1_048_576;

pub(crate) fn verify_optional_signature(
    pack_dir: &Path,
    pack_id: &str,
    explicit_trust_roots: Option<&Path>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> (CheckOutcome, Option<BTreeSet<String>>) {
    let mut fail = |file: &str, message: String| {
        diagnostics.push(LintDiagnostic {
            check: "pack_signature".into(),
            rule_id: None,
            file: Some(file.to_owned()),
            message: message.clone(),
        });
        (
            CheckOutcome {
                id: "pack_signature".into(),
                name: "Pack signature verifies against trust roots".into(),
                status: CheckStatus::Fail,
                summary: message,
                reason: None,
            },
            None,
        )
    };
    let sig_path = pack_dir.join("signature.json");
    match classify_optional_regular_file(&sig_path) {
        Ok(true) => {}
        Ok(false) => {
            return (
                CheckOutcome {
                    id: "pack_signature".into(),
                    name: "Pack signature verifies against trust roots".into(),
                    status: CheckStatus::NotRun,
                    summary: "not run".into(),
                    reason: Some("pack is unsigned (no signature.json)".into()),
                },
                None,
            );
        }
        Err(err) => return fail("signature.json", err),
    }
    let resolved = match resolve_pack_trust_roots(pack_dir, explicit_trust_roots) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                CheckOutcome {
                    id: "pack_signature".into(),
                    name: "Pack signature verifies against trust roots".into(),
                    status: CheckStatus::NotRun,
                    summary: "not run".into(),
                    reason: Some(
                        "signature.json is present but no trust-roots.toml was supplied via --trust-roots or parent directory"
                            .into(),
                    ),
                },
                None,
            );
        }
        Err(err) => return fail("trust-roots.toml", err),
    };
    let (tr_path, is_explicit) = resolved;
    match load_signed_detection_pack_from_dir(pack_dir, &tr_path, pack_id, Mode::Watch) {
        Ok((_, verified)) => {
            let summary = if is_explicit {
                format!("verified by `{}`", verified.signer_ref)
            } else {
                format!(
                    "verified by `{}` (implicit sibling trust-roots.toml; pass --trust-roots to pin explicitly)",
                    verified.signer_ref
                )
            };
            (
                CheckOutcome {
                    id: "pack_signature".into(),
                    name: "Pack signature verifies against trust roots".into(),
                    status: CheckStatus::Pass,
                    summary,
                    reason: None,
                },
                Some(verified.verified_rule_sha256s),
            )
        }
        Err(err) => fail("signature.json", err.to_string()),
    }
}

fn resolve_pack_trust_roots(
    pack_dir: &Path,
    explicit: Option<&Path>,
) -> Result<Option<(PathBuf, bool)>, String> {
    if let Some(p) = explicit {
        if !classify_optional_regular_file(p)? {
            return Err(format!("trust roots file `{}` does not exist", p.display()));
        }
        return Ok(Some((p.to_path_buf(), true)));
    }
    let Some(candidate) = pack_dir.parent().map(|p| p.join("trust-roots.toml")) else {
        return Ok(None);
    };
    if classify_optional_regular_file(&candidate)? {
        Ok(Some((candidate, false)))
    } else {
        Ok(None)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_fixture_outcomes(
    engine: &mut SigmaDetectionEngine,
    load_report: &LoadReport,
    parsed_rules: &[(String, SigmaRule)],
    fixture_files: &[(String, PathBuf, String)],
    raw_pairs: &[(String, String)],
    parsed_fixtures: &[(String, Vec<DetectionFixtureSpec>)],
    fixture_parse_errors: &[(String, String)],
    pack_id: &str,
    host: &HostProfile,
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> (CheckOutcome, CheckOutcome) {
    if fixture_files.is_empty() {
        for (_, r) in parsed_rules {
            diagnostics.push(LintDiagnostic {
                check: "fixtures_pass".into(),
                rule_id: Some(r.rule_id.clone()),
                file: rule_files_by_id.get(&r.rule_id).cloned(),
                message: "pack has no fixture files under tests/".into(),
            });
        }
        return (
            CheckOutcome {
                id: "fixtures_pass".into(),
                name: "Positive and near-miss negative fixtures pass".into(),
                status: CheckStatus::Fail,
                summary: "no fixture YAML files found under tests/".into(),
                reason: None,
            },
            CheckOutcome {
                id: "concrete_field_values".into(),
                name: "Every constrained field has a concrete value in a positive fixture".into(),
                status: CheckStatus::Fail,
                summary: "no positive fixtures available to verify field concreteness".into(),
                reason: None,
            },
        );
    }
    if !fixture_parse_errors.is_empty() {
        for (rel, err) in fixture_parse_errors {
            diagnostics.push(LintDiagnostic {
                check: "fixtures_pass".into(),
                rule_id: None,
                file: Some(rel.clone()),
                message: err.clone(),
            });
        }
        return (
            CheckOutcome {
                id: "fixtures_pass".into(),
                name: "Positive and near-miss negative fixtures pass".into(),
                status: CheckStatus::Fail,
                summary: format!(
                    "{} fixture file(s) failed to parse",
                    fixture_parse_errors.len()
                ),
                reason: None,
            },
            CheckOutcome {
                id: "concrete_field_values".into(),
                name: "Every constrained field has a concrete value in a positive fixture".into(),
                status: CheckStatus::Fail,
                summary: "fixture parsing failed".into(),
                reason: None,
            },
        );
    }

    let report = run_detection_fixtures_with_engine(
        engine,
        load_report,
        raw_pairs,
        parsed_fixtures,
        pack_id,
        host,
    );
    let mut check2_fail = !report.rule_errors.is_empty() || report.failed_fixtures > 0;
    for err in &report.rule_errors {
        diagnostics.push(LintDiagnostic {
            check: "fixtures_pass".into(),
            rule_id: None,
            file: None,
            message: err.clone(),
        });
    }
    for res in &report.results {
        if !res.passed {
            check2_fail = true;
            diagnostics.push(LintDiagnostic {
                check: "fixtures_pass".into(),
                rule_id: Some(res.rule_id.clone()),
                file: Some(res.source_file.clone()),
                message: res
                    .detail
                    .clone()
                    .unwrap_or_else(|| format!("fixture `{}` failed", res.fixture_id)),
            });
        }
    }
    let check3_fail = !report.concrete_errors.is_empty();
    for err in &report.concrete_errors {
        diagnostics.push(LintDiagnostic {
            check: "concrete_field_values".into(),
            rule_id: Some(err.rule_id.clone()),
            file: rule_files_by_id.get(&err.rule_id).cloned(),
            message: err.message.clone(),
        });
    }

    (
        CheckOutcome {
            id: "fixtures_pass".into(),
            name: "Positive and near-miss negative fixtures pass".into(),
            status: if check2_fail {
                CheckStatus::Fail
            } else {
                CheckStatus::Pass
            },
            summary: format!(
                "{}/{} fixtures passed",
                report.passed_fixtures, report.total_fixtures
            ),
            reason: None,
        },
        CheckOutcome {
            id: "concrete_field_values".into(),
            name: "Every constrained field has a concrete value in a positive fixture".into(),
            status: if check3_fail {
                CheckStatus::Fail
            } else {
                CheckStatus::Pass
            },
            summary: if check3_fail {
                format!(
                    "{} field concreteness failure(s)",
                    report.concrete_errors.len()
                )
            } else {
                "all constrained fields have concrete positive values".into()
            },
            reason: None,
        },
    )
}

pub(crate) fn check_benign_corpus(
    engine: &mut SigmaDetectionEngine,
    parsed_rules: &[(String, SigmaRule)],
    corpus_path: Option<&Path>,
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    let Some(path) = corpus_path else {
        return CheckOutcome {
            id: "benign_corpus".into(),
            name: "Benign corpus false-positive rate matches rule status".into(),
            status: CheckStatus::NotRun,
            summary: "not run".into(),
            reason: Some("no benign corpus (goodlog) supplied via --corpus".into()),
        };
    };
    let fail_corpus = |diagnostics: &mut Vec<LintDiagnostic>, file: Option<String>, msg: String| {
        diagnostics.push(LintDiagnostic {
            check: "benign_corpus".into(),
            rule_id: None,
            file,
            message: msg.clone(),
        });
        CheckOutcome {
            id: "benign_corpus".into(),
            name: "Benign corpus false-positive rate matches rule status".into(),
            status: CheckStatus::Fail,
            summary: msg,
            reason: None,
        }
    };
    let max_corpus_bytes = match cli_limits() {
        Ok(limits) => u64::from(limits.content_corpus_max_mb).saturating_mul(BYTES_PER_MIB),
        Err(err) => return fail_corpus(diagnostics, None, err),
    };
    let raw = match read_bounded_regular_text(path, max_corpus_bytes) {
        Ok(r) => r,
        Err(err) => return fail_corpus(diagnostics, Some(path.display().to_string()), err),
    };

    engine.reset_runtime_state();

    let mut sessions = BTreeSet::new();
    let mut hits_by_rule: BTreeMap<String, u64> = BTreeMap::new();
    let corpus_file = path.display().to_string();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx.saturating_add(1);
        let val: BTreeMap<String, serde_json::Value> = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                return fail_corpus(
                    diagnostics,
                    Some(corpus_file),
                    format!("invalid JSONL corpus line {line_no}: {err}"),
                );
            }
        };
        let sess = val
            .get("session_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("corpus-sess")
            .to_owned();
        sessions.insert(sess.clone());
        let root_sess = val
            .get("root_session_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&sess)
            .to_owned();
        let ac = match val.get("action_class") {
            Some(v) => match v
                .as_str()
                .ok_or_else(|| "must be string".to_owned())
                .and_then(parse_action_class_strict)
            {
                Ok(parsed) => parsed,
                Err(err) => {
                    return fail_corpus(
                        diagnostics,
                        Some(corpus_file),
                        format!("invalid action_class on corpus line {line_no}: {err}"),
                    );
                }
            },
            None => ActionClass::Exec,
        };
        let cat = val
            .get("category")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("any")
            .to_owned();
        let svc = val
            .get("service")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("any")
            .to_owned();
        let target = val
            .get("target")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut owned_str = BTreeMap::new();
        let mut owned_lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in &val {
            match v {
                serde_json::Value::String(s) => {
                    owned_str.insert(k.clone(), s.clone());
                }
                serde_json::Value::Bool(b) => {
                    owned_str.insert(k.clone(), if *b { "true" } else { "false" }.to_owned());
                }
                serde_json::Value::Number(n) => {
                    owned_str.insert(k.clone(), n.to_string());
                }
                serde_json::Value::Array(items) => {
                    let mut list = Vec::with_capacity(items.len());
                    for item in items {
                        let text = match item {
                            serde_json::Value::String(s) => s.clone(),
                            serde_json::Value::Bool(b) => {
                                if *b { "true" } else { "false" }.to_owned()
                            }
                            serde_json::Value::Number(n) => n.to_string(),
                            _ => {
                                return fail_corpus(
                                    diagnostics,
                                    Some(corpus_file),
                                    format!(
                                        "unsupported array element for `{k}` on corpus line {line_no}"
                                    ),
                                );
                            }
                        };
                        list.push(text);
                    }
                    owned_lists.insert(k.clone(), list);
                }
                serde_json::Value::Null | serde_json::Value::Object(_) => {}
            }
        }
        let mut fields = BTreeMap::new();
        for (k, v) in &owned_str {
            fields.insert(k.as_str(), v.as_str());
        }
        let mut list_fields: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (k, vs) in &owned_lists {
            list_fields.insert(k.as_str(), vs.iter().map(String::as_str).collect());
        }
        let ts = Timestamp::from_second(
            1_700_000_000_i64.saturating_add(i64::try_from(idx).unwrap_or(0)),
        )
        .unwrap_or(Timestamp::UNIX_EPOCH);
        let ev = EventView {
            event_id: "goodlog",
            session_id: &sess,
            root_session_id: &root_sess,
            organisation_id: "default",
            device_id: "goodlog-dev",
            device_name: "goodlog-host",
            agent_name: "claude-code",
            observed_at: ts,
            action_class: ac,
            category: &cat,
            service: &svc,
            target: &target,
            provenance_grade: ProvenanceSource::Observed.evidence_grade(),
            fields,
            list_fields,
        };
        let mut out = DetectOutput::default();
        engine.on_event(&ev, &mut out);
        for d in &out.finding_dispositions {
            let cur = hits_by_rule.get(&d.rule_id).copied().unwrap_or(0);
            hits_by_rule.insert(d.rule_id.clone(), cur.saturating_add(1));
        }
    }

    let session_count = u64::try_from(sessions.len()).unwrap_or(u64::MAX).max(1);
    let mut fp_failures = 0_usize;
    for (_, rule) in parsed_rules {
        let hits = hits_by_rule.get(&rule.rule_id).copied().unwrap_or(0);
        let allowed = match rule.status {
            SigmaStatus::Experimental => session_count.checked_div(1000).unwrap_or(0).max(1),
            SigmaStatus::Test | SigmaStatus::Stable => 0,
            SigmaStatus::Deprecated => u64::MAX,
        };
        if hits > allowed {
            fp_failures = fp_failures.saturating_add(1);
            diagnostics.push(LintDiagnostic {
                check: "benign_corpus".into(),
                rule_id: Some(rule.rule_id.clone()),
                file: rule_files_by_id.get(&rule.rule_id).cloned(),
                message: format!(
                    "benign corpus hits ({hits} across {session_count} sessions) exceed status threshold ({allowed})"
                ),
            });
        }
    }
    CheckOutcome {
        id: "benign_corpus".into(),
        name: "Benign corpus false-positive rate matches rule status".into(),
        status: if fp_failures == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: format!("{session_count} corpus session(s) checked, {fp_failures} failure(s)"),
        reason: None,
    }
}
