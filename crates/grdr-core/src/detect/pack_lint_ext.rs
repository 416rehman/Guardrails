// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Optional external-data lint checks for mappings, benchmarks, version bumps, and benign corpora (`Design 13 s.12`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use jiff::Timestamp;

use grdr_model::{ActionClass, Mode, ProvenanceSource};

use crate::analyze::pack_io::read_bounded_regular_text;
use crate::detect::engine::SigmaDetectionEngine;
use crate::detect::fixtures::{DetectionFixtureSpec, parse_action_class_strict};
use crate::detect::pack_lint::{CheckOutcome, CheckStatus, LintDiagnostic};
use crate::detect::pack_lint_toml::{collect_sorted_pack_yaml_files, load_detection_pack_manifest};
use crate::detect::pack_sig::load_signed_detection_pack_from_dir;
use crate::detect::sigma::parse_sigma_rule_for_pack;
use crate::detect::types::{
    DetectOutput, DetectionEngine as _, EventView, HostProfile, SigmaRule, VerifiedDetectionContent,
};
use crate::detect::yaml::{YamlValue, parse_yaml};

const MAX_RULE_BYTES: u64 = 1_048_576;
const TARGET_MATCH_P99_US: u64 = 50;
const TARGET_NONMATCH_P99_US: u64 = 1;
const MIN_BENCH_ITERATIONS: usize = 100;

pub(crate) fn check_mappings(
    parsed_rules: &[(String, SigmaRule)],
    mappings_dir: Option<&Path>,
    trust_roots: Option<&Path>,
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    let Some(dir) = mappings_dir else {
        return CheckOutcome {
            id: "mappings_resolve".into(),
            name: "Taxonomy mappings resolve in signed mapping pack".into(),
            status: CheckStatus::NotRun,
            summary: "not run".into(),
            reason: Some("no signed mapping pack installed or supplied via --mappings".into()),
        };
    };
    let Some(tr) = trust_roots else {
        return CheckOutcome {
            id: "mappings_resolve".into(),
            name: "Taxonomy mappings resolve in signed mapping pack".into(),
            status: CheckStatus::NotRun,
            summary: "not run".into(),
            reason: Some("mapping pack trust-roots.toml missing (pass --trust-roots)".into()),
        };
    };
    let mut allowed_atlas = BTreeSet::new();
    let mut allowed_asi = BTreeSet::new();
    if let Err(err) = load_signed_mappings(dir, tr, &mut allowed_atlas, &mut allowed_asi) {
        diagnostics.push(LintDiagnostic {
            check: "mappings_resolve".into(),
            rule_id: None,
            file: Some(dir.display().to_string()),
            message: err.clone(),
        });
        return CheckOutcome {
            id: "mappings_resolve".into(),
            name: "Taxonomy mappings resolve in signed mapping pack".into(),
            status: CheckStatus::Fail,
            summary: err,
            reason: None,
        };
    }

    let mut failures = 0_usize;
    for (_, rule) in parsed_rules {
        for id in &rule.atlas {
            if !allowed_atlas.contains(id) {
                failures = failures.saturating_add(1);
                diagnostics.push(LintDiagnostic {
                    check: "mappings_resolve".into(),
                    rule_id: Some(rule.rule_id.clone()),
                    file: rule_files_by_id.get(&rule.rule_id).cloned(),
                    message: format!("unresolved ATLAS mapping `{id}`"),
                });
            }
        }
        for id in &rule.owasp_asi {
            if !allowed_asi.contains(id) {
                failures = failures.saturating_add(1);
                diagnostics.push(LintDiagnostic {
                    check: "mappings_resolve".into(),
                    rule_id: Some(rule.rule_id.clone()),
                    file: rule_files_by_id.get(&rule.rule_id).cloned(),
                    message: format!("unresolved OWASP ASI mapping `{id}`"),
                });
            }
        }
    }
    CheckOutcome {
        id: "mappings_resolve".into(),
        name: "Taxonomy mappings resolve in signed mapping pack".into(),
        status: if failures == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if failures == 0 {
            "all ATLAS and OWASP ASI mappings resolved".into()
        } else {
            format!("{failures} unresolved mapping(s)")
        },
        reason: None,
    }
}

fn load_signed_mappings(
    dir: &Path,
    trust_roots: &Path,
    atlas_out: &mut BTreeSet<String>,
    asi_out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let manifest = load_detection_pack_manifest_id(dir)?;
    let (_, verified) =
        load_signed_detection_pack_from_dir(dir, trust_roots, &manifest, Mode::Watch)
            .map_err(|e| e.to_string())?;
    for rel in verified.verified_file_sha256s.keys() {
        if !rel.ends_with(".yaml") {
            continue;
        }
        let raw = read_bounded_regular_text(&dir.join(rel), MAX_RULE_BYTES)?;
        let doc = parse_yaml(&raw).map_err(|e| e.to_string())?;
        if let Some(list) = doc.get("atlas").and_then(YamlValue::as_seq) {
            for item in list {
                if let Some(s) = item.as_str() {
                    atlas_out.insert(s.to_owned());
                }
            }
        }
        if let Some(list) = doc.get("owasp_asi").and_then(YamlValue::as_seq) {
            for item in list {
                if let Some(s) = item.as_str() {
                    asi_out.insert(s.to_owned());
                }
            }
        }
    }
    Ok(())
}

fn load_detection_pack_manifest_id(dir: &Path) -> Result<String, String> {
    let manifest_raw = read_bounded_regular_text(&dir.join("pack.toml"), 65_536)?;
    let mut pack_id = String::new();
    for line in manifest_raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("id")
            && let Some(rhs) = rest.trim_start().strip_prefix('=')
        {
            pack_id = rhs.trim().trim_matches('"').to_owned();
        }
    }
    if pack_id.is_empty() {
        return Err("mapping pack.toml missing id".into());
    }
    Ok(pack_id)
}

pub(crate) fn check_cost_target(
    run_benchmark: bool,
    content: &VerifiedDetectionContent,
    parsed_rules: &[(String, SigmaRule)],
    parsed_fixtures: &[(String, Vec<DetectionFixtureSpec>)],
    host: &HostProfile,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    if !run_benchmark {
        return CheckOutcome {
            id: "cost_target".into(),
            name: "Evaluation latency meets p99 targets (50us match / 1us miss)".into(),
            status: CheckStatus::NotRun,
            summary: "not run".into(),
            reason: Some(
                "no reference CI machine benchmark run requested (pass --benchmark to measure locally)"
                    .into(),
            ),
        };
    }
    let mut overrides = BTreeMap::new();
    for (_, rule) in parsed_rules {
        overrides.insert(rule.rule_id.clone(), Mode::Watch);
    }
    let Ok((mut engine, _)) = SigmaDetectionEngine::load_for_replay(content, overrides, host)
    else {
        return CheckOutcome {
            id: "cost_target".into(),
            name: "Evaluation latency meets p99 targets (50us match / 1us miss)".into(),
            status: CheckStatus::Fail,
            summary: "engine failed to load for benchmark".into(),
            reason: None,
        };
    };

    let sample_pos = parsed_fixtures
        .iter()
        .flat_map(|(_, list)| list.iter())
        .find(|f| f.expect_match);
    let sample_neg = parsed_fixtures
        .iter()
        .flat_map(|(_, list)| list.iter())
        .find(|f| !f.expect_match);
    let (Some(pos), Some(neg)) = (sample_pos, sample_neg) else {
        return CheckOutcome {
            id: "cost_target".into(),
            name: "Evaluation latency meets p99 targets (50us match / 1us miss)".into(),
            status: CheckStatus::NotRun,
            summary: "not run".into(),
            reason: Some("missing positive/negative fixture samples for benchmark".into()),
        };
    };

    let pos_p99 = measure_fixture_p99_us(&mut engine, pos);
    let neg_p99 = measure_fixture_p99_us(&mut engine, neg);
    let ok = pos_p99 <= TARGET_MATCH_P99_US && neg_p99 <= TARGET_NONMATCH_P99_US;
    if !ok {
        diagnostics.push(LintDiagnostic {
            check: "cost_target".into(),
            rule_id: None,
            file: None,
            message: format!(
                "benchmark p99 exceeded target: match={pos_p99}us (limit {TARGET_MATCH_P99_US}us), miss={neg_p99}us (limit {TARGET_NONMATCH_P99_US}us)"
            ),
        });
    }
    CheckOutcome {
        id: "cost_target".into(),
        name: "Evaluation latency meets p99 targets (50us match / 1us miss)".into(),
        status: if ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: format!("match p99={pos_p99}us, miss p99={neg_p99}us"),
        reason: None,
    }
}

fn measure_fixture_p99_us(
    engine: &mut SigmaDetectionEngine,
    fixture: &DetectionFixtureSpec,
) -> u64 {
    let Some(ev_payload) = fixture.events.first() else {
        return 0;
    };
    let mut fields = BTreeMap::new();
    for (k, v) in &ev_payload.fields {
        fields.insert(k.as_str(), v.as_str());
    }
    let ac = ev_payload
        .fields
        .get("action_class")
        .and_then(|s| parse_action_class_strict(s).ok())
        .unwrap_or(ActionClass::Exec);
    let ts = Timestamp::from_second(1_700_000_000).unwrap_or(Timestamp::UNIX_EPOCH);
    let empty_list = BTreeMap::new();
    let ev = EventView {
        event_id: "bench",
        session_id: "bench-sess",
        root_session_id: "bench-root",
        organisation_id: "default",
        device_id: "bench-dev",
        device_name: "bench-host",
        agent_name: "claude-code",
        observed_at: ts,
        action_class: ac,
        category: "any",
        service: "any",
        target: ev_payload.fields.get("target").map_or("", String::as_str),
        provenance_grade: ProvenanceSource::Observed.evidence_grade(),
        fields,
        list_fields: empty_list,
    };
    let mut samples = Vec::with_capacity(MIN_BENCH_ITERATIONS);
    for _ in 0..MIN_BENCH_ITERATIONS {
        let mut out = DetectOutput::default();
        let start = Instant::now();
        engine.on_event(&ev, &mut out);
        samples.push(u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    samples.sort_unstable();
    let idx = samples
        .len()
        .saturating_mul(99)
        .checked_div(100)
        .unwrap_or(0)
        .min(samples.len().saturating_sub(1));
    samples.get(idx).copied().unwrap_or(0)
}

pub(crate) fn check_version_bump(
    pack_version: &str,
    parsed_rules: &[(String, SigmaRule)],
    baseline_dir: Option<&Path>,
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    let Some(base_dir) = baseline_dir else {
        return CheckOutcome {
            id: "version_bumped".into(),
            name: "Logic changes increment rule version".into(),
            status: CheckStatus::NotRun,
            summary: "not run".into(),
            reason: Some("no baseline pack directory supplied via --baseline".into()),
        };
    };
    let Ok(base_manifest) = load_detection_pack_manifest(base_dir) else {
        diagnostics.push(LintDiagnostic {
            check: "version_bumped".into(),
            rule_id: None,
            file: Some(base_dir.display().to_string()),
            message: "failed loading baseline pack.toml".into(),
        });
        return CheckOutcome {
            id: "version_bumped".into(),
            name: "Logic changes increment rule version".into(),
            status: CheckStatus::Fail,
            summary: "baseline pack unreadable".into(),
            reason: None,
        };
    };
    let Ok(base_raw_rules) = collect_sorted_pack_yaml_files(base_dir, "rules", MAX_RULE_BYTES)
    else {
        return CheckOutcome {
            id: "version_bumped".into(),
            name: "Logic changes increment rule version".into(),
            status: CheckStatus::Fail,
            summary: "baseline rules unreadable".into(),
            reason: None,
        };
    };
    let mut base_rules: BTreeMap<String, SigmaRule> = BTreeMap::new();
    for (_, _, raw) in &base_raw_rules {
        if let Ok(r) = parse_sigma_rule_for_pack(raw, &base_manifest.id, None) {
            base_rules.insert(r.rule_id.clone(), r);
        }
    }
    let mut unbumped = 0_usize;
    let mut any_logic_change = false;
    for (_, cur) in parsed_rules {
        if let Some(prev) = base_rules.get(&cur.rule_id) {
            let logic_changed = cur.logsource != prev.logsource
                || cur.selections != prev.selections
                || cur.condition_ast != prev.condition_ast
                || cur.correlation != prev.correlation;
            if logic_changed {
                any_logic_change = true;
                if cur.version == prev.version {
                    unbumped = unbumped.saturating_add(1);
                    diagnostics.push(LintDiagnostic {
                        check: "version_bumped".into(),
                        rule_id: Some(cur.rule_id.clone()),
                        file: rule_files_by_id.get(&cur.rule_id).cloned(),
                        message: format!(
                            "rule `{}` logic changed without bumping x_grdr.version (still `{}`)",
                            cur.rule_id, cur.version
                        ),
                    });
                }
            }
        }
    }
    if any_logic_change && pack_version == base_manifest.version {
        unbumped = unbumped.saturating_add(1);
        diagnostics.push(LintDiagnostic {
            check: "version_bumped".into(),
            rule_id: None,
            file: Some("pack.toml".into()),
            message: format!(
                "rule logic changed without bumping pack.toml version (still `{pack_version}`)"
            ),
        });
    }
    CheckOutcome {
        id: "version_bumped".into(),
        name: "Logic changes increment rule version".into(),
        status: if unbumped == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if unbumped == 0 {
            "all changed rules bumped versions".into()
        } else {
            format!("{unbumped} unbumped logic change(s)")
        },
        reason: None,
    }
}
