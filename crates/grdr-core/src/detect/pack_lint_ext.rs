// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Optional external-data lint checks for mappings, benchmarks, version bumps, and benign corpora (`Design 13 s.12`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use crate::analyze::pack_io::cli_limits;
use crate::detect::engine::SigmaDetectionEngine;
use crate::detect::engine_authoring::authoring_rule_digests;
use crate::detect::fixtures::DetectionFixtureSpec;
use crate::detect::fixtures_eval::build_event_view;
use crate::detect::pack_lint::{CheckOutcome, CheckStatus, LintDiagnostic};
use crate::detect::pack_lint_toml::{
    collect_sorted_pack_yaml_files, load_detection_pack_manifest, parse_mapping_pack_toml,
};
use crate::detect::pack_sig::{load_signed_pack_files, pack_file_read_cap};
use crate::detect::sigma::parse_sigma_rule_for_pack;
use crate::detect::types::{DetectOutput, SigmaRule};
use grdr_discover::yaml::parse_yaml;

/// Unmeasured rounds that warm caches before timing starts.
const BENCH_WARMUP_ROUNDS: usize = 5;
/// Each sample is the fastest of this many runs, so scheduler noise does not read as rule cost.
const BENCH_REPEATS: usize = 5;
const COST_CHECK_NAME: &str = "Evaluation latency meets the p99 match and miss targets";

pub(crate) fn check_mappings(
    parsed_rules: &[(String, SigmaRule)],
    mappings_dir: Option<&Path>,
    mappings_pack_id: Option<&str>,
    explicit_trust_roots: Option<&Path>,
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    let fail = |diagnostics: &mut Vec<LintDiagnostic>, file: Option<String>, msg: String| {
        diagnostics.push(LintDiagnostic {
            check: "mappings_resolve".into(),
            rule_id: None,
            file,
            message: msg.clone(),
        });
        CheckOutcome {
            id: "mappings_resolve".into(),
            name: "Taxonomy mappings resolve in signed mapping pack".into(),
            status: CheckStatus::Fail,
            summary: msg,
            reason: None,
        }
    };
    let Some(dir) = mappings_dir else {
        return CheckOutcome {
            id: "mappings_resolve".into(),
            name: "Taxonomy mappings resolve in signed mapping pack".into(),
            status: CheckStatus::NotRun,
            summary: "not run".into(),
            reason: Some("no signed mapping pack installed or supplied via --mappings".into()),
        };
    };
    let Some(tr) = explicit_trust_roots else {
        return fail(
            diagnostics,
            Some(dir.display().to_string()),
            "mapping verification requires explicit --trust-roots".into(),
        );
    };
    let Some(expected_pack_id) = mappings_pack_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return fail(
            diagnostics,
            Some(dir.display().to_string()),
            "mapping verification requires explicit --mappings-pack-id".into(),
        );
    };
    let mut allowed_atlas = BTreeSet::new();
    let mut allowed_asi = BTreeSet::new();
    if let Err(err) = load_signed_mappings(
        dir,
        tr,
        expected_pack_id,
        &mut allowed_atlas,
        &mut allowed_asi,
    ) {
        return fail(diagnostics, Some(dir.display().to_string()), err);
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
    expected_pack_id: &str,
    atlas_out: &mut BTreeSet<String>,
    asi_out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let (verified, files) =
        load_signed_pack_files(dir, trust_roots, expected_pack_id).map_err(|e| e.to_string())?;
    let (_, manifest_bytes) = files
        .iter()
        .find(|(rel, _)| rel == "pack.toml")
        .ok_or_else(|| "signed mapping pack is missing `pack.toml`".to_owned())?;
    let manifest_raw = std::str::from_utf8(manifest_bytes)
        .map_err(|_| "signed mapping pack `pack.toml` is not valid UTF-8".to_owned())?;
    let manifest = parse_mapping_pack_toml(manifest_raw).map_err(|e| e.to_string())?;
    if manifest.id != verified.pack_id || manifest.id != expected_pack_id {
        return Err(format!(
            "mapping pack manifest id `{}` disagrees with expected `{expected_pack_id}`",
            manifest.id
        ));
    }
    let mut mapping_files = 0_usize;
    for (rel, bytes) in files {
        if !rel.starts_with("mappings/") || !rel.ends_with(".yaml") {
            continue;
        }
        mapping_files = mapping_files.saturating_add(1);
        let raw = std::str::from_utf8(&bytes)
            .map_err(|_| format!("signed mapping file `{rel}` is not valid UTF-8"))?;
        let doc = parse_yaml(raw).map_err(|e| format!("`{rel}`: {e}"))?;
        for (key, out) in [("atlas", &mut *atlas_out), ("owasp_asi", &mut *asi_out)] {
            if let Some(node) = doc.get(key) {
                let list = node
                    .as_seq()
                    .ok_or_else(|| format!("`{key}` in `{rel}` must be a YAML sequence"))?;
                for item in list {
                    let s = item
                        .as_str()
                        .filter(|v| !v.trim().is_empty())
                        .ok_or_else(|| format!("invalid `{key}` entry in `{rel}`"))?;
                    out.insert(s.to_owned());
                }
            }
        }
    }
    if mapping_files == 0 {
        return Err("signed mapping pack contains no YAML files under `mappings/`".into());
    }
    Ok(())
}

pub(crate) fn check_cost_target(
    run_benchmark: bool,
    engine: &mut SigmaDetectionEngine,
    parsed_fixtures: &[(String, Vec<DetectionFixtureSpec>)],
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    let outcome = |status: CheckStatus, summary: String, reason: Option<String>| CheckOutcome {
        id: "cost_target".into(),
        name: COST_CHECK_NAME.into(),
        status,
        summary,
        reason,
    };
    if !run_benchmark {
        return outcome(
            CheckStatus::NotRun,
            "not run".into(),
            Some(
                "no reference CI machine benchmark run requested (pass --benchmark to measure locally)"
                    .into(),
            ),
        );
    }
    let limits = match cli_limits() {
        Ok(limits) => limits,
        Err(err) => {
            diagnostics.push(LintDiagnostic {
                check: "cost_target".into(),
                rule_id: None,
                file: None,
                message: err.clone(),
            });
            return outcome(CheckStatus::Fail, err, None);
        }
    };
    let rules: BTreeMap<String, SigmaRule> = engine
        .loaded_rules()
        .map(|rule| (rule.rule_id.clone(), rule.clone()))
        .collect();
    let mut worst_match_ns = 0_u64;
    let mut worst_miss_ns = 0_u64;
    let mut measured = 0_usize;
    let mut failures = 0_usize;
    for fixture in parsed_fixtures.iter().flat_map(|(_, list)| list.iter()) {
        let Some(rule) = rules.get(&fixture.rule_id) else {
            continue;
        };
        let p99_ns = match measure_fixture_p99_ns(
            engine,
            rule,
            fixture,
            limits.content_bench_min_iterations,
        ) {
            Ok(ns) => ns,
            Err(err) => {
                failures = failures.saturating_add(1);
                diagnostics.push(LintDiagnostic {
                    check: "cost_target".into(),
                    rule_id: Some(fixture.rule_id.clone()),
                    file: rule_files_by_id.get(&fixture.rule_id).cloned(),
                    message: format!("cannot benchmark fixture `{}`: {err}", fixture.id),
                });
                continue;
            }
        };
        measured = measured.saturating_add(1);
        let (worst, limit_ns, kind) = if fixture.expect_match {
            (
                &mut worst_match_ns,
                limits.content_bench_match_p99_ns,
                "match",
            )
        } else {
            (&mut worst_miss_ns, limits.content_bench_miss_p99_ns, "miss")
        };
        *worst = (*worst).max(p99_ns);
        if p99_ns > limit_ns {
            failures = failures.saturating_add(1);
            diagnostics.push(LintDiagnostic {
                check: "cost_target".into(),
                rule_id: Some(fixture.rule_id.clone()),
                file: rule_files_by_id.get(&fixture.rule_id).cloned(),
                message: format!(
                    "fixture `{}` {kind} p99 {p99_ns}ns exceeds the {limit_ns}ns target",
                    fixture.id
                ),
            });
        }
    }
    if measured == 0 && failures == 0 {
        return outcome(
            CheckStatus::NotRun,
            "not run".into(),
            Some("no fixture of a loaded rule is available to benchmark".into()),
        );
    }
    outcome(
        if failures == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        format!(
            "{measured} fixture(s): worst match p99={worst_match_ns}ns, worst miss p99={worst_miss_ns}ns"
        ),
        None,
    )
}

/// p99 of the per-event time of one rule over a whole fixture, on a fresh engine state each iteration.
///
/// Only the rule under test runs: other rules and the built-in rules are excluded, so the figure
/// compares with the per-rule targets. Every event of a sequence fixture is timed.
fn measure_fixture_p99_ns(
    engine: &mut SigmaDetectionEngine,
    rule: &SigmaRule,
    fixture: &DetectionFixtureSpec,
    iterations: usize,
) -> Result<u64, String> {
    let mut built = Vec::with_capacity(fixture.events.len());
    for (idx, payload) in fixture.events.iter().enumerate() {
        built.push(build_event_view(rule, &fixture.id, idx, payload)?);
    }
    let list_refs: Vec<BTreeMap<&str, Vec<&str>>> = fixture
        .events
        .iter()
        .map(|payload| {
            payload
                .list_fields
                .iter()
                .map(|(k, vs)| (k.as_str(), vs.iter().map(String::as_str).collect()))
                .collect()
        })
        .collect();
    let views: Vec<_> = built
        .iter()
        .zip(&list_refs)
        .map(|(event, lists)| event.as_view(lists))
        .collect();
    if views.is_empty() {
        return Err("fixture contains zero events".into());
    }
    let position = engine
        .rule_position(&rule.rule_id)
        .ok_or_else(|| format!("rule `{}` is not indexed in engine", rule.rule_id))?;
    let mut samples = Vec::with_capacity(iterations.saturating_mul(views.len()));
    for round in 0..iterations.saturating_add(BENCH_WARMUP_ROUNDS) {
        let mut best = vec![u64::MAX; views.len()];
        for _ in 0..BENCH_REPEATS {
            engine.reset_runtime_state();
            for (view, best_ns) in views.iter().zip(best.iter_mut()) {
                let mut out = DetectOutput::default();
                let start = Instant::now();
                engine.evaluate_rule_at(position, view, &mut out);
                let elapsed = start.elapsed();
                *best_ns = (*best_ns).min(u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX));
            }
        }
        if round >= BENCH_WARMUP_ROUNDS {
            samples.extend(best);
        }
    }
    samples.sort_unstable();
    let rank = samples.len().saturating_mul(99).div_ceil(100);
    samples
        .get(rank.saturating_sub(1))
        .copied()
        .ok_or_else(|| "benchmark produced zero samples".into())
}

/// Orders two dotted numeric versions (`1.2.0` vs `1.10.0`), padding the shorter with zeros.
fn compare_versions(newer: &str, older: &str) -> Result<Ordering, String> {
    fn parts(raw: &str) -> Result<Vec<u64>, String> {
        raw.split('.')
            .map(|p| p.parse::<u64>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| format!("version `{raw}` is not dotted numeric (for example 1.2.0)"))
    }
    let (mut a, mut b) = (parts(newer)?, parts(older)?);
    let width = a.len().max(b.len());
    a.resize(width, 0);
    b.resize(width, 0);
    Ok(a.cmp(&b))
}

/// Why a version fails to advance past the baseline, or `None` when it moved forward.
fn version_not_advanced(current: &str, baseline: &str) -> Option<String> {
    match compare_versions(current, baseline) {
        Ok(Ordering::Greater) => None,
        Ok(Ordering::Equal) => Some(format!("still `{current}`")),
        Ok(Ordering::Less) => Some(format!("went back from `{baseline}` to `{current}`")),
        Err(reason) => Some(reason),
    }
}

pub(crate) fn check_version_bump(
    pack_version: &str,
    parsed_rules: &[(String, SigmaRule)],
    baseline_dir: Option<&Path>,
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    let outcome = |status: CheckStatus, summary: String, reason: Option<String>| CheckOutcome {
        id: "version_bumped".into(),
        name: "Logic changes increment rule version".into(),
        status,
        summary,
        reason,
    };
    let Some(base_dir) = baseline_dir else {
        return outcome(
            CheckStatus::NotRun,
            "not run".into(),
            Some("no baseline pack directory supplied via --baseline".into()),
        );
    };
    let Ok(base_manifest) = load_detection_pack_manifest(base_dir) else {
        diagnostics.push(LintDiagnostic {
            check: "version_bumped".into(),
            rule_id: None,
            file: Some(base_dir.display().to_string()),
            message: "failed loading baseline pack.toml".into(),
        });
        return outcome(CheckStatus::Fail, "baseline pack unreadable".into(), None);
    };
    let base_raw_rules = match pack_file_read_cap()
        .and_then(|cap| collect_sorted_pack_yaml_files(base_dir, "rules", cap))
    {
        Ok(list) => list,
        Err(err) => {
            diagnostics.push(LintDiagnostic {
                check: "version_bumped".into(),
                rule_id: None,
                file: Some(base_dir.display().to_string()),
                message: format!("failed reading baseline rules: {err}"),
            });
            return outcome(CheckStatus::Fail, "baseline rules unreadable".into(), None);
        }
    };
    let base_digests =
        authoring_rule_digests(base_raw_rules.iter().map(|(_, _, raw)| raw.as_str()), None);
    let mut base_rules: BTreeMap<String, SigmaRule> = BTreeMap::new();
    let mut unbumped = 0_usize;
    for (rel, _, raw) in &base_raw_rules {
        match parse_sigma_rule_for_pack(raw, &base_manifest.id, Some(&base_digests)) {
            Ok(r) => {
                base_rules.insert(r.rule_id.clone(), r);
            }
            Err(err) => {
                unbumped = unbumped.saturating_add(1);
                diagnostics.push(LintDiagnostic {
                    check: "version_bumped".into(),
                    rule_id: None,
                    file: Some(base_dir.join(rel).display().to_string()),
                    message: format!("failed parsing baseline rule `{rel}`: {err}"),
                });
            }
        }
    }
    let mut any_logic_change = false;
    for (_, cur) in parsed_rules {
        let Some(prev) = base_rules.get(&cur.rule_id) else {
            continue;
        };
        let logic_changed = cur.logsource != prev.logsource
            || cur.selections != prev.selections
            || cur.condition_ast != prev.condition_ast
            || cur.correlation != prev.correlation
            || cur.min_provenance != prev.min_provenance
            || cur.scope != prev.scope;
        if !logic_changed {
            continue;
        }
        any_logic_change = true;
        if let Some(why) = version_not_advanced(&cur.version, &prev.version) {
            unbumped = unbumped.saturating_add(1);
            diagnostics.push(LintDiagnostic {
                check: "version_bumped".into(),
                rule_id: Some(cur.rule_id.clone()),
                file: rule_files_by_id.get(&cur.rule_id).cloned(),
                message: format!(
                    "rule `{}` logic changed without raising x_grdr.version ({why})",
                    cur.rule_id
                ),
            });
        }
    }
    if any_logic_change
        && let Some(why) = version_not_advanced(pack_version, &base_manifest.version)
    {
        unbumped = unbumped.saturating_add(1);
        diagnostics.push(LintDiagnostic {
            check: "version_bumped".into(),
            rule_id: None,
            file: Some("pack.toml".into()),
            message: format!("rule logic changed without raising pack.toml version ({why})"),
        });
    }
    if unbumped == 0 {
        outcome(
            CheckStatus::Pass,
            "all changed rules raised versions".into(),
            None,
        )
    } else {
        outcome(
            CheckStatus::Fail,
            format!("{unbumped} unbumped logic change(s)"),
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use grdr_model::Mode;

    use super::version_not_advanced;
    use crate::detect::engine::SigmaDetectionEngine;
    use crate::detect::fixtures::FixtureEventPayload;
    use crate::detect::fixtures_eval::build_event_view;
    use crate::detect::types::{
        DeploymentScope, DetectOutput, HostProfile, VerifiedDetectionContent,
    };

    fn rule_yaml(n: u8) -> String {
        format!(
            "title: \"Rule {n}\"\nid: 11111111-2222-4333-8444-{n:012}\nstatus: test\nlicense: \"Apache-2.0\"\nauthor: \"Org\"\ndescription: \"Test rule.\"\nlogsource:\n  product: grdr\n  category: file\n  service: sensor\ndetection:\n  selection:\n    action_class: \"file.write\"\n  condition: selection\nx_grdr:\n  row: {n}\n  rule_id: org.det.r{n}\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: notify\n  atlas: [T0081]\n  owasp_asi: [ASI06]\n  mode_default: \"none\"\n  tests:\n    positive: p{n}\n    negative: n{n}\n"
        )
    }

    #[test]
    fn version_must_move_forward_numerically() {
        assert_eq!(version_not_advanced("1.0.10", "1.0.9"), None);
        assert_eq!(version_not_advanced("2.0", "1.9.9"), None);
        assert!(version_not_advanced("1.0.0", "1.0").is_some_and(|m| m.contains("still")));
        assert!(version_not_advanced("1.0.1", "1.0.2").is_some_and(|m| m.contains("went back")));
        assert!(
            version_not_advanced("one", "1.0.0").is_some_and(|m| m.contains("not dotted numeric"))
        );
    }

    #[test]
    fn single_rule_evaluation_runs_only_that_rule_and_repeats_after_a_reset()
    -> Result<(), Box<dyn std::error::Error>> {
        let host = HostProfile {
            device_id: "d".into(),
            device_name: "d".into(),
            organisation_id: "default".into(),
            scope: DeploymentScope::Any,
            provenance_grade: 2,
            expand_vars: BTreeMap::new(),
            model_audit_passed: true,
            remediate_approvers: BTreeMap::new(),
        };
        let content = VerifiedDetectionContent {
            pack_id: "org.det".into(),
            version: "1.0.0".into(),
            raw_rules_yaml: vec![rule_yaml(1), rule_yaml(2)],
            pack_mode: Mode::Watch,
        };
        let (mut engine, _) = SigmaDetectionEngine::load_for_authoring(&content, &host, None)?;
        let rule = engine
            .loaded_rules()
            .find(|r| r.rule_id == "org.det.r1")
            .cloned()
            .ok_or("rule 1 not loaded")?;
        let payload = FixtureEventPayload {
            fields: BTreeMap::from([("action_class".to_owned(), "file.write".to_owned())]),
            list_fields: BTreeMap::new(),
        };
        let built = build_event_view(&rule, "fix", 0, &payload)?;
        let lists = BTreeMap::new();
        let view = built.as_view(&lists);
        let position = engine.rule_position("org.det.r1").ok_or("no position")?;

        let mut findings_per_run = Vec::new();
        for reset in [false, false, true] {
            if reset {
                engine.reset_runtime_state();
            }
            let mut out = DetectOutput::default();
            engine.evaluate_rule_at(position, &view, &mut out);
            findings_per_run.push(
                out.findings
                    .iter()
                    .map(|f| f.rule_id.clone().unwrap_or_default())
                    .collect::<Vec<_>>(),
            );
        }
        let only_first = vec!["org.det.r1".to_owned()];
        if findings_per_run != vec![only_first.clone(), Vec::new(), only_first] {
            return Err(format!("unexpected findings per run: {findings_per_run:?}").into());
        }
        Ok(())
    }
}
