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
    collect_sorted_pack_yaml_files, load_detection_pack_manifest, load_pack_id,
};
use crate::detect::pack_sig::{load_signed_pack_yaml_documents, pack_file_read_cap};
use crate::detect::sigma::parse_sigma_rule_for_pack;
use crate::detect::types::{DetectOutput, DetectionEngine as _, SigmaRule};
use grdr_discover::yaml::{YamlValue, parse_yaml};

const COST_CHECK_NAME: &str = "Evaluation latency meets the p99 match and miss targets";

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
    let pack_id = load_pack_id(dir).map_err(|e| e.to_string())?;
    let documents =
        load_signed_pack_yaml_documents(dir, trust_roots, &pack_id).map_err(|e| e.to_string())?;
    for (_, raw) in documents {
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
        Err(err) => return outcome(CheckStatus::Fail, err, None),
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
        let Some(p99_ns) =
            measure_fixture_p99_ns(engine, rule, fixture, limits.content_bench_min_iterations)
        else {
            continue;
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
    if measured == 0 {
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

fn measure_fixture_p99_ns(
    engine: &mut SigmaDetectionEngine,
    rule: &SigmaRule,
    fixture: &DetectionFixtureSpec,
    iterations: usize,
) -> Option<u64> {
    let payload = fixture.events.first()?;
    let built = build_event_view(rule, &fixture.id, 0, payload).ok()?;
    let mut list_refs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (k, vs) in &payload.list_fields {
        list_refs.insert(k.as_str(), vs.iter().map(String::as_str).collect());
    }
    let view = built.as_view(&list_refs);
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let mut out = DetectOutput::default();
        let start = Instant::now();
        engine.on_event(&view, &mut out);
        samples.push(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    samples.sort_unstable();
    let idx = samples
        .len()
        .saturating_mul(99)
        .checked_div(100)
        .unwrap_or(0)
        .min(samples.len().saturating_sub(1));
    samples.get(idx).copied()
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
    let Ok(base_raw_rules) =
        pack_file_read_cap().and_then(|cap| collect_sorted_pack_yaml_files(base_dir, "rules", cap))
    else {
        return outcome(CheckStatus::Fail, "baseline rules unreadable".into(), None);
    };
    let base_digests =
        authoring_rule_digests(base_raw_rules.iter().map(|(_, _, raw)| raw.as_str()), None);
    let mut base_rules: BTreeMap<String, SigmaRule> = BTreeMap::new();
    for (_, _, raw) in &base_raw_rules {
        if let Ok(r) = parse_sigma_rule_for_pack(raw, &base_manifest.id, Some(&base_digests)) {
            base_rules.insert(r.rule_id.clone(), r);
        }
    }
    let mut unbumped = 0_usize;
    let mut any_logic_change = false;
    for (_, cur) in parsed_rules {
        let Some(prev) = base_rules.get(&cur.rule_id) else {
            continue;
        };
        let logic_changed = cur.logsource != prev.logsource
            || cur.selections != prev.selections
            || cur.condition_ast != prev.condition_ast
            || cur.correlation != prev.correlation;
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
    use super::version_not_advanced;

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
}
