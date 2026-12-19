// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Offline detection pack linter covering Design 13 section 12 checks 1-9 and pack signature verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use grdr_model::{Mode, ProvenanceSource};

use crate::detect::engine::SigmaDetectionEngine;
use crate::detect::engine_authoring::authoring_rule_digests;
use crate::detect::fixtures::{
    FixtureSuiteReport, compute_rule_read_fields, parse_detection_fixtures_yaml,
    run_detection_fixtures_with_engine,
};
use crate::detect::l0::{
    L0Portability, L0Target, classify_l0_portability, compile_l0_target_with_vars,
    load_l0_vars_from_packs_dir,
};
use crate::detect::l0_vars::embedded_l0_expand_vars;
use crate::detect::pack_lint_corpus::{
    check_benign_corpus, evaluate_fixture_outcomes, verify_optional_signature,
};
use crate::detect::pack_lint_ext::{check_cost_target, check_mappings, check_version_bump};
use crate::detect::pack_lint_toml::collect_sorted_pack_yaml_files;
pub use crate::detect::pack_lint_toml::load_detection_pack_manifest;
use crate::detect::pack_sig::pack_file_read_cap;
use crate::detect::sigma::parse_sigma_rule_for_pack;
use crate::detect::types::{
    DeploymentScope, DetectError, HostProfile, SigmaRule, VerifiedDetectionContent,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    NotRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintDiagnostic {
    pub check: String,
    pub rule_id: Option<String>,
    pub file: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOutcome {
    pub id: String,
    pub name: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePortabilityEntry {
    pub rule_id: String,
    pub portability: L0Portability,
    pub reads: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentLintReport {
    pub pack_id: String,
    pub version: String,
    pub pack_dir: String,
    pub passed: bool,
    pub checks: Vec<CheckOutcome>,
    pub diagnostics: Vec<LintDiagnostic>,
    pub computed_reads: Vec<String>,
    pub portability: Vec<RulePortabilityEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct ContentLintOptions {
    pub trust_roots: Option<PathBuf>,
    pub mappings_dir: Option<PathBuf>,
    pub baseline_dir: Option<PathBuf>,
    pub corpus_path: Option<PathBuf>,
    pub run_benchmark: bool,
}

/// Runs Design 13 section 12 offline checks on a detection pack directory (`grdr content lint`).
pub fn lint_detection_pack(
    pack_dir: &Path,
    opts: &ContentLintOptions,
) -> Result<ContentLintReport, DetectError> {
    let manifest = load_detection_pack_manifest(pack_dir)?;
    let per_file_cap = pack_file_read_cap()?;
    let raw_rules = collect_sorted_pack_yaml_files(pack_dir, "rules", per_file_cap)?;

    let host = default_lint_host(pack_dir);
    let mut diagnostics = Vec::new();
    let mut checks = Vec::new();
    let mut parsed_rules = Vec::new();

    let resolved_trust_roots = resolve_trust_roots(pack_dir, opts.trust_roots.as_deref());
    let (sig_check, verified_digests) = verify_optional_signature(
        pack_dir,
        &manifest.id,
        resolved_trust_roots.as_deref(),
        &mut diagnostics,
    );
    let authoring_digests = authoring_rule_digests(
        raw_rules.iter().map(|(_, _, raw)| raw.as_str()),
        verified_digests.as_ref(),
    );

    let mut raw_pairs = Vec::with_capacity(raw_rules.len());
    let mut rule_files_by_id: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_rows = BTreeSet::new();
    for (rel, _, raw) in &raw_rules {
        raw_pairs.push((rel.clone(), raw.clone()));
        match parse_sigma_rule_for_pack(raw, &manifest.id, Some(&authoring_digests)) {
            Ok(rule) => {
                if rule.row > 0 && !seen_rows.insert(rule.row) {
                    diagnostics.push(LintDiagnostic {
                        check: "rule_loads".into(),
                        rule_id: Some(rule.rule_id.clone()),
                        file: Some(rel.clone()),
                        message: format!("duplicate x_grdr.row `{}`", rule.row),
                    });
                }
                rule_files_by_id.insert(rule.rule_id.clone(), rel.clone());
                parsed_rules.push((rel.clone(), rule));
            }
            Err(err) => diagnostics.push(LintDiagnostic {
                check: "rule_loads".into(),
                rule_id: None,
                file: Some(rel.clone()),
                message: err.to_string(),
            }),
        }
    }
    if raw_rules.is_empty() {
        diagnostics.push(LintDiagnostic {
            check: "rule_loads".into(),
            rule_id: None,
            file: Some("rules".into()),
            message: "detection pack contains zero `.yaml` rules under rules/".into(),
        });
    }

    let engine_content = VerifiedDetectionContent {
        pack_id: manifest.id.clone(),
        version: manifest.version.clone(),
        raw_rules_yaml: raw_rules.iter().map(|(_, _, r)| r.clone()).collect(),
        pack_mode: Mode::Watch,
    };
    let (mut engine, load_report) = SigmaDetectionEngine::load_for_authoring(
        &engine_content,
        &host,
        verified_digests.as_ref(),
    )?;
    for skipped in &load_report.skipped_rules {
        // A rule that failed to parse was already reported against its file above.
        if !rule_files_by_id.contains_key(&skipped.rule_id) {
            continue;
        }
        diagnostics.push(LintDiagnostic {
            check: "rule_loads".into(),
            rule_id: Some(skipped.rule_id.clone()),
            file: rule_files_by_id.get(&skipped.rule_id).cloned(),
            message: skipped.reason.clone(),
        });
    }
    let check1_failed = raw_rules.is_empty() || diagnostics.iter().any(|d| d.check == "rule_loads");
    checks.push(CheckOutcome {
        id: "rule_loads".into(),
        name: "Rules load cleanly into detection engine".into(),
        status: if check1_failed {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
        summary: format!(
            "{}/{} rules parsed and compiled",
            parsed_rules.len(),
            raw_rules.len()
        ),
        reason: None,
    });
    checks.push(check_response_ceiling(
        &raw_rules,
        &manifest.id,
        verified_digests.as_ref(),
        &authoring_digests,
        &rule_files_by_id,
        &mut diagnostics,
    ));

    let fixture_files = collect_sorted_pack_yaml_files(pack_dir, "tests", per_file_cap)?;
    let mut parsed_fixtures = Vec::with_capacity(fixture_files.len());
    let mut fixture_parse_errors = Vec::new();
    for (rel, _, raw) in &fixture_files {
        match parse_detection_fixtures_yaml(raw, Some(&manifest.id), rel) {
            Ok((_, specs)) => parsed_fixtures.push((rel.clone(), specs)),
            Err(err) => fixture_parse_errors.push((rel.clone(), err.to_string())),
        }
    }

    let (check2, check3) = evaluate_fixture_outcomes(
        &mut engine,
        &load_report,
        &parsed_rules,
        &fixture_files,
        &raw_pairs,
        &parsed_fixtures,
        &fixture_parse_errors,
        &manifest.id,
        &host,
        &rule_files_by_id,
        &mut diagnostics,
    );
    checks.push(check2);
    checks.push(check3);

    let (check4, computed_reads) =
        check_declared_reads(&manifest.declared_reads, &parsed_rules, &mut diagnostics);
    checks.push(check4);

    checks.push(check_mappings(
        &parsed_rules,
        opts.mappings_dir.as_deref(),
        resolved_trust_roots.as_deref(),
        &rule_files_by_id,
        &mut diagnostics,
    ));
    checks.push(check_cost_target(
        opts.run_benchmark,
        &mut engine,
        &parsed_fixtures,
        &rule_files_by_id,
        &mut diagnostics,
    ));
    checks.push(check_version_bump(
        &manifest.version,
        &parsed_rules,
        opts.baseline_dir.as_deref(),
        &rule_files_by_id,
        &mut diagnostics,
    ));
    checks.push(check_benign_corpus(
        &mut engine,
        &parsed_rules,
        opts.corpus_path.as_deref(),
        &rule_files_by_id,
        &mut diagnostics,
    ));

    let (check9, portability) =
        compute_l0_portability_check(&parsed_rules, &host, &mut diagnostics);
    checks.push(check9);
    checks.push(sig_check);

    let passed = !checks.iter().any(|c| c.status == CheckStatus::Fail);
    Ok(ContentLintReport {
        pack_id: manifest.id,
        version: manifest.version,
        pack_dir: pack_dir.display().to_string(),
        passed,
        checks,
        diagnostics,
        computed_reads: computed_reads.into_iter().collect(),
        portability,
    })
}

/// Executes fixtures in a detection pack directory directly (`grdr content test`).
///
/// Rules load with the digests the pack's own signature verified (against `trust_roots`, or a
/// `trust-roots.toml` beside the pack), exactly as the production loader would load it.
pub fn test_detection_pack(
    pack_dir: &Path,
    trust_roots: Option<&Path>,
) -> Result<FixtureSuiteReport, DetectError> {
    let manifest = load_detection_pack_manifest(pack_dir)?;
    let per_file_cap = pack_file_read_cap()?;
    let raw_rules = collect_sorted_pack_yaml_files(pack_dir, "rules", per_file_cap)?;
    if raw_rules.is_empty() {
        return Err(DetectError::InvalidRule(
            "detection pack contains no `.yaml` files under rules/".into(),
        ));
    }
    let fixture_files = collect_sorted_pack_yaml_files(pack_dir, "tests", per_file_cap)?;
    if fixture_files.is_empty() {
        return Err(DetectError::InvalidRule(
            "detection pack contains no `.yaml` files under tests/".into(),
        ));
    }
    let raw_pairs: Vec<(String, String)> = raw_rules
        .iter()
        .map(|(rel, _, raw)| (rel.clone(), raw.clone()))
        .collect();
    let mut parsed_fixtures = Vec::with_capacity(fixture_files.len());
    for (rel, _, raw) in fixture_files {
        let (_, specs) = parse_detection_fixtures_yaml(&raw, Some(&manifest.id), &rel)?;
        parsed_fixtures.push((rel, specs));
    }
    let host = default_lint_host(pack_dir);
    let mut signature_diagnostics = Vec::new();
    let resolved_trust_roots = resolve_trust_roots(pack_dir, trust_roots);
    let (signature, verified_digests) = verify_optional_signature(
        pack_dir,
        &manifest.id,
        resolved_trust_roots.as_deref(),
        &mut signature_diagnostics,
    );
    let content = VerifiedDetectionContent {
        pack_id: manifest.id.clone(),
        version: manifest.version,
        raw_rules_yaml: raw_rules.into_iter().map(|(_, _, raw)| raw).collect(),
        pack_mode: Mode::Watch,
    };
    let (mut engine, load_report) =
        SigmaDetectionEngine::load_for_authoring(&content, &host, verified_digests.as_ref())?;
    let mut report = run_detection_fixtures_with_engine(
        &mut engine,
        &load_report,
        &raw_pairs,
        &parsed_fixtures,
        &manifest.id,
        &host,
    );
    if signature.status == CheckStatus::Fail {
        report
            .rule_errors
            .extend(signature_diagnostics.into_iter().map(|d| d.message));
    }
    Ok(report)
}

/// Reports rules whose response verbs exceed what an unsigned rule may carry, apart from fixture matching.
fn check_response_ceiling(
    raw_rules: &[(String, std::path::PathBuf, String)],
    pack_id: &str,
    signed_digests: Option<&BTreeSet<String>>,
    authoring_digests: &BTreeSet<String>,
    rule_files_by_id: &BTreeMap<String, String>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> CheckOutcome {
    let mut exceeding = 0_usize;
    for (rel, _, raw) in raw_rules {
        let as_authored = parse_sigma_rule_for_pack(raw, pack_id, Some(authoring_digests));
        let Ok(rule) = as_authored else {
            continue;
        };
        if let Err(err) = parse_sigma_rule_for_pack(raw, pack_id, signed_digests) {
            exceeding = exceeding.saturating_add(1);
            diagnostics.push(LintDiagnostic {
                check: "response_ceiling".into(),
                rule_id: Some(rule.rule_id.clone()),
                file: rule_files_by_id
                    .get(&rule.rule_id)
                    .cloned()
                    .or(Some(rel.clone())),
                message: format!("{err}; sign the pack to lift the unsigned ceiling"),
            });
        }
    }
    CheckOutcome {
        id: "response_ceiling".into(),
        name: "Unsigned rules keep response verbs within their ceiling".into(),
        status: if exceeding == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if exceeding == 0 {
            "every rule fits its ceiling or is covered by the pack signature".into()
        } else {
            format!("{exceeding} rule(s) exceed the unsigned ceiling")
        },
        reason: None,
    }
}

fn check_declared_reads(
    declared_reads: &BTreeSet<String>,
    parsed_rules: &[(String, SigmaRule)],
    diagnostics: &mut Vec<LintDiagnostic>,
) -> (CheckOutcome, BTreeSet<String>) {
    let mut computed_reads = BTreeSet::new();
    for (_, rule) in parsed_rules {
        computed_reads.extend(compute_rule_read_fields(rule));
    }
    let declared_only: Vec<String> = declared_reads
        .difference(&computed_reads)
        .cloned()
        .collect();
    let computed_only: Vec<String> = computed_reads.difference(declared_reads).cloned().collect();
    let reads_match = declared_only.is_empty() && computed_only.is_empty();
    if !reads_match {
        diagnostics.push(LintDiagnostic {
            check: "declared_reads_match".into(),
            rule_id: None,
            file: Some("pack.toml".into()),
            message: format!(
                "declared reads mismatch: missing from pack.toml={computed_only:?}, unused in pack.toml={declared_only:?}"
            ),
        });
    }
    let outcome = CheckOutcome {
        id: "declared_reads_match".into(),
        name: "Declared pack.toml reads equal computed rule reads".into(),
        status: if reads_match {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: format!(
            "{} declared, {} computed",
            declared_reads.len(),
            computed_reads.len()
        ),
        reason: None,
    };
    (outcome, computed_reads)
}

fn compute_l0_portability_check(
    parsed_rules: &[(String, SigmaRule)],
    host: &HostProfile,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> (CheckOutcome, Vec<RulePortabilityEntry>) {
    let mut portability = Vec::with_capacity(parsed_rules.len());
    let mut l0_failed = false;
    for (rel, rule) in parsed_rules {
        let port = classify_l0_portability(rule);
        if port != L0Portability::NativeOnly
            && let Err(err) =
                compile_l0_target_with_vars(rule, L0Target::Kql, host.expand_vars.clone())
        {
            l0_failed = true;
            diagnostics.push(LintDiagnostic {
                check: "l0_portability".into(),
                rule_id: Some(rule.rule_id.clone()),
                file: Some(rel.clone()),
                message: format!("L0 compilation failed for portable rule: {err}"),
            });
        }
        let reads: Vec<String> = compute_rule_read_fields(rule).into_iter().collect();
        portability.push(RulePortabilityEntry {
            rule_id: rule.rule_id.clone(),
            portability: port,
            reads,
        });
    }
    let outcome = CheckOutcome {
        id: "l0_portability".into(),
        name: "L0 portability computed for every rule".into(),
        status: if l0_failed {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
        summary: format!("computed for {} rule(s)", portability.len()),
        reason: None,
    };
    (outcome, portability)
}

fn default_lint_host(pack_dir: &Path) -> HostProfile {
    let expand_vars = pack_dir
        .parent()
        .and_then(|packs_root| load_l0_vars_from_packs_dir(packs_root).ok())
        .or_else(|| embedded_l0_expand_vars().ok())
        .unwrap_or_default();
    HostProfile {
        device_id: "lint-device".into(),
        device_name: "lint-host".into(),
        organisation_id: "default".into(),
        scope: DeploymentScope::Any,
        provenance_grade: ProvenanceSource::Observed.evidence_grade(),
        expand_vars,
        model_audit_passed: true,
        remediate_approvers: BTreeMap::new(),
    }
}

fn resolve_trust_roots(pack_dir: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let candidate = pack_dir.parent().map(|p| p.join("trust-roots.toml"));
    candidate.filter(|p| p.is_file())
}
