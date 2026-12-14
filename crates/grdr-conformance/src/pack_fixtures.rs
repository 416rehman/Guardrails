// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Execution of Sigma detection rule fixtures and CRA workspace member cross-checks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use grdr_core::detect::engine::SigmaDetectionEngine;
use grdr_core::detect::fixtures::{
    parse_detection_fixtures_yaml, parse_rule_test_refs, run_detection_fixtures_with_engine,
};
use grdr_core::detect::response::DEFAULT_MAX_SHARE_BP;
use grdr_core::detect::types::{
    DeploymentScope, DetectionEngine, HostProfile, ResponseExecutionMode, SigmaRule,
    VerifiedDetectionContent,
};
use grdr_model::Mode;

use crate::ConformanceError;
use crate::pack_manifest::{conf_err, read_regular_text, unquote};

pub fn execute_detection_fixtures(
    rule_files: &[PathBuf],
    fixture_paths: &[PathBuf],
    known_actions: &BTreeSet<String>,
) -> Result<usize, ConformanceError> {
    if rule_files.is_empty() || fixture_paths.is_empty() {
        return Err(conf_err(
            "det-fixtures",
            "expected non-empty detection rules and fixture files",
        ));
    }

    let mut raw_rules = Vec::with_capacity(rule_files.len());
    let mut raw_yaml_only = Vec::with_capacity(rule_files.len());
    let mut used_ids = BTreeSet::new();
    for path in rule_files {
        let raw = read_regular_text(path)?;
        let label = path.display().to_string();
        let refs =
            parse_rule_test_refs(&raw, &label).map_err(|e| conf_err("det-pack", &e.to_string()))?;
        used_ids.insert(refs.positive_fixture);
        used_ids.insert(refs.negative_fixture);
        raw_rules.push((label, raw.clone()));
        raw_yaml_only.push(raw);
    }

    let host = default_fixture_host();
    let content = VerifiedDetectionContent {
        pack_id: "grdr.det.core".into(),
        version: "1.0.0".into(),
        raw_rules_yaml: raw_yaml_only,
        pack_mode: Mode::Watch,
    };
    let (engine, load_report) = SigmaDetectionEngine::load(&content, &host)
        .map_err(|e| conf_err("det-fixtures", &e.to_string()))?;
    if load_report.loaded_rules.len() != rule_files.len() || !load_report.skipped_rules.is_empty() {
        return Err(conf_err(
            "det-fixtures",
            &format!(
                "expected all {} rules to load cleanly (loaded={}, skipped={})",
                rule_files.len(),
                load_report.loaded_rules.len(),
                load_report.skipped_rules.len()
            ),
        ));
    }
    for loaded in engine.loaded_rules() {
        validate_rule_response(loaded, known_actions)?;
    }

    let mut fixtures_by_file = Vec::with_capacity(fixture_paths.len());
    let mut total_fixtures = 0_usize;
    for fix_path in fixture_paths {
        let raw = read_regular_text(fix_path)?;
        let label = fix_path.display().to_string();
        let (_, parsed) = parse_detection_fixtures_yaml(&raw, Some("grdr.det.core"), &label)
            .map_err(|e| conf_err("det-fixtures", &e.to_string()))?;
        total_fixtures = total_fixtures.saturating_add(parsed.len());
        fixtures_by_file.push((label, parsed));
    }

    let suite = run_detection_fixtures_with_engine(
        &raw_rules,
        &fixtures_by_file,
        "grdr.det.core",
        "1.0.0",
        &host,
    )
    .map_err(|e| conf_err("det-fixtures", &e.to_string()))?;

    if let Some(err) = suite.rule_errors.first() {
        return Err(conf_err("det-fixtures", err));
    }
    if let Some(err) = suite.concrete_errors.first() {
        return Err(conf_err("det-fixtures", &err.message));
    }
    if let Some(fail) = suite.results.iter().find(|r| !r.passed) {
        return Err(conf_err(
            "det-fixtures",
            fail.detail.as_deref().unwrap_or("detection fixture failed"),
        ));
    }
    if used_ids.len() != total_fixtures {
        return Err(conf_err(
            "det-fixtures",
            "orphan detection fixture(s) unreferenced by any rule",
        ));
    }
    Ok(suite.passed_fixtures)
}

pub fn validate_cra_workspace_refs(repo_root: &Path) -> Result<(), ConformanceError> {
    let cra_path = repo_root.join("docs/compliance/cra-technical-file.md");
    let raw = read_regular_text(&cra_path)?;
    let crates_dir = repo_root.join("crates");
    let programs_dir = repo_root.join("programs");
    let mut checked = 0_usize;

    for token in raw.split('`') {
        if !token.starts_with("grdr-") || token.contains(' ') || token.contains('/') {
            continue;
        }
        if matches!(
            token,
            "grdr-sensor-linux-bpf" | "grdr-desktop" | "grdr-airgap-bundle"
        ) {
            continue;
        }
        let in_crates = crates_dir.join(token).is_dir();
        let in_programs = programs_dir.join(token).is_dir();
        if !in_crates && !in_programs {
            return Err(conf_err(
                "cra-doc",
                &format!("cra-technical-file.md cites non-existent crate or program `{token}`"),
            ));
        }
        checked = checked.saturating_add(1);
    }
    if checked < 10 {
        return Err(conf_err(
            "cra-doc",
            "expected >= 10 workspace crate/program references in cra-technical-file.md",
        ));
    }
    Ok(())
}

pub fn collect_response_action_ids(actions_raw: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for line in actions_raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- id:") {
            let id = unquote(rest);
            if !id.is_empty() {
                ids.insert(id);
            }
        }
    }
    ids
}

fn default_fixture_host() -> HostProfile {
    let mut expand_vars = BTreeMap::new();
    expand_vars.insert(
        "grdr_agent_images".into(),
        vec!["claude".into(), "codex".into()],
    );
    HostProfile {
        device_id: "conformance-dev".into(),
        device_name: "conformance-host".into(),
        organisation_id: "default".into(),
        scope: DeploymentScope::Any,
        provenance_grade: 2,
        expand_vars,
        model_audit_passed: true,
        remediate_approvers: BTreeMap::new(),
    }
}

fn validate_rule_response(
    rule: &SigmaRule,
    known_actions: &BTreeSet<String>,
) -> Result<(), ConformanceError> {
    let Some(binding) = &rule.response else {
        return Err(conf_err(
            "det-pack",
            &format!("rule `{}` missing x_grdr.response block", rule.rule_id),
        ));
    };
    if binding.mode != ResponseExecutionMode::Simulate {
        return Err(conf_err(
            "det-pack",
            &format!("rule `{}` response mode must be `simulate`", rule.rule_id),
        ));
    }
    if binding.max_scope != "session" && binding.max_scope != "organisation" {
        return Err(conf_err(
            "det-pack",
            &format!(
                "rule `{}` invalid response max_scope `{}`",
                rule.rule_id, binding.max_scope
            ),
        ));
    }
    if binding.max_share_bp > DEFAULT_MAX_SHARE_BP {
        return Err(conf_err(
            "det-pack",
            &format!(
                "rule `{}` response max_share_bp {} exceeds {DEFAULT_MAX_SHARE_BP}",
                rule.rule_id, binding.max_share_bp
            ),
        ));
    }
    for verb in &binding.verbs {
        if !known_actions.contains(verb) {
            return Err(conf_err(
                "det-fixtures",
                &format!(
                    "rule `{}` cites unknown response verb `{verb}`",
                    rule.rule_id
                ),
            ));
        }
    }
    Ok(())
}
