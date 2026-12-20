// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared policy pack test-vector parser and production `Engine` runner (`grdr policy test`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_model::eval::add_seconds;
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, BoundaryObserver, ControlPoint, IdentityMode,
    InstallProfile, Mode, PolicyPack, Verdict,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::PolicyError;
use super::caps::{DeterministicEntropy, cached_limits};
use super::engine::Engine;
use super::engine_types::{EngineInput, EngineOutput, VerifiedBundle};
use super::essentials_cedar::embedded_base_pack;
use super::pack_meta::load_draft_cedar_pack_from_dir;
pub use super::pack_vectors_yaml::parse_policy_vectors_yaml;
use super::render::parse_optional_mode;
use super::request::RequestBuildOptions;
use crate::analyze::pack_io::{
    ensure_real_dir, is_symlink_or_reparse, pack_list_max_bytes, read_bounded_regular_text,
    safe_pack_child_path,
};

const TEST_VECTOR_TIMESTAMP_S: i64 = 1_700_000_000;
const VECTOR_SESSION_ID: &str = "sess-pack-test";
const VECTOR_DEVICE_ID: &str = "dev-pack-test";
const VECTOR_TAINT_WEB_URL: &str = "https://untrusted.example/feed";
const VECTOR_SNAPSHOT_KEY: [u8; 32] = [0x5Au8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VectorSessionFixture {
    TaintCredentialRead,
    TaintUntrustedWeb,
    SessionFrozen,
}

#[derive(Debug, Clone)]
pub struct PackTestVector {
    pub id: String,
    pub expect_verdict: Verdict,
    pub expect_rule: Option<String>,
    pub action: ActionClass,
    pub target: String,
    pub agent: String,
    pub options: RequestBuildOptions,
    pub fixtures: BTreeSet<VectorSessionFixture>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VectorCaseResult {
    pub id: String,
    pub passed: bool,
    pub expected_verdict: Verdict,
    pub actual_verdict: Verdict,
    pub expected_rule: Option<String>,
    pub actual_rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackTestReport {
    pub pack_id: String,
    pub pack_version: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub results: Vec<VectorCaseResult>,
}

impl PackTestReport {
    #[must_use]
    pub const fn all_passed(&self) -> bool {
        self.total > 0 && self.failed == 0
    }
}

/// Loads a policy pack via the shared loader and executes every `tests/*.yaml` vector through `Engine`.
pub fn run_pack_vectors_dir(pack_dir: &Path) -> Result<PackTestReport, PolicyError> {
    let loaded = load_draft_cedar_pack_from_dir(pack_dir)?;
    let tests_dir = safe_pack_child_path(pack_dir, "tests").map_err(|detail| {
        PolicyError::ValidationFailed {
            rule_id: loaded.pack.id.clone(),
            detail,
        }
    })?;
    ensure_real_dir(&tests_dir, "pack tests dir").map_err(|detail| {
        PolicyError::ValidationFailed {
            rule_id: loaded.pack.id.clone(),
            detail,
        }
    })?;

    let yaml_files = list_vector_yaml_files(&tests_dir, &loaded.pack.id)?;
    let max_bytes = pack_list_max_bytes().map_err(|detail| PolicyError::ValidationFailed {
        rule_id: loaded.pack.id.clone(),
        detail,
    })?;

    let mut vectors = Vec::new();
    for file in yaml_files {
        let raw = read_bounded_regular_text(&file, max_bytes).map_err(|detail| {
            PolicyError::ValidationFailed {
                rule_id: loaded.pack.id.clone(),
                detail,
            }
        })?;
        vectors.extend(parse_policy_vectors_yaml(&raw)?);
    }
    if vectors.is_empty() {
        return Err(PolicyError::ValidationFailed {
            rule_id: loaded.pack.id.clone(),
            detail: "pack contains zero test vectors under `tests/*.yaml`".into(),
        });
    }

    run_policy_vectors(&loaded.pack, &vectors)
}

/// Executes parsed test vectors against `pack` using the production Cedar `Engine`.
pub fn run_policy_vectors(
    pack: &PolicyPack,
    vectors: &[PackTestVector],
) -> Result<PackTestReport, PolicyError> {
    let base_pack = embedded_base_pack()?;
    let test_pack = elevate_rules_to_max_mode(pack)?;
    let mut packs = vec![base_pack];
    if test_pack.id != "grdr.base" {
        packs.push(test_pack);
    }

    let now = Timestamp::from_second(TEST_VECTOR_TIMESTAMP_S).unwrap_or(Timestamp::UNIX_EPOCH);
    let hash = VerifiedBundle::compute_bundle_hash(
        &packs,
        &[],
        IdentityMode::Named,
        InstallProfile::Protected,
        true,
        ApprovalGrade::G2,
    );
    let bundle = VerifiedBundle::new_verified(
        format!("test-bundle-{}", pack.id),
        hash,
        pack.version.clone(),
        packs,
        Vec::new(),
        IdentityMode::Named,
        InstallProfile::Protected,
        true,
        ApprovalGrade::G2,
        Vec::new(),
    )?;

    let mut results = Vec::with_capacity(vectors.len());
    let mut passed = 0usize;
    let mut failed = 0usize;

    for vector in vectors {
        let case = execute_single_vector(&bundle, vector, now)?;
        if case.passed {
            passed = passed.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
        results.push(case);
    }

    Ok(PackTestReport {
        pack_id: pack.id.clone(),
        pack_version: pack.version.clone(),
        total: results.len(),
        passed,
        failed,
        results,
    })
}

fn execute_single_vector(
    bundle: &VerifiedBundle,
    vector: &PackTestVector,
    now: Timestamp,
) -> Result<VectorCaseResult, PolicyError> {
    let mut engine = Engine::load(bundle.clone(), VECTOR_SNAPSHOT_KEY, now)?;
    let mut entropy = DeterministicEntropy::from_seed_bytes(vector.id.as_bytes());
    apply_session_fixtures(&mut engine, vector, &mut entropy, now)?;

    let mut run_opts = vector.options.clone();
    if vector.expect_verdict == Verdict::Modify {
        run_opts.observer = BoundaryObserver::None;
    }
    let attempt = make_attempt(
        &vector.id,
        vector.action,
        ControlPoint::McpBroker,
        &vector.target,
        &vector.agent,
        add_seconds(now, 10),
    );
    let deadline_ms = cached_limits()?.endpoint.ipc.command_hold_max_ms;
    let output = engine.step(
        EngineInput::Evaluate {
            attempt,
            options: Box::new(run_opts),
            host_deadline_ms: Some(deadline_ms),
        },
        &mut entropy,
        add_seconds(now, 10),
    )?;

    let EngineOutput::Evaluated { receipt, .. } = output else {
        return Err(PolicyError::CompileFailed {
            rule_id: vector.id.clone(),
            detail: "engine did not return an Evaluated verdict for test vector".into(),
        });
    };

    let verdict_ok = receipt.verdict == vector.expect_verdict;
    let rule_ok = vector
        .expect_rule
        .as_deref()
        .is_none_or(|exp| receipt.rule_id.as_deref() == Some(exp));
    let passed = verdict_ok && rule_ok;
    let detail = if passed {
        None
    } else if !verdict_ok {
        Some(format!(
            "expected verdict {:?}, got {:?} (rule {:?})",
            vector.expect_verdict, receipt.verdict, receipt.rule_id
        ))
    } else {
        Some(format!(
            "expected rule {:?}, got {:?}",
            vector.expect_rule, receipt.rule_id
        ))
    };

    Ok(VectorCaseResult {
        id: vector.id.clone(),
        passed,
        expected_verdict: vector.expect_verdict,
        actual_verdict: receipt.verdict,
        expected_rule: vector.expect_rule.clone(),
        actual_rule: receipt.rule_id,
        detail,
    })
}

fn apply_session_fixtures(
    engine: &mut Engine,
    vector: &PackTestVector,
    entropy: &mut DeterministicEntropy,
    now: Timestamp,
) -> Result<(), PolicyError> {
    if vector
        .fixtures
        .contains(&VectorSessionFixture::TaintCredentialRead)
    {
        let taint = make_attempt(
            "taint-cred",
            ActionClass::FileRead,
            ControlPoint::Hook,
            "~/.ssh/id_rsa",
            &vector.agent,
            now,
        );
        let _ = engine.step(
            EngineInput::Evaluate {
                attempt: taint,
                options: Box::new(RequestBuildOptions::default()),
                host_deadline_ms: None,
            },
            entropy,
            now,
        )?;
    }
    if vector
        .fixtures
        .contains(&VectorSessionFixture::TaintUntrustedWeb)
    {
        let taint = make_attempt(
            "taint-web",
            ActionClass::NetRequest,
            ControlPoint::Proxy,
            VECTOR_TAINT_WEB_URL,
            &vector.agent,
            now,
        );
        let _ = engine.step(
            EngineInput::Evaluate {
                attempt: taint,
                options: Box::new(RequestBuildOptions::default()),
                host_deadline_ms: None,
            },
            entropy,
            now,
        )?;
    }
    if vector
        .fixtures
        .contains(&VectorSessionFixture::SessionFrozen)
    {
        for idx in 0..3 {
            let at = add_seconds(now, idx);
            let _ = engine.step(
                EngineInput::ApprovalOutcome {
                    session_id: VECTOR_SESSION_ID.into(),
                    approved: false,
                    at,
                },
                entropy,
                at,
            )?;
        }
    }
    Ok(())
}

fn elevate_rules_to_max_mode(pack: &PolicyPack) -> Result<PolicyPack, PolicyError> {
    let mut elevated = pack.clone();
    for rule in &mut elevated.rules {
        if let Some(src) = rule.cedar.as_deref() {
            let parsed = cedar_policy::Policy::parse(None, src).map_err(|err| {
                PolicyError::CompileFailed {
                    rule_id: rule.id.clone(),
                    detail: format!("invalid Cedar source: {err}"),
                }
            })?;
            let max_mode =
                parse_optional_mode(&rule.id, parsed.annotation("max_mode"), Mode::Block)?;
            rule.mode = max_mode;
        }
    }
    Ok(elevated)
}

fn make_attempt(
    id: &str,
    action_class: ActionClass,
    control_point: ControlPoint,
    target: &str,
    agent_name: &str,
    timestamp: Timestamp,
) -> ActionAttempt {
    ActionAttempt {
        id: id.to_owned(),
        session_id: VECTOR_SESSION_ID.to_owned(),
        device_id: VECTOR_DEVICE_ID.to_owned(),
        device_name: "pack-test-host".to_owned(),
        agent_name: agent_name.to_owned(),
        action_class,
        control_point,
        target: target.to_owned(),
        summary: target.to_owned(),
        timestamp,
        user_id: Some("developer".to_owned()),
        ..Default::default()
    }
}

fn list_vector_yaml_files(tests_dir: &Path, pack_id: &str) -> Result<Vec<PathBuf>, PolicyError> {
    let entries = fs::read_dir(tests_dir).map_err(|e| PolicyError::ValidationFailed {
        rule_id: pack_id.to_owned(),
        detail: format!("failed listing tests dir: {e}"),
    })?;
    let mut files = Vec::new();
    for ent in entries {
        let ent = ent.map_err(|e| PolicyError::ValidationFailed {
            rule_id: pack_id.to_owned(),
            detail: format!("failed reading tests entry: {e}"),
        })?;
        let path = ent.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| PolicyError::ValidationFailed {
            rule_id: pack_id.to_owned(),
            detail: format!("failed stat on test vector file: {e}"),
        })?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            continue;
        }
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".yaml") || n.ends_with(".yml"))
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::policy::{
        PolicyDiffEffect, diff_policy_packs, explain_policy_rule, format_cedar_source,
        load_draft_cedar_pack_from_dir,
    };

    #[test]
    fn egress_and_essentials_pack_vectors_pass_through_shared_loader() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let egress = run_pack_vectors_dir(&repo_root.join("packs/egress")).expect("egress test");
        assert_eq!(egress.pack_id, "grdr.egress");
        assert!(egress.all_passed(), "egress failures: {:?}", egress.results);
        assert!(egress.total >= 5);

        let essentials =
            run_pack_vectors_dir(&repo_root.join("packs/essentials")).expect("essentials test");
        assert_eq!(essentials.pack_id, "grdr.essentials");
        assert!(
            essentials.all_passed(),
            "essentials failures: {:?}",
            essentials.results
        );
    }

    #[test]
    fn failing_vector_is_reported_and_marks_report_failed() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let loaded =
            load_draft_cedar_pack_from_dir(&repo_root.join("packs/egress")).expect("load egress");
        let bad_yaml = "\
format: grdr.policy-tests.v1
pack_id: grdr.egress
vectors:
  - id: vec.egress.wrong
    expect_verdict: Allow
    action: net.request
    target: \"169.254.169.254/latest/meta-data\"
    port: 80
";
        let vectors = parse_policy_vectors_yaml(bad_yaml).expect("parse yaml");
        let report = run_policy_vectors(&loaded.pack, &vectors).expect("run vectors");
        assert!(!report.all_passed());
        assert_eq!(report.failed, 1);
        assert_eq!(report.results[0].actual_verdict, Verdict::Deny);
    }

    #[test]
    fn format_diff_and_explain_are_deterministic() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let raw = std::fs::read_to_string(repo_root.join("packs/egress/rules/egress.cedar"))
            .expect("read egress cedar");
        let first = format_cedar_source(&raw).expect("format 1");
        let second = format_cedar_source(&first.formatted).expect("format 2");
        assert_eq!(first.formatted, second.formatted);
        assert!(!second.changed);

        let loaded =
            load_draft_cedar_pack_from_dir(&repo_root.join("packs/egress")).expect("load egress");
        let rule = loaded.pack.rules.first().expect("rule");
        let exp1 = explain_policy_rule(&loaded.pack.id, rule).expect("explain 1");
        let exp2 = explain_policy_rule(&loaded.pack.id, rule).expect("explain 2");
        assert_eq!(exp1, exp2);
        assert!(!exp1.plain_english.is_empty());

        let mut modified = loaded.pack.clone();
        modified.rules[0].mode = Mode::Watch;
        let diff = diff_policy_packs(&[loaded.pack], &[modified]);
        assert_eq!(diff.effect, PolicyDiffEffect::Widening);
        assert!(diff.is_widening);
        assert_eq!(diff.entries.len(), 1);
    }
}
