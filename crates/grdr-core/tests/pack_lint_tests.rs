// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::Path;

use grdr_core::detect::pack_lint::{CheckStatus, ContentLintOptions, lint_detection_pack};
use grdr_core::detect::pack_sig::build_signed_pack_document;
use grdr_crypto::SigningKeypair;

fn check(cond: bool, msg: &str) -> Result<(), Box<dyn Error>> {
    if cond {
        Ok(())
    } else {
        Err(msg.to_owned().into())
    }
}

fn write_sample_pack(
    dir: &Path,
    pack_version: &str,
    rule_version: &str,
    extra_action: &str,
) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(dir.join("rules"))?;
    fs::create_dir_all(dir.join("tests"))?;
    fs::write(
        dir.join("pack.toml"),
        format!(
            "id = \"org.det.custom\"\nversion = \"{pack_version}\"\nkind = \"detection\"\nper_person_scoring = false\ncommands = []\nexecutables = []\nurls = []\nenv_vars_to_set = []\nmcp_servers_to_start = []\n\n[[reads]]\npath = \"action_class\"\ndata_class = \"structural\"\n\n[[reads]]\npath = \"target.classes\"\ndata_class = \"structural\"\n"
        ),
    )?;
    fs::write(
        dir.join("rules/det-01-custom.yaml"),
        format!(
            "title: \"Custom Secret Write\"\nid: 11111111-2222-4333-8444-555555555555\nstatus: test\nlicense: \"Apache-2.0\"\nauthor: \"Org SecOps\"\ndescription: \"Test rule.\"\nlogsource:\n  product: grdr\n  category: file\n  service: sensor\ndetection:\n  selection:\n    action_class: \"{extra_action}\"\n    target.classes: \"secret-store\"\n  condition: selection\nx_grdr:\n  row: 1\n  rule_id: org.det.custom.r01\n  version: \"{rule_version}\"\n  finding_class: threat\n  ceiling: notify\n  atlas: [T0081]\n  owasp_asi: [ASI06]\n  mode_default: \"none\"\n  response:\n    mode: simulate\n    verbs: [capture-evidence]\n    max_scope: session\n    max_share_bp: 500\n  tests:\n    positive: fix-01-pos\n    negative: fix-01-neg\n"
        ),
    )?;
    fs::write(
        dir.join("tests/detection-fixtures.yaml"),
        format!(
            "format: grdr.detection-fixtures.v1\npack_id: org.det.custom\nfixtures:\n  - {{ id: fix-01-pos, rule_id: org.det.custom.r01, expect_match: true, payload: {{ action_class: \"{extra_action}\", \"target.classes\": \"secret-store\" }} }}\n  - {{ id: fix-01-neg, rule_id: org.det.custom.r01, expect_match: false, payload: {{ action_class: \"file.read\", \"target.classes\": \"workspace\" }} }}\n"
        ),
    )?;
    Ok(())
}

#[test]
fn lint_reports_pass_and_explicit_not_run_reasons_and_supports_baseline_corpus_and_sig()
-> Result<(), Box<dyn Error>> {
    let root = std::env::temp_dir().join(format!(
        "grdr-pack-lint-test-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let pack = root.join("custom-pack");
    write_sample_pack(&pack, "1.0.0", "1.0.0", "file.write")?;

    let report = lint_detection_pack(&pack, &ContentLintOptions::default())?;
    check(
        report.passed,
        &format!("expected pass: {:?}", report.diagnostics),
    )?;
    let not_run: BTreeMap<String, String> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::NotRun)
        .map(|c| (c.id.clone(), c.reason.clone().unwrap_or_default()))
        .collect();
    for expected_id in [
        "mappings_resolve",
        "cost_target",
        "version_bumped",
        "benign_corpus",
        "pack_signature",
    ] {
        check(
            not_run.get(expected_id).is_some_and(|r| !r.is_empty()),
            &format!(
                "expected not_run with reason for `{expected_id}`, got {:?}",
                report.checks
            ),
        )?;
    }

    // Baseline check: logic change without version bump fails; bumped version passes.
    let unbumped = root.join("unbumped");
    write_sample_pack(&unbumped, "1.0.0", "1.0.0", "file.delete")?;
    let rep_unbumped = lint_detection_pack(
        &unbumped,
        &ContentLintOptions {
            baseline_dir: Some(pack.clone()),
            ..ContentLintOptions::default()
        },
    )?;
    check(
        !rep_unbumped.passed,
        "expected unbumped logic change to fail",
    )?;

    let bumped = root.join("bumped");
    write_sample_pack(&bumped, "1.0.1", "1.0.1", "file.delete")?;
    let rep_bumped = lint_detection_pack(
        &bumped,
        &ContentLintOptions {
            baseline_dir: Some(pack.clone()),
            ..ContentLintOptions::default()
        },
    )?;
    check(
        rep_bumped.passed,
        &format!("expected bumped pass: {:?}", rep_bumped.diagnostics),
    )?;

    // Benign corpus check: benign passes, hit on test rule fails.
    let benign_path = root.join("goodlog-ok.jsonl");
    fs::write(
        &benign_path,
        "{\"session_id\":\"s1\",\"action_class\":\"file.read\",\"target.classes\":\"workspace\",\"category\":\"file\",\"service\":\"sensor\"}\n",
    )?;
    let rep_corpus_ok = lint_detection_pack(
        &pack,
        &ContentLintOptions {
            corpus_path: Some(benign_path),
            ..ContentLintOptions::default()
        },
    )?;
    check(rep_corpus_ok.passed, "expected benign corpus pass")?;

    let hit_path = root.join("goodlog-fp.jsonl");
    fs::write(
        &hit_path,
        "{\"session_id\":\"s1\",\"action_class\":\"file.write\",\"target.classes\":\"secret-store\",\"category\":\"file\",\"service\":\"sensor\"}\n",
    )?;
    let rep_corpus_fail = lint_detection_pack(
        &pack,
        &ContentLintOptions {
            corpus_path: Some(hit_path),
            ..ContentLintOptions::default()
        },
    )?;
    check(
        !rep_corpus_fail.passed,
        "expected hit on test rule to fail benign corpus",
    )?;

    // Signing verification: signed pack passes with trust-roots.
    let kp = SigningKeypair::from_seed([0x31; 32]);
    let sig_doc = build_signed_pack_document(&pack, "org.det.custom", "1.0.0", "org-v1", &kp)?;
    fs::write(
        pack.join("signature.json"),
        serde_json::to_string_pretty(&sig_doc)?,
    )?;
    let tr = root.join("trust-roots.toml");
    fs::write(
        &tr,
        format!(
            "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"org-v1\"\nverifier_ed25519_b64 = \"{}\"\nstatus = \"active\"\n",
            kp.public_key_b64()
        ),
    )?;
    let signed_lint = lint_detection_pack(
        &pack,
        &ContentLintOptions {
            trust_roots: Some(tr.clone()),
            ..ContentLintOptions::default()
        },
    )?;
    check(
        signed_lint.passed,
        &format!("expected signed lint pass: {:?}", signed_lint.diagnostics),
    )?;
    check(
        signed_lint
            .checks
            .iter()
            .find(|c| c.id == "pack_signature")
            .map(|c| c.status)
            == Some(CheckStatus::Pass),
        "expected pack_signature check to pass",
    )?;

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
