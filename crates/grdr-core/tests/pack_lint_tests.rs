// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::Path;

use grdr_core::detect::pack_lint::{
    CheckStatus, ContentLintOptions, lint_detection_pack, test_detection_pack,
};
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

fn write_trust_roots(
    path: &Path,
    signer_ref: &str,
    kp: &SigningKeypair,
) -> Result<(), Box<dyn Error>> {
    fs::write(
        path,
        format!(
            "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"{signer_ref}\"\nverifier_ed25519_b64 = \"{}\"\nstatus = \"active\"\n",
            kp.public_key_b64()
        ),
    )?;
    Ok(())
}

fn check_status(
    report: &grdr_core::detect::pack_lint::ContentLintReport,
    id: &str,
) -> Option<CheckStatus> {
    report.checks.iter().find(|c| c.id == id).map(|c| c.status)
}

#[test]
fn unsigned_response_ceiling_is_its_own_check_and_the_pack_signature_lifts_it()
-> Result<(), Box<dyn Error>> {
    let root = std::env::temp_dir().join(format!(
        "grdr-pack-ceiling-test-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let pack = root.join("ceiling-pack");
    write_sample_pack(&pack, "1.0.0", "1.0.0", "file.write")?;
    let rule_path = pack.join("rules/det-01-custom.yaml");
    let rule = fs::read_to_string(&rule_path)?.replace(
        "verbs: [capture-evidence]",
        "verbs: [disable-artefact-by-digest]",
    );
    fs::write(&rule_path, &rule)?;

    // Unsigned: fixtures still prove matching; the ceiling is reported on its own.
    let unsigned = lint_detection_pack(&pack, &ContentLintOptions::default())?;
    check(
        !unsigned.passed,
        "expected unsigned verb above ceiling to fail lint",
    )?;
    check(
        check_status(&unsigned, "response_ceiling") == Some(CheckStatus::Fail),
        "expected response_ceiling to fail",
    )?;
    for id in ["rule_loads", "fixtures_pass"] {
        check(
            check_status(&unsigned, id) == Some(CheckStatus::Pass),
            &format!(
                "expected `{id}` not masked by the ceiling: {:?}",
                unsigned.diagnostics
            ),
        )?;
    }
    let unsigned_test = test_detection_pack(&pack, None)?;
    check(
        unsigned_test.failed_fixtures == 0 && unsigned_test.rule_errors.is_empty(),
        &format!("expected unsigned fixtures to match: {unsigned_test:?}"),
    )?;

    // Signed and verified against trust roots: the pack's own signature lifts the ceiling.
    let kp = SigningKeypair::from_seed([0x42; 32]);
    let tr = root.join("trust-roots.toml");
    write_trust_roots(&tr, "org-v1", &kp)?;
    let sig_doc = build_signed_pack_document(&pack, "org.det.custom", "1.0.0", "org-v1", &kp)?;
    fs::write(
        pack.join("signature.json"),
        serde_json::to_string_pretty(&sig_doc)?,
    )?;
    let signed = lint_detection_pack(
        &pack,
        &ContentLintOptions {
            trust_roots: Some(tr.clone()),
            ..ContentLintOptions::default()
        },
    )?;
    check(
        signed.passed,
        &format!("expected signed lint pass: {:?}", signed.diagnostics),
    )?;
    let signed_test = test_detection_pack(&pack, Some(&tr))?;
    check(
        signed_test.failed_fixtures == 0 && signed_test.rule_errors.is_empty(),
        &format!("expected signed fixtures to match: {signed_test:?}"),
    )?;

    // Edited after signing: the signature no longer covers the rule, so every check says so.
    fs::write(&rule_path, format!("{rule}\n# edited after signing\n"))?;
    let tampered = lint_detection_pack(
        &pack,
        &ContentLintOptions {
            trust_roots: Some(tr.clone()),
            ..ContentLintOptions::default()
        },
    )?;
    check(
        check_status(&tampered, "pack_signature") == Some(CheckStatus::Fail)
            && check_status(&tampered, "response_ceiling") == Some(CheckStatus::Fail),
        "expected tampered pack to fail signature and ceiling checks",
    )?;
    let tampered_test = test_detection_pack(&pack, Some(&tr))?;
    check(
        !tampered_test.rule_errors.is_empty(),
        "expected tampered signed pack to fail content test",
    )?;

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn version_check_orders_versions_and_benchmark_covers_every_fixture() -> Result<(), Box<dyn Error>>
{
    let root = std::env::temp_dir().join(format!(
        "grdr-pack-version-test-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let baseline = root.join("baseline");
    write_sample_pack(&baseline, "1.0.9", "1.0.9", "file.write")?;

    let decreased = root.join("decreased");
    write_sample_pack(&decreased, "1.0.1", "1.0.1", "file.delete")?;
    let report = lint_detection_pack(
        &decreased,
        &ContentLintOptions {
            baseline_dir: Some(baseline.clone()),
            run_benchmark: true,
            ..ContentLintOptions::default()
        },
    )?;
    check(
        check_status(&report, "version_bumped") == Some(CheckStatus::Fail),
        "expected a version lower than the baseline to fail",
    )?;
    check(
        report
            .diagnostics
            .iter()
            .any(|d| d.check == "version_bumped" && d.message.contains("went back")),
        "expected diagnostic naming the version regression",
    )?;

    let numeric = root.join("numeric");
    write_sample_pack(&numeric, "1.0.10", "1.0.10", "file.delete")?;
    let numeric_report = lint_detection_pack(
        &numeric,
        &ContentLintOptions {
            baseline_dir: Some(baseline),
            ..ContentLintOptions::default()
        },
    )?;
    check(
        check_status(&numeric_report, "version_bumped") == Some(CheckStatus::Pass),
        "expected 1.0.10 to count as newer than 1.0.9",
    )?;

    let cost = report
        .checks
        .iter()
        .find(|c| c.id == "cost_target")
        .ok_or("missing cost_target check")?;
    check(
        cost.status != CheckStatus::NotRun && cost.summary.contains("2 fixture(s)"),
        &format!("expected benchmark over both fixtures, got {cost:?}"),
    )?;

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn benchmark_measures_every_rule_of_a_large_pack_on_its_own() -> Result<(), Box<dyn Error>> {
    const RULES: usize = 40;
    let dir = std::env::temp_dir().join(format!(
        "grdr-pack-bench-test-{}",
        uuid::Uuid::now_v7().simple()
    ));
    write_sample_pack(&dir, "1.0.0", "1.0.0", "file.write")?;
    let mut fixtures =
        String::from("format: grdr.detection-fixtures.v1\npack_id: org.det.custom\nfixtures:\n");
    for n in 1..=RULES {
        fs::write(
            dir.join(format!("rules/det-{n:02}-custom.yaml")),
            format!(
                "title: \"Custom {n}\"\nid: 11111111-2222-4333-8444-{n:012}\nstatus: test\nlicense: \"Apache-2.0\"\nauthor: \"Org SecOps\"\ndescription: \"Test rule.\"\nlogsource:\n  product: grdr\n  category: file\n  service: sensor\ndetection:\n  selection:\n    action_class: \"file.write\"\n    target.classes: \"secret-store-{n}\"\n  condition: selection\nx_grdr:\n  row: {n}\n  rule_id: org.det.custom.r{n:02}\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: notify\n  atlas: [T0081]\n  owasp_asi: [ASI06]\n  mode_default: \"none\"\n  response:\n    mode: simulate\n    verbs: [capture-evidence]\n    max_scope: session\n    max_share_bp: 500\n  tests:\n    positive: fix-{n:02}-pos\n    negative: fix-{n:02}-neg\n"
            ),
        )?;
        fixtures.push_str(&format!(
            "  - {{ id: fix-{n:02}-pos, rule_id: org.det.custom.r{n:02}, expect_match: true, payload: {{ action_class: \"file.write\", \"target.classes\": \"secret-store-{n}\" }} }}\n  - {{ id: fix-{n:02}-neg, rule_id: org.det.custom.r{n:02}, expect_match: false, payload: {{ action_class: \"file.read\", \"target.classes\": \"workspace\" }} }}\n"
        ));
    }
    fs::write(dir.join("tests/detection-fixtures.yaml"), fixtures)?;

    let report = lint_detection_pack(
        &dir,
        &ContentLintOptions {
            run_benchmark: true,
            ..ContentLintOptions::default()
        },
    )?;
    let cost = report
        .checks
        .iter()
        .find(|c| c.id == "cost_target")
        .ok_or("missing cost_target check")?;
    check(
        cost.status != CheckStatus::NotRun && cost.summary.starts_with("80 fixture(s)"),
        &format!("expected every rule benchmarked on its own, got {cost:?}"),
    )?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
