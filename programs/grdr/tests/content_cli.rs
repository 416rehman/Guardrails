// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! End-to-end CLI integration tests for `grdr content lint`, `test`, and `sign`.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use grdr_core::detect::engine::SigmaDetectionEngine;
use grdr_core::detect::types::{DeploymentScope, HostProfile};
use grdr_crypto::SigningKeypair;
use grdr_identity::keystore::OsKeystore;
use grdr_identity::secret_store::SecretStore as _;
use grdr_model::{Mode, ProvenanceSource};

fn grdr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_grdr")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(
            || PathBuf::from(env!("CARGO_MANIFEST_DIR")),
            Path::to_path_buf,
        )
}

fn check(cond: bool, msg: &str) -> Result<(), Box<dyn Error>> {
    if !cond {
        return Err(msg.into());
    }
    Ok(())
}

fn run_cli(args: &[&str], workdir: &Path, person_caller: bool) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(grdr_bin());
    cmd.current_dir(workdir)
        .env("HOME", workdir)
        .env("USERPROFILE", workdir)
        .env("LOCALAPPDATA", workdir);
    if person_caller {
        cmd.env("GRDR_TEST_CALLER", "person");
    }
    Ok(cmd.args(args).output()?)
}

fn copy_clean_detections_pack_with_custom_rule(dst_pack: &Path) -> Result<(), Box<dyn Error>> {
    let src_pack = repo_root().join("packs/detections");
    fs::create_dir_all(dst_pack.join("rules"))?;
    fs::create_dir_all(dst_pack.join("tests"))?;

    for entry in fs::read_dir(&src_pack)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "signature.json" {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, dst_pack.join(&name))?;
        }
    }

    for sub in ["rules", "tests"] {
        for entry in fs::read_dir(src_pack.join(sub))? {
            let entry = entry?;
            let p = entry.path();
            if p.is_file() {
                fs::copy(&p, dst_pack.join(sub).join(entry.file_name()))?;
            }
        }
    }

    // Bound copied r03 verb so an unsigned temp copy loads without remediate gate.
    let r03_path = dst_pack.join("rules/det-03-repo-carried-config.yaml");
    let r03 = fs::read_to_string(&r03_path)?.replace(
        "verbs: [disable-artefact-by-digest, quarantine-config-artefact]",
        "verbs: [capture-evidence]",
    );
    fs::write(&r03_path, r03)?;
    let fix_path = dst_pack.join("tests/detection-fixtures.yaml");
    let mut updated_fix = fs::read_to_string(&fix_path)?;

    // Add a new custom rule row 47 and its unified positive/negative fixtures.
    fs::write(
        dst_pack.join("rules/det-47-org-custom.yaml"),
        "title: \"Org Custom Credential Tool Exec\"\nid: 9b13d3f1-4a12-5023-8994-e83441a01b47\nstatus: test\nlicense: \"Apache-2.0\"\nauthor: \"Org Detection Team\"\ndescription: \"Detects custom restricted tool invocations.\"\nlogsource:\n  product: grdr\n  category: process\n  service: sensor\ndetection:\n  selection:\n    action_class: \"exec\"\n    command.classes: \"org-restricted-tool\"\n  condition: selection\nx_grdr:\n  row: 47\n  rule_id: grdr.det.core.r47.org-custom\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: notify\n  atlas: [T0053]\n  owasp_asi: [ASI02]\n  mode_default: \"none\"\n  response:\n    mode: simulate\n    verbs: [capture-evidence]\n    max_scope: session\n    max_share_bp: 500\n  tests:\n    positive: fix-47-pos\n    negative: fix-47-neg\n",
    )?;
    updated_fix.push_str(
        "\n  - { id: fix-47-pos, rule_id: grdr.det.core.r47.org-custom, expect_match: true, payload: { action_class: \"exec\", \"command.classes\": \"org-restricted-tool\" } }\n  - { id: fix-47-neg, rule_id: grdr.det.core.r47.org-custom, expect_match: false, payload: { action_class: \"exec\", \"command.classes\": \"cargo-test\" } }\n",
    );
    fs::write(&fix_path, updated_fix)?;

    Ok(())
}

#[test]
fn content_lint_test_and_sign_work_end_to_end_with_file_and_os_keystore()
-> Result<(), Box<dyn Error>> {
    let work = std::env::temp_dir().join(format!(
        "grdr-content-cli-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let pack = work.join("det-pack");
    copy_clean_detections_pack_with_custom_rule(&pack)?;

    let pack_arg = pack.to_str().ok_or("utf8")?;

    // 1. `grdr content test` succeeds across all 47 rules (94 unified fixtures) as read command.
    let test_out = run_cli(&["content", "test", pack_arg], &work, false)?;
    check(
        test_out.status.success(),
        &format!(
            "expected content test pass: stdout={} stderr={}",
            String::from_utf8_lossy(&test_out.stdout),
            String::from_utf8_lossy(&test_out.stderr)
        ),
    )?;
    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    check(
        test_stdout.contains("94/94 fixtures passed"),
        &format!("expected 94/94 fixtures passed, got: {test_stdout}"),
    )?;

    // 2. `grdr content lint` passes offline checks and explicitly reports `not run` with reasons.
    let lint_json_out = run_cli(&["content", "lint", pack_arg, "--json"], &work, false)?;
    check(
        lint_json_out.status.success(),
        &format!(
            "expected content lint pass: {}",
            String::from_utf8_lossy(&lint_json_out.stderr)
        ),
    )?;
    let env_json: serde_json::Value = serde_json::from_slice(&lint_json_out.stdout)?;
    check(
        env_json["data"]["passed"] == serde_json::json!(true),
        "expected lint JSON passed=true",
    )?;
    let checks = env_json["data"]["checks"]
        .as_array()
        .ok_or("missing checks array")?;
    for not_run_id in [
        "mappings_resolve",
        "cost_target",
        "version_bumped",
        "benign_corpus",
        "pack_signature",
    ] {
        let row = checks
            .iter()
            .find(|c| c["id"] == not_run_id)
            .ok_or(format!("missing check `{not_run_id}`"))?;
        check(
            row["status"] == serde_json::json!("not_run"),
            &format!("expected `{not_run_id}` status not_run"),
        )?;
        check(
            row["reason"].as_str().is_some_and(|r| !r.trim().is_empty()),
            &format!("expected not_run reason on `{not_run_id}`"),
        )?;
    }

    // 3. `grdr content lint --sarif` emits valid SARIF 2.1.0.
    let lint_sarif_out = run_cli(&["content", "lint", pack_arg, "--sarif"], &work, false)?;
    check(
        lint_sarif_out.status.success(),
        "expected lint --sarif exit 0",
    )?;
    let sarif: serde_json::Value = serde_json::from_slice(&lint_sarif_out.stdout)?;
    check(
        sarif["version"] == serde_json::json!("2.1.0"),
        "expected SARIF version 2.1.0",
    )?;
    check(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"] == serde_json::json!(true),
        "expected SARIF executionSuccessful=true",
    )?;

    // 4. Sign with file key, verify `content lint --trust-roots` passes and `SigmaDetectionEngine` loads it.
    let file_kp = SigningKeypair::from_seed([0x5A; 32]);
    let key_file = work.join("org-signer.key");
    fs::write(&key_file, file_kp.seed_b64())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
    }
    let trust_roots = work.join("trust-roots.toml");
    fs::write(
        &trust_roots,
        format!(
            "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"org-file-signer\"\nverifier_ed25519_b64 = \"{}\"\nstatus = \"active\"\n",
            file_kp.public_key_b64()
        ),
    )?;
    let key_arg = key_file.to_str().ok_or("utf8")?;
    let tr_arg = trust_roots.to_str().ok_or("utf8")?;

    let sign_file_out = run_cli(
        &[
            "content",
            "sign",
            pack_arg,
            "--key",
            key_arg,
            "--signer-ref",
            "org-file-signer",
            "--trust-roots",
            tr_arg,
            "--json",
        ],
        &work,
        true,
    )?;
    check(
        sign_file_out.status.success(),
        &format!(
            "file sign failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sign_file_out.stdout),
            String::from_utf8_lossy(&sign_file_out.stderr)
        ),
    )?;
    check(
        pack.join("signature.json").is_file(),
        "expected signature.json to exist",
    )?;

    let signed_lint = run_cli(
        &[
            "content",
            "lint",
            pack_arg,
            "--trust-roots",
            tr_arg,
            "--json",
        ],
        &work,
        false,
    )?;
    check(signed_lint.status.success(), "expected signed lint exit 0")?;
    let signed_json: serde_json::Value = serde_json::from_slice(&signed_lint.stdout)?;
    let sig_row = signed_json["data"]["checks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["id"] == "pack_signature"))
        .ok_or("missing pack_signature row")?;
    check(
        sig_row["status"] == serde_json::json!("pass"),
        "expected pack_signature=pass",
    )?;

    let host = HostProfile {
        device_id: "test-dev".into(),
        device_name: "test-host".into(),
        organisation_id: "org".into(),
        scope: DeploymentScope::Any,
        provenance_grade: ProvenanceSource::Observed.evidence_grade(),
        expand_vars: grdr_core::detect::l0::load_l0_vars_from_packs_dir(
            &repo_root().join("packs"),
        )?,
        model_audit_passed: true,
        remediate_approvers: BTreeMap::new(),
    };
    let (_eng, load_rep) = SigmaDetectionEngine::load_signed_pack(
        &pack,
        &trust_roots,
        "grdr.det.core",
        Mode::Watch,
        &host,
    )?;
    check(
        load_rep.loaded_rules.len() == 47,
        "expected 47 rules loaded from file-signed pack",
    )?;

    // 5. Sign using OS keystore (`keystore:<name>`) and load against updated trust-roots.
    let ks_kp = SigningKeypair::from_seed([0x7B; 32]);
    let ks_dir = work.join("ks-vault");
    let store = OsKeystore::open_platform(
        Some(ks_dir.clone()),
        b"grdr-content-signing-v1".to_vec(),
        "grdr-content-signing",
    )?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(store.store_secret("org-ks-signer", ks_kp.seed_b64().as_bytes()))?;
    rt.shutdown_background();

    fs::write(
        &trust_roots,
        format!(
            "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"org-ks-signer\"\nverifier_ed25519_b64 = \"{}\"\nstatus = \"active\"\n",
            ks_kp.public_key_b64()
        ),
    )?;
    let ks_arg = ks_dir.to_str().ok_or("utf8")?;
    let sign_ks_out = run_cli(
        &[
            "content",
            "sign",
            pack_arg,
            "--key",
            "keystore:org-ks-signer",
            "--keystore-dir",
            ks_arg,
            "--trust-roots",
            tr_arg,
        ],
        &work,
        true,
    )?;
    check(
        sign_ks_out.status.success(),
        &format!(
            "keystore sign failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sign_ks_out.stdout),
            String::from_utf8_lossy(&sign_ks_out.stderr)
        ),
    )?;
    let (_eng2, load_rep2) = SigmaDetectionEngine::load_signed_pack(
        &pack,
        &trust_roots,
        "grdr.det.core",
        Mode::Watch,
        &host,
    )?;
    check(
        load_rep2.loaded_rules.len() == 47,
        "expected 47 rules loaded from keystore-signed pack",
    )?;

    // 6. Breaking a positive fixture makes `grdr content test` exit non-zero naming failing rule & fixture.
    let fix_path = pack.join("tests/detection-fixtures.yaml");
    let broken_fix =
        fs::read_to_string(&fix_path)?.replace("org-restricted-tool", "wrong-tool-value");
    fs::write(&fix_path, broken_fix)?;
    let fail_test = run_cli(&["content", "test", pack_arg], &work, false)?;
    check(
        !fail_test.status.success(),
        "expected broken positive fixture to fail content test",
    )?;
    let fail_stderr = String::from_utf8_lossy(&fail_test.stderr);
    check(
        fail_stderr.contains("grdr.det.core.r47.org-custom") && fail_stderr.contains("fix-47-pos"),
        &format!("expected failing rule & fixture id in stderr, got: {fail_stderr}"),
    )?;

    let fail_sarif = run_cli(
        &["content", "test", pack_arg, "--format", "sarif"],
        &work,
        false,
    )?;
    check(
        !fail_sarif.status.success(),
        "expected broken fixture --format sarif to exit non-zero",
    )?;
    let fail_sarif_json: serde_json::Value = serde_json::from_slice(&fail_sarif.stdout)?;
    check(
        !fail_sarif_json["runs"][0]["results"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "expected SARIF error results",
    )?;

    let _ = fs::remove_dir_all(&work);
    Ok(())
}
