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
use grdr_crypto::{KeyFileScope, SigningKeypair, write_private_key_bytes};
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
    run_cli_with_env(args, workdir, person_caller, true)
}

fn run_cli_with_env(
    args: &[&str],
    workdir: &Path,
    person_caller: bool,
    override_home: bool,
) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(grdr_bin());
    cmd.current_dir(workdir)
        .env("USERPROFILE", workdir)
        .env("LOCALAPPDATA", workdir);
    if override_home {
        cmd.env("HOME", workdir);
    }
    if person_caller {
        cmd.env("GRDR_TEST_CALLER", "person");
    }
    Ok(cmd.args(args).output()?)
}

const ORG_PACK_ID: &str = "acme.det.core";
const CUSTOM_RULE_ID: &str = "acme.det.r47.org-custom";

fn copy_regular_files(src: &Path, dst: &Path, skip: &[&str]) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if skip.iter().any(|s| name.to_string_lossy() == *s) {
            continue;
        }
        if entry.path().is_file() {
            fs::copy(entry.path(), dst.join(&name))?;
        }
    }
    Ok(())
}

/// Copies the shipped detections pack into an organisation pack under its own pack id, plus one
/// organisation rule. Rules whose fixtures still live in the legacy extension fixture file are left
/// out and the shipped det-03 action class is corrected, so the copy loads through the unified
/// fixture format. Returns the number of rules in the copy.
fn build_org_pack(dst_pack: &Path, pack_id: &str) -> Result<usize, Box<dyn Error>> {
    let src_pack = repo_root().join("packs/detections");
    copy_regular_files(&src_pack, dst_pack, &["signature.json"])?;
    copy_regular_files(&src_pack.join("rules"), &dst_pack.join("rules"), &[])?;
    copy_regular_files(&src_pack.join("tests"), &dst_pack.join("tests"), &[])?;

    let ext_path = dst_pack.join("tests/detection-fixtures-ext.yaml");
    if ext_path.is_file() {
        let ext_ids: Vec<String> = fs::read_to_string(&ext_path)?
            .lines()
            .filter_map(|l| l.trim().strip_prefix("- id: ").map(str::to_owned))
            .collect();
        fs::remove_file(&ext_path)?;
        for entry in fs::read_dir(dst_pack.join("rules"))? {
            let path = entry?.path();
            let text = fs::read_to_string(&path)?;
            if ext_ids.iter().any(|id| {
                text.contains(&format!("positive: {id}"))
                    || text.contains(&format!("negative: {id}"))
            }) {
                fs::remove_file(&path)?;
            }
        }
    }

    let r03_path = dst_pack.join("rules/det-03-repo-carried-config.yaml");
    fs::write(
        &r03_path,
        fs::read_to_string(&r03_path)?.replace("config.scan", "config.change"),
    )?;
    let fix_path = dst_pack.join("tests/detection-fixtures.yaml");
    let mut fixtures = fs::read_to_string(&fix_path)?.replace("config.scan", "config.change");
    if pack_id != "grdr.det.core" {
        fixtures = fixtures.replace("pack_id: grdr.det.core", &format!("pack_id: {pack_id}"));
        let manifest_path = dst_pack.join("pack.toml");
        fs::write(
            &manifest_path,
            fs::read_to_string(&manifest_path)?
                .replace("id = \"grdr.det.core\"", &format!("id = \"{pack_id}\"")),
        )?;
    }

    fs::write(
        dst_pack.join("rules/det-47-org-custom.yaml"),
        format!(
            "title: \"Org Custom Credential Tool Exec\"\nid: 9b13d3f1-4a12-5023-8994-e83441a01b47\nstatus: test\nlicense: \"Apache-2.0\"\nauthor: \"Org Detection Team\"\ndescription: \"Detects custom restricted tool invocations.\"\nlogsource:\n  product: grdr\n  category: process\n  service: sensor\ndetection:\n  selection:\n    action_class: \"exec\"\n    command.classes: \"org-restricted-tool\"\n  condition: selection\nx_grdr:\n  row: 47\n  rule_id: {CUSTOM_RULE_ID}\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: notify\n  atlas: [T0053]\n  owasp_asi: [ASI02]\n  mode_default: \"none\"\n  response:\n    mode: simulate\n    verbs: [capture-evidence]\n    max_scope: session\n    max_share_bp: 500\n  tests:\n    positive: fix-47-pos\n    negative: fix-47-neg\n"
        ),
    )?;
    fixtures.push_str(&format!(
        "\n  - {{ id: fix-47-pos, rule_id: {CUSTOM_RULE_ID}, expect_match: true, payload: {{ action_class: \"exec\", \"command.classes\": \"org-restricted-tool\" }} }}\n  - {{ id: fix-47-neg, rule_id: {CUSTOM_RULE_ID}, expect_match: false, payload: {{ action_class: \"exec\", \"command.classes\": \"cargo-test\" }} }}\n"
    ));
    fs::write(&fix_path, fixtures)?;

    let rules = fs::read_dir(dst_pack.join("rules"))?
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "yaml"))
        .count();
    Ok(rules)
}

fn temp_work_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "grdr-content-{tag}-{}",
        uuid::Uuid::now_v7().simple()
    ))
}

fn write_file_key_and_trust_roots(
    work: &Path,
    seed: u8,
    signer_ref: &str,
) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let kp = SigningKeypair::from_seed([seed; 32]);
    let key_file = work.join(format!("{signer_ref}.key"));
    write_private_key_bytes(
        &key_file,
        kp.seed_b64().as_bytes(),
        KeyFileScope::User,
        true,
    )?;
    let trust_roots = work.join(format!("{signer_ref}-trust-roots.toml"));
    fs::write(
        &trust_roots,
        format!(
            "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"{signer_ref}\"\nverifier_ed25519_b64 = \"{}\"\nstatus = \"active\"\n",
            kp.public_key_b64()
        ),
    )?;
    Ok((key_file, trust_roots))
}

fn lint_check_status(envelope: &serde_json::Value, id: &str) -> Option<String> {
    envelope
        .get("data")?
        .get("checks")?
        .as_array()?
        .iter()
        .find(|c| c["id"] == id)
        .and_then(|c| c["status"].as_str().map(str::to_owned))
}

fn lint_host() -> Result<HostProfile, Box<dyn Error>> {
    Ok(HostProfile {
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
    })
}

#[test]
fn content_lint_test_and_sign_work_end_to_end_with_file_and_os_keystore()
-> Result<(), Box<dyn Error>> {
    let work = temp_work_dir("e2e");
    let pack = work.join("det-pack");
    let rule_total = build_org_pack(&pack, ORG_PACK_ID)?;
    let fixture_total = rule_total * 2;
    let pack_arg = pack.to_str().ok_or("utf8")?;

    // 1. `grdr content test` runs every shipped rule and fixture copy through the engine.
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
        test_stdout.contains(&format!("{fixture_total}/{fixture_total} fixtures passed")),
        &format!("expected {fixture_total}/{fixture_total} fixtures passed, got: {test_stdout}"),
    )?;

    // 2. Unsigned lint reports shipped response verbs above the unsigned ceiling as their own
    //    check, while rule loading and fixture matching still pass, and lists `not run` reasons.
    let lint_json_out = run_cli(&["content", "lint", pack_arg, "--json"], &work, false)?;
    check(
        !lint_json_out.status.success(),
        "expected unsigned lint to fail on the unsigned ceiling",
    )?;
    let env_json: serde_json::Value = serde_json::from_slice(&lint_json_out.stdout)?;
    check(
        env_json["data"]["passed"] == serde_json::json!(false),
        "expected passed=false",
    )?;
    for (id, want) in [
        ("response_ceiling", "fail"),
        ("rule_loads", "pass"),
        ("fixtures_pass", "pass"),
        ("concrete_field_values", "pass"),
    ] {
        check(
            lint_check_status(&env_json, id).as_deref() == Some(want),
            &format!("expected `{id}` = {want}: {env_json}"),
        )?;
    }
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

    // 3. SARIF reports the run as completed even though the lint found problems.
    let lint_sarif_out = run_cli(&["content", "lint", pack_arg, "--sarif"], &work, false)?;
    check(
        !lint_sarif_out.status.success(),
        "expected lint --sarif exit non-zero on findings",
    )?;
    let sarif: serde_json::Value = serde_json::from_slice(&lint_sarif_out.stdout)?;
    check(
        sarif["version"] == serde_json::json!("2.1.0"),
        "expected SARIF version 2.1.0",
    )?;
    check(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"] == serde_json::json!(true),
        "expected SARIF executionSuccessful=true for a completed run with findings",
    )?;
    check(
        sarif["runs"][0]["results"].as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x["ruleId"] == "grdr.content.lint.response_ceiling")
        }),
        "expected a response_ceiling SARIF result",
    )?;

    // 4. Sign with an organisation file key: lint with trust roots passes, `content test` verifies
    //    the pack's own signature, and the production loader accepts the same pack.
    let (key_file, trust_roots) = write_file_key_and_trust_roots(&work, 0x5A, "org-file-signer")?;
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
    // The copy keeps the shipped pack.toml reads of the rules left out above, so that one
    // unrelated check still fails; signing must not add any other failure.
    let signed_json: serde_json::Value = serde_json::from_slice(&signed_lint.stdout)?;
    let failing: Vec<&str> = signed_json["data"]["checks"]
        .as_array()
        .ok_or("missing checks array")?
        .iter()
        .filter(|c| c["status"] == "fail")
        .filter_map(|c| c["id"].as_str())
        .collect();
    check(
        failing == ["declared_reads_match"],
        &format!("expected only declared_reads_match to fail after signing: {failing:?}"),
    )?;
    for id in ["pack_signature", "response_ceiling"] {
        check(
            lint_check_status(&signed_json, id).as_deref() == Some("pass"),
            &format!("expected `{id}` = pass"),
        )?;
    }
    let signed_test = run_cli(
        &["content", "test", pack_arg, "--trust-roots", tr_arg],
        &work,
        false,
    )?;
    check(
        signed_test.status.success(),
        &format!(
            "expected signed content test pass: {}",
            String::from_utf8_lossy(&signed_test.stderr)
        ),
    )?;

    let host = lint_host()?;
    let (_eng, load_rep) = SigmaDetectionEngine::load_signed_pack(
        &pack,
        &trust_roots,
        ORG_PACK_ID,
        Mode::Watch,
        &host,
    )?;
    check(
        load_rep.loaded_rules.len() == rule_total && load_rep.skipped_rules.is_empty(),
        &format!(
            "expected {rule_total} rules from file-signed pack: {:?}",
            load_rep.skipped_rules
        ),
    )?;

    // 5. A failed trust-roots check leaves the pack's previous signature untouched.
    let signed_bytes = fs::read(pack.join("signature.json"))?;
    let (_, other_trust_roots) = write_file_key_and_trust_roots(&work, 0x6C, "someone-else")?;
    let other_tr_arg = other_trust_roots.to_str().ok_or("utf8")?;
    let refused = run_cli(
        &[
            "content",
            "sign",
            pack_arg,
            "--key",
            key_arg,
            "--signer-ref",
            "org-file-signer",
            "--trust-roots",
            other_tr_arg,
        ],
        &work,
        true,
    )?;
    check(
        !refused.status.success(),
        "expected sign against unrelated trust roots to fail",
    )?;
    check(
        fs::read(pack.join("signature.json"))? == signed_bytes,
        "expected the previous signature.json to survive a failed trust-roots check",
    )?;
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    check(
        refused_stderr.matches("GRDR-CLI-0008").count() == 1,
        &format!("expected the error code once, got: {refused_stderr}"),
    )?;

    // 6. `--out` inside the pack must be signature.json; outside the pack it leaves the pack alone.
    let stray = pack.join("signature-copy.json");
    let stray_out = run_cli(
        &[
            "content",
            "sign",
            pack_arg,
            "--key",
            key_arg,
            "--signer-ref",
            "org-file-signer",
            "--out",
            stray.to_str().ok_or("utf8")?,
        ],
        &work,
        true,
    )?;
    check(
        !stray_out.status.success() && !stray.exists(),
        "expected --out inside the pack to be refused",
    )?;
    let detached = work.join("detached-signature.json");
    let detached_out = run_cli(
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
            "--out",
            detached.to_str().ok_or("utf8")?,
        ],
        &work,
        true,
    )?;
    check(
        detached_out.status.success() && detached.is_file(),
        &format!(
            "expected --out outside the pack to work: {}",
            String::from_utf8_lossy(&detached_out.stderr)
        ),
    )?;

    // 7. Sign using the OS keystore (`keystore:<name>`) and load against updated trust roots.
    // Keep the parent process HOME so macOS Keychain resolves the same login keychain.
    let ks_key_name = format!("org-ks-signer-{}", uuid::Uuid::now_v7().simple());
    let ks_key_arg = format!("keystore:{ks_key_name}");
    let ks_kp = SigningKeypair::from_seed([0x7B; 32]);
    let ks_dir = work.join("ks-vault");
    let ks_arg = ks_dir.to_str().ok_or("utf8")?;
    fs::write(
        &trust_roots,
        format!(
            "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"{ks_key_name}\"\nverifier_ed25519_b64 = \"{}\"\nstatus = \"active\"\n",
            ks_kp.public_key_b64()
        ),
    )?;
    let store = OsKeystore::open_platform(
        Some(ks_dir.clone()),
        b"grdr-content-signing-v1".to_vec(),
        "grdr-content-signing",
    )?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(store.store_secret(&ks_key_name, ks_kp.seed_b64().as_bytes()))?;
    let sign_ks_res = run_cli_with_env(
        &[
            "content",
            "sign",
            pack_arg,
            "--key",
            &ks_key_arg,
            "--keystore-dir",
            ks_arg,
            "--trust-roots",
            tr_arg,
        ],
        &work,
        true,
        false,
    );
    let _ = rt.block_on(store.delete_secret(&ks_key_name));
    rt.shutdown_background();
    let sign_ks_out = sign_ks_res?;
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
        ORG_PACK_ID,
        Mode::Watch,
        &host,
    )?;
    check(
        load_rep2.loaded_rules.len() == rule_total,
        "expected every rule loaded from keystore-signed pack",
    )?;

    // 8. Breaking a positive fixture makes `grdr content test` exit non-zero naming failing rule and fixture.
    let fix_path = pack.join("tests/detection-fixtures.yaml");
    fs::write(
        &fix_path,
        fs::read_to_string(&fix_path)?.replace("org-restricted-tool", "wrong-tool-value"),
    )?;
    let fail_test = run_cli(&["content", "test", pack_arg], &work, false)?;
    check(
        !fail_test.status.success(),
        "expected broken positive fixture to fail content test",
    )?;
    let fail_stderr = String::from_utf8_lossy(&fail_test.stderr);
    check(
        fail_stderr.contains(CUSTOM_RULE_ID) && fail_stderr.contains("fix-47-pos"),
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

#[test]
fn content_sign_refuses_reserved_official_pack_ids_for_organisation_keys()
-> Result<(), Box<dyn Error>> {
    let work = temp_work_dir("reserved");
    let pack = work.join("core-copy");
    build_org_pack(&pack, "grdr.det.core")?;
    let (key_file, _) = write_file_key_and_trust_roots(&work, 0x5A, "org-file-signer")?;
    let out = run_cli(
        &[
            "content",
            "sign",
            pack.to_str().ok_or("utf8")?,
            "--key",
            key_file.to_str().ok_or("utf8")?,
        ],
        &work,
        true,
    )?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    check(
        !out.status.success()
            && stderr.contains("reserved")
            && !pack.join("signature.json").exists(),
        &format!("expected reserved pack id refusal without a signature: {stderr}"),
    )?;
    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[test]
fn content_output_strips_terminal_sequences_and_sarif_carries_setup_errors()
-> Result<(), Box<dyn Error>> {
    let work = temp_work_dir("hostile");
    let pack = work.join("hostile-pack");
    build_org_pack(&pack, ORG_PACK_ID)?;
    let fix_path = pack.join("tests/detection-fixtures.yaml");
    let mut fixtures = fs::read_to_string(&fix_path)?;
    fixtures.push_str("  - { id: \"fix-\u{1b}[31mevil\", rule_id: \"acme.\u{1b}]0;owned\u{7}ghost\", expect_match: true, payload: { action_class: \"exec\" } }\n");
    fs::write(&fix_path, fixtures)?;
    let pack_arg = pack.to_str().ok_or("utf8")?;
    for args in [["content", "test", pack_arg], ["content", "lint", pack_arg]] {
        let out = run_cli(&args, &work, false)?;
        let combined = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
        check(
            !out.status.success(),
            "expected a fixture for an unknown rule to fail",
        )?;
        check(
            !combined.contains(&0x1b) && !combined.contains(&0x07),
            "expected no terminal control bytes from pack text in output",
        )?;
    }

    let missing = work.join("no-such-pack");
    let sarif_err = run_cli(
        &[
            "content",
            "lint",
            missing.to_str().ok_or("utf8")?,
            "--sarif",
        ],
        &work,
        false,
    )?;
    check(
        !sarif_err.status.success(),
        "expected a missing pack to fail",
    )?;
    let doc: serde_json::Value = serde_json::from_slice(&sarif_err.stdout)?;
    let invocation = &doc["runs"][0]["invocations"][0];
    check(
        invocation["executionSuccessful"] == serde_json::json!(false)
            && invocation["toolExecutionNotifications"][0]["level"] == serde_json::json!("error"),
        &format!("expected a SARIF toolExecutionNotification for the setup error: {doc}"),
    )?;
    let stderr = String::from_utf8_lossy(&sarif_err.stderr);
    check(
        stderr.matches("GRDR-CLI-0007").count() == 1,
        &format!("expected the error code once, got: {stderr}"),
    )?;

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[test]
fn content_test_setup_error_prints_its_code_once_in_text_and_json() -> Result<(), Box<dyn Error>> {
    let work = temp_work_dir("code-once");
    let pack = work.join("broken-pack");
    build_org_pack(&pack, ORG_PACK_ID)?;
    let fix_path = pack.join("tests/detection-fixtures.yaml");
    fs::write(
        &fix_path,
        fs::read_to_string(&fix_path)?.replace(
            "format: grdr.detection-fixtures.v1",
            "format: grdr.detection-fixtures.v0",
        ),
    )?;
    let pack_arg = pack.to_str().ok_or("utf8")?;

    let text = run_cli(&["content", "test", pack_arg], &work, false)?;
    let stderr = String::from_utf8_lossy(&text.stderr);
    check(
        !text.status.success() && stderr.matches("GRDR-CLI-0007").count() == 1,
        &format!("expected the error code once in text output, got: {stderr}"),
    )?;

    let json = run_cli(&["content", "test", pack_arg, "--json"], &work, false)?;
    let env: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    let error = &env["error"];
    let message = error["message"].as_str().unwrap_or_default();
    check(
        error["code"] == serde_json::json!("GRDR-CLI-0007") && !message.contains("GRDR-CLI-0007"),
        &format!("expected the code only in the code field, got: {env}"),
    )?;

    let _ = fs::remove_dir_all(&work);
    Ok(())
}
