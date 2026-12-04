// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Regression coverage for signed packs in staged and assembled air-gap bundles.

use super::*;
use grdr_comply::load_compliance_pack_from_dir;
use grdr_core::detect::engine::SigmaDetectionEngine;
use grdr_core::detect::l0::load_l0_vars_from_packs_dir;
use grdr_core::detect::pack_sig::{
    load_signed_detection_pack_from_dir, verify_project_pack_signature_json,
};
use grdr_core::detect::types::{DeploymentScope, HostProfile};
use grdr_core::policy::{load_cedar_policy_pack_from_dir, load_signed_cedar_policy_pack_from_dir};
use grdr_update::{AirgapBundleManifest, canonical_sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::airgap::airgap_s31_authority::{build_with_authority, create_authority};
use crate::airgap::airgap_s31_extended::empty_s31_req;
use crate::airgap::airgap_verify_flow::{AirgapVerifyRequest, verify_airgap_tar};
use crate::airgap_bundle::build_full_airgap_tar;
use crate::airgap_verify::load_parsed_tar_bundle;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("grdr-airgap-cli-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn shipped_packs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("packs")
}

#[test]
fn builds_exact_shipped_pack_contents_and_verifies_after_terms_acceptance() {
    let base = TestDir::new();
    let packs_dir = shipped_packs();
    let tar_path = base.0.join("grdr-airgap.tar");
    let authority = create_authority(&base.0.join("authority"), "signed-packs").unwrap();
    let summary = build_with_authority(
        &empty_s31_req(&packs_dir, &tar_path, "test-airgap", "2.0.0"),
        &authority,
    )
    .unwrap();

    let mut expected = BTreeMap::new();
    for dir in fs::read_dir(&packs_dir).unwrap() {
        let dir = dir.unwrap();
        let signature = dir.path().join("signature.json");
        if !signature.is_file() {
            continue;
        }
        let signature = fs::read_to_string(signature).unwrap();
        let verified = verify_project_pack_signature_json(&signature).unwrap();
        let name = dir.file_name();
        expected.insert(
            format!("packs/{}/signature.json", name.to_str().unwrap()),
            (
                verified.pack_id.clone(),
                verified.version.clone(),
                canonical_sha256(signature.as_bytes()),
                u64::try_from(signature.len()).unwrap(),
            ),
        );
        for (file, (sha256, length)) in verified.verified_file_sha256s {
            expected.insert(
                format!("packs/{}/{file}", name.to_str().unwrap()),
                (
                    verified.pack_id.clone(),
                    verified.version.clone(),
                    sha256,
                    length,
                ),
            );
        }
    }
    assert!(!expected.is_empty());
    let parsed = load_parsed_tar_bundle(&tar_path).unwrap();
    let manifest: AirgapBundleManifest = serde_json::from_slice(&parsed.manifest_bytes).unwrap();
    let actual: BTreeMap<_, _> = manifest
        .entries
        .iter()
        .filter(|entry| entry.path.starts_with("packs/"))
        .map(|entry| {
            (
                entry.path.clone(),
                (
                    entry.pack_id.clone(),
                    entry.version.clone(),
                    entry.sha256.clone(),
                    entry.length,
                ),
            )
        })
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(summary.entries_count, expected.len() + 3);
    assert_eq!(manifest.entries.len(), summary.entries_count);

    let request = AirgapVerifyRequest::new(&tar_path, "op-1");
    let no_anchor = verify_airgap_tar(&AirgapVerifyRequest {
        accept_terms_digest: Some(&summary.manifest_sha256),
        ..request
    });
    assert!(matches!(
        no_anchor,
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));

    let no_terms = verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        expected_fingerprint: Some(&summary.root_fingerprint),
        ..request
    });
    assert!(matches!(
        no_terms,
        Err(AirgapCliError::Update(UpdateError::TermsNotAccepted))
    ));

    let wrong_fp = verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        expected_fingerprint: Some("fp_wrong"),
        accept_terms_digest: Some(&summary.manifest_sha256),
        ..request
    });
    assert!(matches!(
        wrong_fp,
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));

    let extract_dir = base.0.join("out-packs");
    let (ok, _) = verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        expected_fingerprint: Some(&summary.root_fingerprint),
        accept_terms_digest: Some(&summary.manifest_sha256),
        extract_dir: Some(&extract_dir),
        ..request
    })
    .unwrap();
    assert_eq!(ok.verified_entries, summary.entries_count);
    let trust_roots = packs_dir.join("trust-roots.toml");
    load_signed_detection_pack_from_dir(
        &extract_dir.join("packs/detections"),
        &trust_roots,
        "grdr.det.core",
        grdr_model::Mode::Watch,
    )
    .unwrap();
    let expand_vars = load_l0_vars_from_packs_dir(&packs_dir).unwrap();
    let host = HostProfile {
        device_id: "dev".into(),
        device_name: "dev".into(),
        organisation_id: "org".into(),
        scope: DeploymentScope::Any,
        provenance_grade: 3,
        expand_vars,
        model_audit_passed: false,
        remediate_approvers: BTreeMap::new(),
    };
    let (_engine, report) = SigmaDetectionEngine::load_signed_pack(
        &extract_dir.join("packs/detections"),
        &trust_roots,
        "grdr.det.core",
        grdr_model::Mode::Watch,
        &host,
    )
    .unwrap();
    assert!(report.loaded_rules.len() >= 46);
    assert!(report.skipped_rules.is_empty());

    load_cedar_policy_pack_from_dir(&extract_dir.join("packs/essentials")).unwrap();
    let essentials = load_signed_cedar_policy_pack_from_dir(
        &extract_dir.join("packs/essentials"),
        &trust_roots,
        "grdr.essentials",
    )
    .unwrap();
    assert_eq!(essentials.id, "grdr.essentials");

    load_compliance_pack_from_dir(&extract_dir.join("packs/compliance"), Some(&trust_roots))
        .unwrap();
    load_compliance_pack_from_dir(&extract_dir.join("packs/compliance"), None).unwrap();

    fs::remove_file(extract_dir.join("packs/detections/signature.json")).unwrap();
    assert!(
        load_signed_detection_pack_from_dir(
            &extract_dir.join("packs/detections"),
            &trust_roots,
            "grdr.det.core",
            grdr_model::Mode::Watch,
        )
        .is_err()
    );
    assert!(
        SigmaDetectionEngine::load_signed_pack(
            &extract_dir.join("packs/detections"),
            &trust_roots,
            "grdr.det.core",
            grdr_model::Mode::Watch,
            &host,
        )
        .is_err()
    );

    fs::remove_file(extract_dir.join("packs/essentials/signature.json")).unwrap();
    assert!(load_cedar_policy_pack_from_dir(&extract_dir.join("packs/essentials")).is_err());
    assert!(
        load_signed_cedar_policy_pack_from_dir(
            &extract_dir.join("packs/essentials"),
            &trust_roots,
            "grdr.essentials",
        )
        .is_err()
    );

    fs::remove_file(extract_dir.join("packs/compliance/signature.json")).unwrap();
    assert!(
        load_compliance_pack_from_dir(&extract_dir.join("packs/compliance"), Some(&trust_roots))
            .is_err()
    );
    assert!(load_compliance_pack_from_dir(&extract_dir.join("packs/compliance"), None).is_err());
}

fn copy_detections(base: &Path) -> PathBuf {
    let src = shipped_packs().join("detections");
    let packs = base.join("packs");
    let dest = packs.join("detections");
    fs::create_dir_all(&dest).unwrap();
    let signature_path = src.join("signature.json");
    let signature = fs::read_to_string(&signature_path).unwrap();
    let manifest = verify_project_pack_signature_json(&signature).unwrap();
    fs::copy(signature_path, dest.join("signature.json")).unwrap();
    for rel in manifest.verified_file_sha256s.keys() {
        let target = dest.join(rel);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(src.join(rel), target).unwrap();
    }
    packs
}

fn assert_pack_refused(base: &Path, packs: &Path, pack_name: &str, file_name: &str, detail: &str) {
    let out = base.join("grdr-airgap.tar");
    let err =
        build_full_airgap_tar(&empty_s31_req(packs, &out, "test-airgap", "2.0.0")).unwrap_err();
    assert!(
        matches!(&err, AirgapCliError::PackInput { pack, file, detail: reason }
        if pack == pack_name && file == file_name && reason.contains(detail)),
        "{err}"
    );
    assert!(err.to_string().starts_with("GRDR-AIRGAP-0005:"));
    assert!(!base.join("grdr-airgap.tar").exists());
    assert!(!base.join("grdr-airgap.tar.manifest.json").exists());
}

#[test]
fn refuses_an_unlisted_rule() {
    let base = TestDir::new();
    let packs = copy_detections(&base.0);
    fs::copy(
        shipped_packs().join("airgap-source-only.txt"),
        packs.join("airgap-source-only.txt"),
    )
    .unwrap();
    fs::write(
        packs.join("detections/rules/local.yaml"),
        b"title: Local rule\n",
    )
    .unwrap();
    assert_pack_refused(
        &base.0,
        &packs,
        "detections",
        "rules/local.yaml",
        "absent from the signed manifest",
    );
}

#[test]
fn refuses_a_file_edited_after_signing() {
    let base = TestDir::new();
    let packs = copy_detections(&base.0);
    let path = packs.join("detections/response-actions.yaml");
    let mut bytes = fs::read(&path).unwrap();
    *bytes.first_mut().unwrap() ^= 1;
    fs::write(path, bytes).unwrap();
    assert_pack_refused(
        &base.0,
        &packs,
        "detections",
        "response-actions.yaml",
        "SHA-256 mismatch",
    );
}

#[test]
fn refuses_a_missing_signed_file() {
    let base = TestDir::new();
    let packs = copy_detections(&base.0);
    fs::remove_file(packs.join("detections/response-actions.yaml")).unwrap();
    assert_pack_refused(
        &base.0,
        &packs,
        "detections",
        "response-actions.yaml",
        "signed file is missing",
    );
}

#[test]
fn refuses_a_pack_with_an_invalid_signature() {
    let base = TestDir::new();
    let packs = copy_detections(&base.0);
    let path = packs.join("detections/signature.json");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut signature = doc["signature_b64"].as_str().unwrap().to_owned();
    let replacement = if signature.starts_with('A') { "B" } else { "A" };
    signature.replace_range(..1, replacement);
    doc["signature_b64"] = signature.into();
    fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
    assert_pack_refused(&base.0, &packs, "detections", "signature.json", "signature");
}

#[test]
fn refuses_a_file_outside_any_signed_pack() {
    let base = TestDir::new();
    let packs = copy_detections(&base.0);
    fs::write(packs.join("local.yaml"), b"title: Local rule\n").unwrap();
    assert_pack_refused(
        &base.0,
        &packs,
        "packs",
        "local.yaml",
        "outside any signed pack",
    );
}

#[test]
fn refuses_an_unsigned_pack_directory() {
    let base = TestDir::new();
    let packs = copy_detections(&base.0);
    fs::create_dir(packs.join("base")).unwrap();
    fs::write(packs.join("base/pack.toml"), b"id = \"local\"\n").unwrap();
    assert_pack_refused(&base.0, &packs, "base", "signature.json", "signature.json");
}

#[test]
fn refuses_signed_pack_missing_signature_when_source_inventory_present() {
    let base = TestDir::new();
    let packs = copy_detections(&base.0);
    fs::copy(
        shipped_packs().join("airgap-source-only.txt"),
        packs.join("airgap-source-only.txt"),
    )
    .unwrap();
    fs::remove_file(packs.join("detections/signature.json")).unwrap();
    assert_pack_refused(
        &base.0,
        &packs,
        "detections",
        "signature.json",
        "signature.json",
    );
}

#[test]
fn reads_shipped_signed_packs_within_embedded_limits() {
    let packs_dir = shipped_packs();
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    let files = crate::airgap_pack::read_verified_pack_files(&packs_dir).unwrap();
    assert!(files.len() <= limits.airgap.max_pack_files);
    for expected in [
        "packs/detections/signature.json",
        "packs/essentials/signature.json",
        "packs/compliance/signature.json",
    ] {
        assert!(
            files.iter().any(|file| file.entry.path == expected),
            "missing {expected}"
        );
    }
}
