// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! A site that pins the ceremony root accepts bundles built through the phased signing flow.

use std::fs;

use grdr_update::UpdateError;
use jiff::Timestamp;

use super::*;
use crate::airgap::airgap_bundle_sign::{AssembleSigning, BuildSigning};
use crate::airgap::airgap_s31_authority::{build_with_authority, create_authority};
use crate::airgap_bundle::{
    AirgapBuildOutcome, AirgapBuildRequest, AirgapFullBuildRequest, build_full_airgap_tar,
};

fn request<'a>(packs_dir: &'a Path, out: &'a Path, version: &'a str) -> AirgapFullBuildRequest<'a> {
    AirgapFullBuildRequest {
        base: AirgapBuildRequest {
            packs_dir,
            out,
            bundle_id: "test-airgap",
            version,
            expires_days: 90,
            halted_releases: &[],
            created_at: Timestamp::now(),
            signing: BuildSigning::Stage,
        },
        binaries_dir: None,
        images_dir: None,
        charts_dir: None,
        apt_dir: None,
        rpm_dir: None,
        docs_dir: None,
        terraform_dir: None,
        models_dir: None,
        csaf_dir: None,
        sources_dir: None,
        sbom_path: None,
        vex_path: None,
        dependencies_lock_path: None,
        release_manifest_path: None,
        trusted_root_path: None,
        rollout_path: None,
        platforms: &[],
        delta_from_version: None,
        delta_from_manifest_sha256: None,
        minimum_base_version: None,
        yanked_releases: &[],
        split_bytes: None,
    }
}

#[test]
fn a_bundle_signed_through_the_ceremony_flow_is_accepted_by_a_site_pinning_the_ceremony_root() {
    let base =
        std::env::temp_dir().join(format!("grdr-airgap-cli-{}", uuid::Uuid::now_v7().simple()));
    let packs_dir = base.join("src-packs");
    fs::create_dir_all(packs_dir.join("essentials")).unwrap();
    fs::write(
        packs_dir.join("essentials/pack.toml"),
        b"id = \"grdr.essentials\"\n",
    )
    .unwrap();
    let authority = create_authority(&base.join("authority"), "ceremony-1").unwrap();
    let tar_path = base.join("grdr-airgap.tar");

    let staged = build_full_airgap_tar(&request(&packs_dir, &tar_path, "1.0.0")).unwrap();
    assert!(matches!(staged, AirgapBuildOutcome::Staged(_)));
    assert!(!tar_path.exists(), "staging writes no bundle");

    let mut wrong_root = request(&packs_dir, &tar_path, "1.0.0");
    wrong_root.base.signing = BuildSigning::Assemble(AssembleSigning {
        project_root: &authority.root_path,
        expected_root_fingerprint: "fp_not_the_ceremony_root",
        ops_key: &authority.ops_key,
        manifest_signatures: &[],
    });
    assert!(build_full_airgap_tar(&wrong_root).is_err());

    let summary =
        build_with_authority(&request(&packs_dir, &tar_path, "1.0.0"), &authority).unwrap();
    assert_eq!(summary.root_fingerprint, authority.fingerprint);
    assert_eq!(summary.entries_count, 4);

    let pinned = AirgapVerifyRequest {
        expected_fingerprint: Some(&authority.fingerprint),
        accept_terms_digest: Some(&summary.manifest_sha256),
        ..AirgapVerifyRequest::new(&tar_path, "op-1")
    };
    let other_site = AirgapVerifyRequest {
        expected_fingerprint: Some("fp_0000"),
        ..pinned
    };
    assert!(matches!(
        verify_airgap_tar(&other_site),
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest::new(&tar_path, "op-1")),
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            accept_terms_digest: None,
            ..pinned
        }),
        Err(AirgapCliError::Update(UpdateError::TermsNotAccepted))
    ));

    let state_dir = base.join("state");
    let extract_dir = base.join("out-packs");
    let (verified, _) = verify_airgap_tar(&AirgapVerifyRequest {
        state_dir: Some(&state_dir),
        extract_dir: Some(&extract_dir),
        ..pinned
    })
    .unwrap();
    assert_eq!(verified.verified_entries, 4);
    assert!(extract_dir.join("packs/essentials/pack.toml").is_file());

    let old_tar = base.join("old.tar");
    let old = build_with_authority(&request(&packs_dir, &old_tar, "0.9.0"), &authority).unwrap();
    let rollback = verify_airgap_tar(&AirgapVerifyRequest {
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&old.manifest_sha256),
        ..AirgapVerifyRequest::new(&old_tar, "op-1")
    });
    assert!(matches!(
        rollback,
        Err(AirgapCliError::Update(UpdateError::RollbackDetected { .. }))
    ));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn one_custodian_signature_cannot_assemble_a_bundle() {
    let base =
        std::env::temp_dir().join(format!("grdr-airgap-one-{}", uuid::Uuid::now_v7().simple()));
    let packs_dir = base.join("src-packs");
    fs::create_dir_all(packs_dir.join("essentials")).unwrap();
    fs::write(
        packs_dir.join("essentials/pack.toml"),
        b"id = \"grdr.essentials\"\n",
    )
    .unwrap();
    let authority = create_authority(&base.join("authority"), "ceremony-2").unwrap();
    let tar_path = base.join("grdr-airgap.tar");
    let AirgapBuildOutcome::Staged(staged) =
        build_full_airgap_tar(&request(&packs_dir, &tar_path, "1.0.0")).unwrap()
    else {
        panic!("expected a staged manifest");
    };
    let signature = base.join("one.json");
    crate::airgap::airgap_bundle_sign::sign_manifest_file(
        Path::new(&staged.manifest_path),
        &staged.manifest_sha256,
        &authority.release_signer_key,
        &signature,
        &|_| {},
    )
    .unwrap();
    let signatures = [signature];
    let mut assembling = request(&packs_dir, &tar_path, "1.0.0");
    assembling.base.created_at = staged.created_at;
    assembling.base.signing = BuildSigning::Assemble(AssembleSigning {
        project_root: &authority.root_path,
        expected_root_fingerprint: &authority.fingerprint,
        ops_key: &authority.ops_key,
        manifest_signatures: &signatures,
    });
    assert!(build_full_airgap_tar(&assembling).is_err());
    assert!(!tar_path.exists());
    let _ = fs::remove_dir_all(&base);
}
