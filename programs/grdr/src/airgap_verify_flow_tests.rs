// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Verification tests for ceremony trust pinning, stable root fingerprints, per-channel
//! downgrade and security-floor refusal, enrolment pins, and single-custodian key directories.

use std::fs;
use std::path::PathBuf;

use grdr_update::{TufRole, UpdateError};
use jiff::Timestamp;

use super::*;
use crate::airgap::airgap_bundle_sign::{AssembleSigning, BuildSigning, sign_manifest_file};
use crate::airgap::airgap_ceremony::{
    CeremonyKindCli, CeremonyPhase, KeysCeremonyArgs, run_keys_ceremony,
};
use crate::airgap::airgap_custody::KeyHolder;
use crate::airgap::airgap_import::{
    CommonImportOptions, ImportOptions, ServerAirgapImportArgs, run_server_airgap_import,
};
use crate::airgap::airgap_s31_authority::{
    build_with_authority, create_authority, run_phased_ceremony,
};
use crate::airgap_bundle::{
    AirgapBuildOutcome, AirgapBuildRequest, AirgapFullBuildRequest, build_full_airgap_tar,
};

pub(crate) fn request<'a>(
    packs_dir: &'a Path,
    out: &'a Path,
    version: &'a str,
) -> AirgapFullBuildRequest<'a> {
    AirgapFullBuildRequest {
        base: AirgapBuildRequest {
            packs_dir,
            out,
            bundle_id: "test-airgap",
            version,
            tuf_version: 1,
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
        org_policy: None,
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
        security_floor: None,
        yanked_releases: &[],
        split_bytes: None,
    }
}

pub(crate) fn setup_packs(base: &Path) -> std::path::PathBuf {
    let packs_dir = base.join("src-packs");
    crate::airgap::airgap_s31_extended::write_s31_packs(&packs_dir).unwrap();
    packs_dir
}

#[test]
fn ceremony_root_stays_stable_never_trusts_embedded_root_and_refuses_downgrades() {
    let base =
        std::env::temp_dir().join(format!("grdr-airgap-cli-{}", uuid::Uuid::now_v7().simple()));
    let packs_dir = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-1").unwrap();
    let rogue_authority = create_authority(&base.join("rogue"), "rogue-1").unwrap();
    let tar_path = base.join("grdr-airgap-1.0.0.tar");

    let staged = build_full_airgap_tar(&request(&packs_dir, &tar_path, "1.0.0")).unwrap();
    assert!(matches!(staged, AirgapBuildOutcome::Staged(_)));
    assert!(!tar_path.exists(), "staging writes no bundle");

    let mut wrong_root = request(&packs_dir, &tar_path, "1.0.0");
    wrong_root.base.signing = BuildSigning::Assemble(AssembleSigning {
        project_root: &authority.root_path,
        expected_root_fingerprint: "fp_not_the_ceremony_root",
        tuf_keys: &[],
        manifest_signatures: &[],
        targets_signatures: &[],
    });
    assert!(build_full_airgap_tar(&wrong_root).is_err());

    let mut v1_req = request(&packs_dir, &tar_path, "1.0.0");
    v1_req.base.tuf_version = 2;
    let summary = build_with_authority(&v1_req, &authority).unwrap();
    assert_eq!(summary.root_fingerprint, authority.fingerprint);

    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            expected_fingerprint: Some(&authority.fingerprint),
            accept_terms_digest: Some(&summary.manifest_sha256),
            ..AirgapVerifyRequest::new(&tar_path, "op-1")
        }),
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));

    let pinned = AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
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
    assert_eq!(verified.verified_entries, summary.entries_count);
    assert!(extract_dir.join("packs/essentials/pack.toml").is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for name in ["project-root.json", "airgap-watermarks.json"] {
            let mode = fs::symlink_metadata(state_dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} must be 0600");
        }
    }

    // A second bundle built from the same ceremony keeps the exact same root fingerprint and
    // verifies against the pinned state directory without re-pinning --root or fingerprint.
    let v2_tar = base.join("grdr-airgap-2.0.0.tar");
    let mut v2_req = request(&packs_dir, &v2_tar, "2.0.0");
    v2_req.base.tuf_version = 3;
    v2_req.security_floor = Some("1.5.0");
    let v2 = build_with_authority(&v2_req, &authority).unwrap();
    assert_eq!(v2.root_fingerprint, summary.root_fingerprint);
    verify_airgap_tar(&AirgapVerifyRequest {
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&v2.manifest_sha256),
        ..AirgapVerifyRequest::new(&v2_tar, "op-1")
    })
    .unwrap();

    // A bundle signed by freshly created local keys fails against the pinned project root.
    let rogue_tar = base.join("rogue-3.0.0.tar");
    let mut rogue_req = request(&packs_dir, &rogue_tar, "3.0.0");
    rogue_req.base.tuf_version = 4;
    let rogue = build_with_authority(&rogue_req, &rogue_authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&rogue.manifest_sha256),
            ..AirgapVerifyRequest::new(&rogue_tar, "op-1")
        }),
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));

    let below_floor_tar = base.join("below-floor-1.4.0.tar");
    let mut below_floor_req = request(&packs_dir, &below_floor_tar, "1.4.0");
    below_floor_req.base.tuf_version = 4;
    let below_floor = build_with_authority(&below_floor_req, &authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&below_floor.manifest_sha256),
            ..AirgapVerifyRequest::new(&below_floor_tar, "op-1")
        }),
        Err(AirgapCliError::Update(
            UpdateError::SecurityFloorViolation { .. }
        ))
    ));

    let downgrade_tar = base.join("downgrade-1.9.0.tar");
    let mut downgrade_req = request(&packs_dir, &downgrade_tar, "1.9.0");
    downgrade_req.base.tuf_version = 4;
    let downgrade = build_with_authority(&downgrade_req, &authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&downgrade.manifest_sha256),
            ..AirgapVerifyRequest::new(&downgrade_tar, "op-1")
        }),
        Err(AirgapCliError::Update(UpdateError::RollbackDetected { .. }))
    ));

    let tuf_downgrade_tar = base.join("tuf-downgrade-2.1.0.tar");
    let mut tuf_downgrade_req = request(&packs_dir, &tuf_downgrade_tar, "2.1.0");
    tuf_downgrade_req.base.tuf_version = 2;
    let tuf_downgrade = build_with_authority(&tuf_downgrade_req, &authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&tuf_downgrade.manifest_sha256),
            ..AirgapVerifyRequest::new(&tuf_downgrade_tar, "op-1")
        }),
        Err(AirgapCliError::Update(UpdateError::RollbackDetected { .. }))
    ));

    // Replaying an older TUF version under a different bundle_id is refused repository-wide.
    let replayed_ch_tar = base.join("replayed-ch-0.5.0.tar");
    let mut replayed_ch_req = request(&packs_dir, &replayed_ch_tar, "0.5.0");
    replayed_ch_req.base.bundle_id = "other-channel";
    replayed_ch_req.base.tuf_version = 1;
    let replayed_ch = build_with_authority(&replayed_ch_req, &authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&replayed_ch.manifest_sha256),
            ..AirgapVerifyRequest::new(&replayed_ch_tar, "op-1")
        }),
        Err(AirgapCliError::Update(UpdateError::RollbackDetected { .. }))
    ));

    // Independent channels keep independent bundle semver watermarks once TUF versions advance.
    let other_ch_tar = base.join("other-ch-0.5.0.tar");
    let mut other_ch_req = request(&packs_dir, &other_ch_tar, "0.5.0");
    other_ch_req.base.bundle_id = "other-channel";
    other_ch_req.base.tuf_version = 4;
    let other_ch = build_with_authority(&other_ch_req, &authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&other_ch.manifest_sha256),
        ..AirgapVerifyRequest::new(&other_ch_tar, "op-1")
    })
    .unwrap();

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn one_custodian_signature_and_shared_key_directory_are_refused() {
    let base =
        std::env::temp_dir().join(format!("grdr-airgap-one-{}", uuid::Uuid::now_v7().simple()));
    let packs_dir = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-2").unwrap();

    let shared_dir = base.join("shared-keys");
    let first = run_keys_ceremony(&KeysCeremonyArgs {
        phase: CeremonyPhase::Contribute,
        kind: Some(CeremonyKindCli::Project),
        ceremony_id: "shared-test".into(),
        role: Some("release-signer".into()),
        environment: Some("env-a".into()),
        key_dir: Some(shared_dir.clone()),
        contributions: Vec::new(),
        signatures: Vec::new(),
        draft: None,
        online_keys: None,
        deployment_id: None,
        keys: Default::default(),
        threshold: 2,
        expires_days: Some(90),
        env_keys: Vec::new(),
        contribution_digests: Vec::new(),
        out: Some(base.join("c1.json")),
        out_dir: None,
        json: false,
    });
    assert!(first.is_ok());
    let second = run_keys_ceremony(&KeysCeremonyArgs {
        phase: CeremonyPhase::Contribute,
        kind: Some(CeremonyKindCli::Project),
        ceremony_id: "shared-test".into(),
        role: Some("rebuilder".into()),
        environment: Some("env-b".into()),
        key_dir: Some(shared_dir.clone()),
        contributions: Vec::new(),
        signatures: Vec::new(),
        draft: None,
        online_keys: None,
        deployment_id: None,
        keys: Default::default(),
        threshold: 2,
        expires_days: Some(90),
        env_keys: Vec::new(),
        contribution_digests: Vec::new(),
        out: Some(base.join("c2.json")),
        out_dir: None,
        json: false,
    });
    assert!(
        matches!(&second, Err(AirgapCliError::InvalidInput(msg)) if msg.starts_with("GRDR-AIRGAP-0003")),
        "two threshold keys in one key_dir must fail with GRDR-AIRGAP-0003: {second:?}"
    );
    assert!(!shared_dir.join("rebuilder.key").exists());

    let tar_path = base.join("grdr-airgap.tar");
    let AirgapBuildOutcome::Staged(staged) =
        build_full_airgap_tar(&request(&packs_dir, &tar_path, "1.0.0")).unwrap()
    else {
        panic!("expected a staged manifest");
    };

    fs::copy(
        authority.key("rebuilder-binaries").unwrap(),
        shared_dir.join("rebuilder.key"),
    )
    .unwrap();
    assert!(
        sign_manifest_file(
            Path::new(&staged.manifest_path),
            &staged.manifest_sha256,
            &shared_dir.join("release-signer.key"),
            &KeyHolder::File,
            &base.join("shared-sig.json"),
            &|_| {},
        )
        .is_err()
    );

    let signed = authority
        .sign_staged(
            Path::new(&staged.manifest_path),
            &staged.manifest_sha256,
            Path::new(&staged.targets_path),
        )
        .unwrap();
    let assemble = |manifest: &[PathBuf], targets: &[PathBuf]| {
        let mut assembling = request(&packs_dir, &tar_path, "1.0.0");
        assembling.base.created_at = staged.created_at;
        assembling.base.signing = BuildSigning::Assemble(AssembleSigning {
            project_root: &authority.root_path,
            expected_root_fingerprint: &authority.fingerprint,
            tuf_keys: &signed.tuf_keys,
            manifest_signatures: manifest,
            targets_signatures: targets,
        });
        build_full_airgap_tar(&assembling)
    };
    assert!(
        assemble(&signed.manifest[..1], &signed.targets).is_err(),
        "one environment's manifest signature must not assemble a bundle"
    );
    assert!(
        assemble(&signed.manifest, &signed.targets[..1]).is_err(),
        "one environment's targets signature must not assemble a bundle"
    );
    let snapshot_only = [authority.role_keys(TufRole::Snapshot).unwrap()[0].to_path_buf()];
    let mut no_timestamp = request(&packs_dir, &tar_path, "1.0.0");
    no_timestamp.base.created_at = staged.created_at;
    no_timestamp.base.signing = BuildSigning::Assemble(AssembleSigning {
        project_root: &authority.root_path,
        expected_root_fingerprint: &authority.fingerprint,
        tuf_keys: &snapshot_only,
        manifest_signatures: &signed.manifest,
        targets_signatures: &signed.targets,
    });
    assert!(
        build_full_airgap_tar(&no_timestamp).is_err(),
        "an assembly without the timestamp key must fail"
    );
    let root_key = [authority.key("release-signer-root").unwrap().to_path_buf()];
    let mut root_as_online = request(&packs_dir, &tar_path, "1.0.0");
    root_as_online.base.created_at = staged.created_at;
    root_as_online.base.signing = BuildSigning::Assemble(AssembleSigning {
        project_root: &authority.root_path,
        expected_root_fingerprint: &authority.fingerprint,
        tuf_keys: &root_key,
        manifest_signatures: &signed.manifest,
        targets_signatures: &signed.targets,
    });
    assert!(
        build_full_airgap_tar(&root_as_online).is_err(),
        "a root key must not sign snapshot or timestamp"
    );
    assert!(!tar_path.exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn enrolment_pins_project_and_deployment_roots_for_verification_and_import() {
    let base = crate::fs_safe::private_test_base_dir().join(format!(
        "grdr-airgap-enrol-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let packs_dir = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-enrol").unwrap();
    let other_authority = create_authority(&base.join("other-auth"), "other-enrol").unwrap();

    let dep_dir = base.join("dep-ceremony");
    run_phased_ceremony(
        &dep_dir,
        CeremonyKindCli::Deployment,
        "dep-enrol",
        &[("custodian-1", "env-dep-1")],
        1,
    )
    .unwrap();
    let dep_root_path = dep_dir.join("out/1.root.json");
    let dep_root = read_root_metadata_file(&dep_root_path).unwrap();
    let dep_fp = root_fingerprint(&dep_root.signed).unwrap();

    let state_dir = base.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    crate::enrol_state::write_enrolled_record_for_tests(
        &state_dir,
        Some(&authority.fingerprint),
        Some(&dep_fp),
    );

    let tar_path = base.join("pinned.tar");
    let summary =
        build_with_authority(&request(&packs_dir, &tar_path, "1.0.0"), &authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&summary.manifest_sha256),
        ..AirgapVerifyRequest::new(&tar_path, "op-enrol")
    })
    .unwrap();

    let rogue_dep_dir = base.join("rogue-dep");
    run_phased_ceremony(
        &rogue_dep_dir,
        CeremonyKindCli::Deployment,
        "rogue-dep",
        &[("custodian-1", "env-rogue-dep")],
        1,
    )
    .unwrap();
    let rogue_dep_keys = base.join("rogue-dep-keys");
    fs::create_dir_all(&rogue_dep_keys).unwrap();
    fs::copy(
        crate::airgap::airgap_s31_authority::custodian_key_path(&rogue_dep_dir, "custodian-1"),
        rogue_dep_keys.join("deployment-fleet.key"),
    )
    .unwrap();
    let v2_tar = base.join("v2.tar");
    let mut v2_req = request(&packs_dir, &v2_tar, "1.1.0");
    v2_req.base.tuf_version = 2;
    let v2_sum = build_with_authority(&v2_req, &authority).unwrap();
    let bad_dep_import = run_server_airgap_import(&ServerAirgapImportArgs {
        bundle: v2_tar,
        options: ImportOptions {
            common: CommonImportOptions {
                root: None,
                expected_fingerprint: None,
                state_dir: state_dir.clone(),
                blob_store_dir: base.join("blobs"),
                mirror_dir: None,
                org_id: "site-enrol".into(),
                registry_out: None,
                installed_base_sha256: None,
                print_root: false,
                accept_terms: Some(v2_sum.manifest_sha256),
                operator_id: "op-enrol".into(),
                yanks_file: None,
                deployment_root: Some(rogue_dep_dir.join("out/1.root.json")),
                resume_session: None,
                pause_after_blobs: None,
                json: false,
            },
            deployment_key_dir: Some(rogue_dep_keys),
            keys: Default::default(),
            deployment_keys: Vec::new(),
            valid_hours: None,
        },
    });
    assert!(matches!(
        bad_dep_import,
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));

    // Bootstrapping a fresh enrolled state with a mismatched --root fails against enrolment pin,
    // even when a conflicting --expected-fingerprint is passed on the CLI.
    let state_dir2 = base.join("state-fresh-enrolled");
    fs::create_dir_all(&state_dir2).unwrap();
    crate::enrol_state::write_enrolled_record_for_tests(
        &state_dir2,
        Some(&authority.fingerprint),
        Some(&dep_fp),
    );

    let other_tar = base.join("other.tar");
    let other_sum =
        build_with_authority(&request(&packs_dir, &other_tar, "1.0.0"), &other_authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            override_root: Some(&other_authority.root_path),
            expected_fingerprint: Some(&other_authority.fingerprint),
            state_dir: Some(&state_dir2),
            accept_terms_digest: Some(&other_sum.manifest_sha256),
            ..AirgapVerifyRequest::new(&other_tar, "op-enrol")
        }),
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));

    // Corrupt enrolment-state.json fails closed rather than dropping the enrolment root pin.
    fs::write(state_dir2.join("enrolment-state.json"), b"{corrupt").unwrap();
    assert!(
        verify_airgap_tar(&AirgapVerifyRequest {
            override_root: Some(&authority.root_path),
            expected_fingerprint: Some(&authority.fingerprint),
            state_dir: Some(&state_dir2),
            accept_terms_digest: Some(&summary.manifest_sha256),
            ..AirgapVerifyRequest::new(&tar_path, "op-enrol")
        })
        .is_err()
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn prerelease_semver_equivocation_and_multichannel_root_rotation_recovery() {
    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;
    use grdr_update::{RootKeyRole, TufRole, sign_metadata};

    let base =
        std::env::temp_dir().join(format!("grdr-airgap-rot-{}", uuid::Uuid::now_v7().simple()));
    let packs_dir = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-rot").unwrap();
    let state_dir = base.join("state");

    let tar_a1 = base.join("a1.tar");
    let mut req_a1 = request(&packs_dir, &tar_a1, "1.0.0-rc.2");
    req_a1.base.bundle_id = "channel-a";
    req_a1.base.tuf_version = 5;
    req_a1.security_floor = Some("1.0.0-rc.2");
    let sum_a1 = build_with_authority(&req_a1, &authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        expected_fingerprint: Some(&authority.fingerprint),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&sum_a1.manifest_sha256),
        ..AirgapVerifyRequest::new(&tar_a1, "op-1")
    })
    .unwrap();

    let tar_pre_down = base.join("pre-down.tar");
    let mut req_pre = request(&packs_dir, &tar_pre_down, "1.0.0-rc.1");
    req_pre.base.bundle_id = "channel-a";
    req_pre.base.tuf_version = 6;
    let sum_pre = build_with_authority(&req_pre, &authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&sum_pre.manifest_sha256),
            ..AirgapVerifyRequest::new(&tar_pre_down, "op-1")
        }),
        Err(AirgapCliError::Update(
            UpdateError::SecurityFloorViolation { .. }
        ))
    ));

    let docs_alt = base.join("docs-alt");
    fs::create_dir_all(&docs_alt).unwrap();
    fs::write(
        docs_alt.join("release-notes.md"),
        b"# Alternate release notes",
    )
    .unwrap();
    let tar_equiv = base.join("equiv.tar");
    let mut req_equiv = request(&packs_dir, &tar_equiv, "1.0.0-rc.2");
    req_equiv.docs_dir = Some(&docs_alt);
    req_equiv.base.bundle_id = "channel-a";
    req_equiv.base.tuf_version = 6;
    let sum_equiv = build_with_authority(&req_equiv, &authority).unwrap();
    assert!(matches!(
        verify_airgap_tar(&AirgapVerifyRequest {
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&sum_equiv.manifest_sha256),
            ..AirgapVerifyRequest::new(&tar_equiv, "op-1")
        }),
        Err(AirgapCliError::Update(UpdateError::MixAndMatchDetected(_)))
    ));

    let tar_b1 = base.join("b1.tar");
    let mut req_b1 = request(&packs_dir, &tar_b1, "1.0.0");
    req_b1.base.bundle_id = "channel-b";
    req_b1.base.tuf_version = 6;
    let sum_b1 = build_with_authority(&req_b1, &authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&sum_b1.manifest_sha256),
        ..AirgapVerifyRequest::new(&tar_b1, "op-1")
    })
    .unwrap();

    // Rotate project root v1 -> v2 with fresh targets, snapshot and timestamp keys, which resets
    // the trusted versions of those roles.
    let mut root_v2_meta = read_root_metadata_file(&authority.root_path)
        .unwrap()
        .signed;
    root_v2_meta.version = 2;
    let mut v2_keys = authority.keys.clone();
    for (tuf_role, roles) in [
        (
            TufRole::Targets,
            &["release-signer-targets", "rebuilder-targets"][..],
        ),
        (TufRole::Snapshot, &["release-signer-snapshot"][..]),
        (TufRole::Timestamp, &["release-signer-timestamp"][..]),
    ] {
        let mut key_ids = Vec::new();
        for role in roles {
            let fresh = SigningKeypair::generate().unwrap();
            let dir = base.join(format!("rotated/{role}"));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("{role}.key"));
            crate::fs_safe::atomic_write_bytes(&path, fresh.seed_b64().as_bytes(), true).unwrap();
            root_v2_meta
                .keys
                .insert(fresh.key_id().to_owned(), fresh.public_info());
            key_ids.push(fresh.key_id().to_owned());
            v2_keys.insert((*role).to_owned(), path);
        }
        let threshold = u32::try_from(key_ids.len()).unwrap();
        root_v2_meta
            .roles
            .insert(tuf_role, RootKeyRole { key_ids, threshold });
    }
    let signer_kp = crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(
        authority.key("release-signer-root").unwrap(),
    )
    .unwrap();
    let rebuilder_kp = crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(
        authority.key("rebuilder-root").unwrap(),
    )
    .unwrap();
    let root_v2_signed = sign_metadata(root_v2_meta, &[&signer_kp, &rebuilder_kp]).unwrap();
    let root_v2_path = base.join("2.root.json");
    fs::write(
        &root_v2_path,
        serde_json::to_vec_pretty(&root_v2_signed).unwrap(),
    )
    .unwrap();
    let v2_authority = crate::airgap::airgap_s31_authority::S31Authority {
        root_path: root_v2_path.clone(),
        fingerprint: root_fingerprint(&root_v2_signed.signed).unwrap(),
        keys: v2_keys,
    };

    // Channel A imports v2-signed bundle at TUF version 1 (resetting rotated roles across all channels).
    let tar_a2 = base.join("a2.tar");
    let mut req_a2 = request(&packs_dir, &tar_a2, "1.0.0");
    req_a2.base.bundle_id = "channel-a";
    req_a2.base.tuf_version = 1;
    let sum_a2 = build_with_authority(&req_a2, &v2_authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&root_v2_path),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&sum_a2.manifest_sha256),
        ..AirgapVerifyRequest::new(&tar_a2, "op-1")
    })
    .unwrap();

    let tar_b2 = base.join("b2.tar");
    let mut req_b2 = request(&packs_dir, &tar_b2, "1.1.0");
    req_b2.base.bundle_id = "channel-b";
    req_b2.base.tuf_version = 1;
    let sum_b2 = build_with_authority(&req_b2, &v2_authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&sum_b2.manifest_sha256),
        ..AirgapVerifyRequest::new(&tar_b2, "op-1")
    })
    .expect("channel-b must recover at TUF version 1 after channel-a applied key-rotating root v2");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn deployment_vouch_rejects_half_flags_and_shared_dir_accepts_separate_keys() {
    let base = std::env::temp_dir().join(format!(
        "grdr-airgap-vouch-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let packs_dir = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-vouch").unwrap();
    let tar_path = base.join("vouch.tar");
    let summary =
        build_with_authority(&request(&packs_dir, &tar_path, "1.0.0"), &authority).unwrap();

    let dep_dir = base.join("dep-2of2");
    run_phased_ceremony(
        &dep_dir,
        CeremonyKindCli::Deployment,
        "dep-2of2",
        &[("c1", "env-1"), ("c2", "env-2")],
        2,
    )
    .unwrap();
    let dep_root = dep_dir.join("out/1.root.json");
    let key1 = crate::airgap::airgap_s31_authority::custodian_key_path(&dep_dir, "c1");
    let key2 = crate::airgap::airgap_s31_authority::custodian_key_path(&dep_dir, "c2");

    let mk_opts = |name: &str,
                   deployment_root: Option<std::path::PathBuf>,
                   deployment_key_dir: Option<std::path::PathBuf>,
                   deployment_keys: Vec<std::path::PathBuf>| ImportOptions {
        common: CommonImportOptions {
            root: Some(authority.root_path.clone()),
            expected_fingerprint: Some(authority.fingerprint.clone()),
            state_dir: base.join(format!("state-{name}")),
            blob_store_dir: base.join(format!("blobs-{name}")),
            mirror_dir: None,
            org_id: "site-vouch".into(),
            registry_out: None,
            installed_base_sha256: None,
            print_root: false,
            accept_terms: Some(summary.manifest_sha256.clone()),
            operator_id: "op-vouch".into(),
            yanks_file: None,
            deployment_root,
            resume_session: None,
            pause_after_blobs: None,
            json: false,
        },
        deployment_key_dir,
        keys: Default::default(),
        deployment_keys,
        valid_hours: None,
    };

    assert!(matches!(
        run_server_airgap_import(&ServerAirgapImportArgs {
            bundle: tar_path.clone(),
            options: mk_opts("half-root", Some(dep_root.clone()), None, Vec::new()),
        }),
        Err(AirgapCliError::InvalidInput(_))
    ));
    assert!(matches!(
        run_server_airgap_import(&ServerAirgapImportArgs {
            bundle: tar_path.clone(),
            options: mk_opts("half-keys", None, None, vec![key1.clone(), key2.clone()]),
        }),
        Err(AirgapCliError::InvalidInput(_))
    ));

    let shared_dir = base.join("shared-dep-keys");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::copy(&key1, shared_dir.join("c1.key")).unwrap();
    fs::copy(&key2, shared_dir.join("c2.key")).unwrap();
    assert!(
        run_server_airgap_import(&ServerAirgapImportArgs {
            bundle: tar_path.clone(),
            options: mk_opts(
                "shared-dir",
                Some(dep_root.clone()),
                Some(shared_dir),
                Vec::new(),
            ),
        })
        .is_err()
    );

    let ok = run_server_airgap_import(&ServerAirgapImportArgs {
        bundle: tar_path,
        options: mk_opts("sep-keys", Some(dep_root), None, vec![key1, key2]),
    })
    .unwrap();
    assert!(ok.freshness_vouch_issued);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn pinned_root_changes_only_through_a_signed_rotation() {
    use grdr_crypto::SigningKeypair;
    use grdr_update::sign_metadata;

    let base = std::env::temp_dir().join(format!(
        "grdr-airgap-rotate-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let packs_dir = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-rotate").unwrap();
    let state_dir = base.join("state");
    let pinned_fingerprint = || {
        let pinned = read_root_metadata_file(&state_dir.join("project-root.json")).unwrap();
        root_fingerprint(&pinned.signed).unwrap()
    };

    let v1_tar = base.join("v1.tar");
    let mut v1_req = request(&packs_dir, &v1_tar, "1.0.0");
    v1_req.base.tuf_version = 2;
    let v1 = build_with_authority(&v1_req, &authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        expected_fingerprint: Some(&authority.fingerprint),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&v1.manifest_sha256),
        ..AirgapVerifyRequest::new(&v1_tar, "op-1")
    })
    .unwrap();
    assert_eq!(pinned_fingerprint(), authority.fingerprint);

    let next_tar = base.join("next.tar");
    let mut next_req = request(&packs_dir, &next_tar, "1.1.0");
    next_req.base.tuf_version = 3;
    let next = build_with_authority(&next_req, &authority).unwrap();
    let verify_next_with_root = |root: &Path| {
        verify_airgap_tar(&AirgapVerifyRequest {
            override_root: Some(root),
            state_dir: Some(&state_dir),
            accept_terms_digest: Some(&next.manifest_sha256),
            ..AirgapVerifyRequest::new(&next_tar, "op-1")
        })
    };

    let mut v2_meta = read_root_metadata_file(&authority.root_path)
        .unwrap()
        .signed;
    v2_meta.version = 2;
    let release_signer = crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(
        authority.key("release-signer-root").unwrap(),
    )
    .unwrap();
    let rebuilder = crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(
        authority.key("rebuilder-root").unwrap(),
    )
    .unwrap();
    let write_root = |name: &str, root: &grdr_update::SignedMetadata<grdr_update::RootMetadata>| {
        let path = base.join(name);
        fs::write(&path, serde_json::to_vec_pretty(root).unwrap()).unwrap();
        path
    };

    let refused_signature = |result: Result<
        (AirgapVerificationOutcome, String),
        AirgapCliError,
    >| {
        assert!(
            matches!(
                &result,
                Err(AirgapCliError::Update(UpdateError::InvalidSignature(msg))) if msg.contains("role Root")
            ),
            "{result:?}"
        );
        assert_eq!(pinned_fingerprint(), authority.fingerprint);
    };

    // An attacker's root names only the attacker's key and meets its own threshold, but the
    // pinned root's threshold never signed it.
    let rogue = SigningKeypair::generate().unwrap();
    let mut rogue_meta = v2_meta.clone();
    rogue_meta.keys = std::collections::BTreeMap::from([(
        rogue.key_id().to_owned(),
        grdr_model::TrustedKeyInfo {
            key_id: rogue.key_id().to_owned(),
            public_key_b64: rogue.public_key_b64(),
            purposes: Vec::new(),
        },
    )]);
    for role in rogue_meta.roles.values_mut() {
        role.key_ids = vec![rogue.key_id().to_owned()];
        role.threshold = 1;
    }
    let rogue_path = write_root(
        "rogue.root.json",
        &sign_metadata(rogue_meta, &[&rogue]).unwrap(),
    );
    refused_signature(verify_next_with_root(&rogue_path));

    // One compromised custodian alone cannot rotate the pin.
    let one_custodian_path = write_root(
        "one-custodian.root.json",
        &sign_metadata(v2_meta.clone(), &[&release_signer]).unwrap(),
    );
    refused_signature(verify_next_with_root(&one_custodian_path));

    // A properly signed root edited after signing is refused by the signature check alone.
    let mut tampered = sign_metadata(v2_meta.clone(), &[&release_signer, &rebuilder]).unwrap();
    tampered.signed.expires = tampered
        .signed
        .expires
        .checked_add(jiff::SignedDuration::from_hours(24))
        .unwrap();
    let tampered_path = write_root("tampered.root.json", &tampered);
    refused_signature(verify_next_with_root(&tampered_path));

    // A rotation signed by the current root threshold moves the pin to the new fingerprint.
    let v2 = sign_metadata(v2_meta, &[&release_signer, &rebuilder]).unwrap();
    let v2_fingerprint = root_fingerprint(&v2.signed).unwrap();
    assert_ne!(v2_fingerprint, authority.fingerprint);
    let v2_path = write_root("2.root.json", &v2);
    let v2_authority = crate::airgap::airgap_s31_authority::S31Authority {
        root_path: v2_path.clone(),
        fingerprint: v2_fingerprint.clone(),
        ..authority.clone()
    };
    let rotated_tar = base.join("rotated.tar");
    let mut rotated_req = request(&packs_dir, &rotated_tar, "1.1.0");
    rotated_req.base.tuf_version = 3;
    let rotated = build_with_authority(&rotated_req, &v2_authority).unwrap();
    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&v2_path),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&rotated.manifest_sha256),
        ..AirgapVerifyRequest::new(&rotated_tar, "op-1")
    })
    .unwrap();
    assert_eq!(pinned_fingerprint(), v2_fingerprint);

    let root_rollback = |result: Result<(AirgapVerificationOutcome, String), AirgapCliError>| {
        assert!(
            matches!(
                &result,
                Err(AirgapCliError::Update(UpdateError::RollbackDetected { role, .. })) if role == "project::root"
            ),
            "{result:?}"
        );
        assert_eq!(pinned_fingerprint(), v2_fingerprint);
    };

    // A newer bundle that still carries the replaced root is refused for that root alone.
    let stale_tar = base.join("stale.tar");
    let mut stale_req = request(&packs_dir, &stale_tar, "1.3.0");
    stale_req.base.tuf_version = 5;
    let stale = build_with_authority(&stale_req, &authority).unwrap();
    root_rollback(verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&v2_path),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&stale.manifest_sha256),
        ..AirgapVerifyRequest::new(&stale_tar, "op-1")
    }));

    // The previous root can no longer replace the rotated pin.
    let later_tar = base.join("later.tar");
    let mut later_req = request(&packs_dir, &later_tar, "1.2.0");
    later_req.base.tuf_version = 4;
    let later = build_with_authority(&later_req, &authority).unwrap();
    root_rollback(verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&later.manifest_sha256),
        ..AirgapVerifyRequest::new(&later_tar, "op-1")
    }));

    let _ = fs::remove_dir_all(&base);
}

#[path = "airgap_trust_anchor_tests.rs"]
mod trust_anchor_tests;

#[test]
fn deferred_commit_refuses_to_overwrite_a_journal_advanced_by_a_concurrent_import() {
    let base = std::env::temp_dir().join(format!(
        "grdr-airgap-defer-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let packs_dir = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-1").unwrap();
    let state_dir = base.join("state");

    let v1_tar = base.join("grdr-airgap-1.0.0.tar");
    let mut v1_req = request(&packs_dir, &v1_tar, "1.0.0");
    v1_req.base.tuf_version = 2;
    let v1 = build_with_authority(&v1_req, &authority).unwrap();
    let v2_tar = base.join("grdr-airgap-2.0.0.tar");
    let mut v2_req = request(&packs_dir, &v2_tar, "2.0.0");
    v2_req.base.tuf_version = 3;
    let v2 = build_with_authority(&v2_req, &authority).unwrap();

    let (_, _, pending) = verify_airgap_tar_deferred(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        expected_fingerprint: Some(&authority.fingerprint),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&v1.manifest_sha256),
        ..AirgapVerifyRequest::new(&v1_tar, "op-1")
    })
    .unwrap();
    let pending = pending.expect("state_dir yields a pending commit");

    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&authority.root_path),
        expected_fingerprint: Some(&authority.fingerprint),
        state_dir: Some(&state_dir),
        accept_terms_digest: Some(&v2.manifest_sha256),
        ..AirgapVerifyRequest::new(&v2_tar, "op-2")
    })
    .unwrap();
    let advanced = load_airgap_journal(&state_dir).unwrap();

    assert!(matches!(
        pending.commit(),
        Err(AirgapCliError::InvalidInput(_))
    ));
    assert_eq!(load_airgap_journal(&state_dir).unwrap(), advanced);
    let _ = fs::remove_dir_all(&base);
}
