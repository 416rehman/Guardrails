// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_model::SigningKeypairExt as _;
use jiff::Timestamp;

use crate::{
    AirgapArtifact, AirgapBundleEntry, AirgapBundleManifest, BundleApprovalState,
    FreshnessStatement, PackKind, RolloutHaltEntry, RootKeyRole, RootMetadata, SignedMetadata,
    SignerClass, SlotState, SnapshotMetadata, SnapshotTargetRef, TargetArtifact, TargetDescriptor,
    TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, UpdateError, UpdateFreshness,
    UpdateSlot, UpdateTrust, canonical_sha256, sign_dsse_envelope, sign_metadata,
    verify_airgap_bundle,
};

fn ts(sec: i64) -> Timestamp {
    Timestamp::from_second(sec).expect("valid timestamp")
}

fn build_project_root(
    release_signer: &SigningKeypair,
    rebuilder: &SigningKeypair,
    version: u64,
    expires: Timestamp,
) -> SignedMetadata<RootMetadata> {
    let mut keys = BTreeMap::new();
    keys.insert(
        release_signer.key_id().to_owned(),
        release_signer.public_info(),
    );
    keys.insert(rebuilder.key_id().to_owned(), rebuilder.public_info());

    let mut roles = BTreeMap::new();
    roles.insert(
        TufRole::Root,
        RootKeyRole {
            key_ids: vec![
                release_signer.key_id().to_owned(),
                rebuilder.key_id().to_owned(),
            ],
            threshold: 2,
        },
    );
    roles.insert(
        TufRole::Binaries,
        RootKeyRole {
            key_ids: vec![
                release_signer.key_id().to_owned(),
                rebuilder.key_id().to_owned(),
            ],
            threshold: 2,
        },
    );
    for role in [
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
        TufRole::Content,
    ] {
        roles.insert(
            role,
            RootKeyRole {
                key_ids: vec![release_signer.key_id().to_owned()],
                threshold: 1,
            },
        );
    }

    sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version,
            expires,
            keys,
            roles,
        },
        &[release_signer, rebuilder],
    )
    .expect("sign project root")
}

type ProjectChain = (
    SignedMetadata<TimestampMetadata>,
    SignedMetadata<SnapshotMetadata>,
    SignedMetadata<TargetsMetadata>,
    SignedMetadata<TargetsMetadata>,
);

fn build_project_chain_with_keys(
    release_signer: &SigningKeypair,
    rebuilder: &SigningKeypair,
    expires: Timestamp,
    version: u64,
    binary_bytes: &[u8],
) -> ProjectChain {
    let mut bin_targets = BTreeMap::new();
    bin_targets.insert(
        "binaries/linux/x86_64/grdr-daemon/1.0.0".into(),
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: SignerClass::ProjectBinaries,
            version: format!("1.0.{version}"),
            generation: 10u64.saturating_add(version),
            sha256: canonical_sha256(binary_bytes),
            length: u64::try_from(binary_bytes.len()).expect("len"),
        },
    );
    let binaries = sign_metadata(
        TargetsMetadata {
            role: TufRole::Binaries,
            version,
            expires,
            targets: bin_targets,
        },
        &[release_signer, rebuilder],
    )
    .expect("sign binaries");

    let mut content_targets = BTreeMap::new();
    content_targets.insert(
        "content/detection/essentials/1.0.0".into(),
        TargetDescriptor {
            role: TufRole::Content,
            pack_kind: PackKind::Detection,
            signer_class: SignerClass::ProjectContent,
            version: "1.0.0".into(),
            generation: version,
            sha256: canonical_sha256(b"essentials-pack"),
            length: 15,
        },
    );
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version,
            expires,
            targets: content_targets,
        },
        &[release_signer],
    )
    .expect("sign targets");

    let mut snap_meta = BTreeMap::new();
    let targets_bytes = serde_json::to_vec(&targets.signed).expect("targets json");
    let bin_bytes = serde_json::to_vec(&binaries.signed).expect("binaries json");
    snap_meta.insert(
        TufRole::Targets,
        SnapshotTargetRef {
            version,
            sha256: canonical_sha256(&targets_bytes),
            length: u64::try_from(targets_bytes.len()).expect("len"),
        },
    );
    snap_meta.insert(
        TufRole::Binaries,
        SnapshotTargetRef {
            version,
            sha256: canonical_sha256(&bin_bytes),
            length: u64::try_from(bin_bytes.len()).expect("len"),
        },
    );

    let snapshot = sign_metadata(
        SnapshotMetadata {
            version,
            expires,
            meta: snap_meta,
        },
        &[release_signer],
    )
    .expect("sign snapshot");

    let snap_bytes = serde_json::to_vec(&snapshot.signed).expect("snapshot json");
    let timestamp = sign_metadata(
        TimestampMetadata {
            version,
            expires,
            snapshot: SnapshotTargetRef {
                version,
                sha256: canonical_sha256(&snap_bytes),
                length: u64::try_from(snap_bytes.len()).expect("len"),
            },
        },
        &[release_signer],
    )
    .expect("sign timestamp");

    (timestamp, snapshot, targets, binaries)
}

fn build_deployment_root(expires: Timestamp) -> (SigningKeypair, SignedMetadata<RootMetadata>) {
    let fleet = SigningKeypair::generate().expect("fleet key");
    let mut keys = BTreeMap::new();
    keys.insert(fleet.key_id().to_owned(), fleet.public_info());

    let mut roles = BTreeMap::new();
    for role in [
        TufRole::Root,
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
        TufRole::Fleet,
    ] {
        roles.insert(
            role,
            RootKeyRole {
                key_ids: vec![fleet.key_id().to_owned()],
                threshold: 1,
            },
        );
    }

    let root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Deployment,
            version: 1,
            expires,
            keys,
            roles,
        },
        &[&fleet],
    )
    .expect("sign deployment root");
    (fleet, root)
}

#[test]
fn dual_root_separates_binaries_from_deployment_policy() {
    let now = ts(1_760_000_000);
    let expires = ts(now.as_second().saturating_add(86_400));
    let binary_payload = b"grdr-daemon-elf-binary";

    let release_signer = SigningKeypair::generate().expect("release");
    let rebuilder = SigningKeypair::generate().expect("rebuilder");
    let proj_root = build_project_root(
        &release_signer,
        &rebuilder,
        1,
        ts(now.as_second().saturating_add(86_400 * 365)),
    );
    let (proj_ts, proj_snap, proj_targets, proj_bins) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 1, binary_payload);
    let (fleet, dep_root) = build_deployment_root(ts(now.as_second().saturating_add(86_400 * 30)));

    let mut trust = UpdateTrust::new(proj_root, now)
        .expect("proj trust")
        .with_deployment_root(dep_root, now)
        .expect("dep trust");

    let res = trust
        .verify_project_chain(
            &proj_ts,
            &proj_snap,
            &proj_targets,
            Some(&proj_bins),
            None,
            now,
        )
        .expect("verify project chain");
    assert_eq!(res.freshness, UpdateFreshness::Current);
    assert!(res.enforcement_active);

    let partial_dsse = sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        binary_payload,
        &[&release_signer],
    )
    .expect("partial dsse");
    assert!(matches!(
        trust.verify_target_artifact(
            TufRootKind::Project,
            &proj_snap,
            &proj_bins,
            None,
            &TargetArtifact {
                path: "binaries/linux/x86_64/grdr-daemon/1.0.0",
                bytes: binary_payload,
                dsse: Some(&partial_dsse),
            },
            now,
        ),
        Err(UpdateError::InvalidSignature(_))
    ));

    let dsse = sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        binary_payload,
        &[&release_signer, &rebuilder],
    )
    .expect("full dsse");
    let desc = trust
        .verify_target_artifact(
            TufRootKind::Project,
            &proj_snap,
            &proj_bins,
            None,
            &TargetArtifact {
                path: "binaries/linux/x86_64/grdr-daemon/1.0.0",
                bytes: binary_payload,
                dsse: Some(&dsse),
            },
            now,
        )
        .expect("verified binary");
    assert_eq!(desc.generation, 11);

    let err = trust
        .verify_target_artifact(
            TufRootKind::Deployment,
            &proj_snap,
            &proj_bins,
            None,
            &TargetArtifact {
                path: "binaries/linux/x86_64/grdr-daemon/1.0.0",
                bytes: binary_payload,
                dsse: None,
            },
            now,
        )
        .expect_err("deployment root must not authorize binary");
    assert!(matches!(err, UpdateError::UnauthorizedRoot(_)));

    let policy_bytes = br#"{"layer":"org","mode":"block"}"#;
    let mut dep_targets_map = BTreeMap::new();
    dep_targets_map.insert(
        "policy/org/layer-1".into(),
        TargetDescriptor {
            role: TufRole::Targets,
            pack_kind: PackKind::LayerDocument,
            signer_class: SignerClass::Deployment,
            version: "1.0.0".into(),
            generation: 2,
            sha256: canonical_sha256(policy_bytes),
            length: u64::try_from(policy_bytes.len()).expect("len"),
        },
    );
    let dep_targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires,
            targets: dep_targets_map,
        },
        &[&fleet],
    )
    .expect("dep targets");
    let dep_targets_bytes = serde_json::to_vec(&dep_targets.signed).expect("dep targets json");
    let dep_snap = sign_metadata(
        SnapshotMetadata {
            version: 1,
            expires,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&dep_targets_bytes),
                    length: u64::try_from(dep_targets_bytes.len()).expect("len"),
                },
            )]),
        },
        &[&fleet],
    )
    .expect("dep snap");
    let dep_dsse = sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        policy_bytes,
        &[&fleet],
    )
    .expect("dep dsse");
    assert!(
        trust
            .verify_target_artifact(
                TufRootKind::Deployment,
                &dep_snap,
                &dep_targets,
                None,
                &TargetArtifact {
                    path: "policy/org/layer-1",
                    bytes: policy_bytes,
                    dsse: Some(&dep_dsse),
                },
                now,
            )
            .is_ok()
    );
}

#[test]
fn rejects_rollback_freeze_and_mix_and_match_and_continues_enforcement_when_stale() {
    let now = ts(1_760_000_000);
    let expires = ts(now.as_second().saturating_add(3600));
    let release_signer = SigningKeypair::generate().expect("release");
    let rebuilder = SigningKeypair::generate().expect("rebuilder");
    let proj_root = build_project_root(
        &release_signer,
        &rebuilder,
        1,
        ts(now.as_second().saturating_add(86_400 * 365)),
    );
    let (proj_ts_v2, proj_snap_v2, proj_targets_v2, proj_bins_v2) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 2, b"bin-v2");
    let (fleet, dep_root) = build_deployment_root(ts(now.as_second().saturating_add(86_400 * 30)));

    let mut trust = UpdateTrust::new(proj_root, now)
        .expect("trust")
        .with_deployment_root(dep_root, now)
        .expect("dep");

    trust
        .verify_project_chain(
            &proj_ts_v2,
            &proj_snap_v2,
            &proj_targets_v2,
            Some(&proj_bins_v2),
            None,
            now,
        )
        .expect("v2 valid");

    let (proj_ts_v1, proj_snap_v1, proj_targets_v1, proj_bins_v1) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 1, b"bin-v1");
    assert!(matches!(
        trust.verify_project_chain(
            &proj_ts_v1,
            &proj_snap_v1,
            &proj_targets_v1,
            Some(&proj_bins_v1),
            None,
            now
        ),
        Err(UpdateError::RollbackDetected { .. })
    ));

    let (_proj_ts_v3, _proj_snap_v3, proj_targets_v3, _) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 3, b"bin-v3");
    assert!(matches!(
        trust.verify_project_chain(
            &proj_ts_v2,
            &proj_snap_v2,
            &proj_targets_v3,
            None,
            None,
            now
        ),
        Err(UpdateError::MixAndMatchDetected(_))
    ));

    let after_expiry = ts(expires.as_second().saturating_add(60));
    assert!(matches!(
        trust.verify_project_chain(
            &proj_ts_v2,
            &proj_snap_v2,
            &proj_targets_v2,
            Some(&proj_bins_v2),
            None,
            after_expiry
        ),
        Err(UpdateError::MetadataExpired { .. })
    ));

    let stale_eval = trust
        .evaluate_freshness(
            &proj_ts_v2.signed,
            &proj_snap_v2.signed,
            &proj_targets_v2.signed,
            Some(&proj_bins_v2.signed),
            None,
            after_expiry,
        )
        .expect("evaluate stale");
    assert_eq!(stale_eval.freshness, UpdateFreshness::Stale);
    assert!(stale_eval.enforcement_active);
    assert!(!stale_eval.install_permitted);

    let snap_bytes = serde_json::to_vec(&proj_snap_v2.signed).expect("snap json");
    let stmt = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-airgap-1".into(),
            project_root_version: 1,
            project_snapshot_version: 2,
            project_snapshot_sha256: canonical_sha256(&snap_bytes),
            imported_at: now,
            issued_at: after_expiry,
            expires: ts(after_expiry.as_second().saturating_add(86_400)),
        },
        &[&fleet],
    )
    .expect("sign freshness");
    let vouched = trust
        .verify_project_chain(
            &proj_ts_v2,
            &proj_snap_v2,
            &proj_targets_v2,
            Some(&proj_bins_v2),
            Some(&stmt),
            after_expiry,
        )
        .expect("freshness vouched");
    assert_eq!(vouched.freshness, UpdateFreshness::Current);
    assert!(vouched.enforcement_active);

    let past_project_root_expiry = ts(now.as_second().saturating_add(86_400 * 400));
    let root_eval = trust
        .evaluate_freshness(
            &proj_ts_v2.signed,
            &proj_snap_v2.signed,
            &proj_targets_v2.signed,
            None,
            Some(&stmt),
            past_project_root_expiry,
        )
        .expect("root expired eval");
    assert_eq!(root_eval.freshness, UpdateFreshness::Expired);
    assert!(root_eval.enforcement_active);
    assert!(!root_eval.install_permitted);
}

#[test]
fn root_rotation_requires_old_and_new_threshold_and_ab_slots_verify() {
    let now = ts(1_760_000_000);
    let release_signer = SigningKeypair::generate().expect("release");
    let rebuilder = SigningKeypair::generate().expect("rebuilder");
    let next_release = SigningKeypair::generate().expect("next release");
    let next_rebuilder = SigningKeypair::generate().expect("next rebuilder");

    let proj_root = build_project_root(
        &release_signer,
        &rebuilder,
        1,
        ts(now.as_second().saturating_add(86_400 * 365)),
    );
    let mut trust = UpdateTrust::new(proj_root, now).expect("trust");

    let mut next_meta = build_project_root(
        &next_release,
        &next_rebuilder,
        2,
        ts(now.as_second().saturating_add(86_400 * 730)),
    );
    assert!(matches!(
        trust.rotate_root(TufRootKind::Project, next_meta.clone(), now),
        Err(UpdateError::InvalidSignature(_))
    ));

    next_meta = sign_metadata(
        next_meta.signed,
        &[&release_signer, &rebuilder, &next_release, &next_rebuilder],
    )
    .expect("cross-signed root");
    trust
        .rotate_root(TufRootKind::Project, next_meta, now)
        .expect("root rotated");
    assert_eq!(trust.project_root_version(), 2);

    let slot = SlotState::initial("1.0.0", 10, "sha-v1", 5);
    assert!(matches!(
        slot.clone().stage_candidate("0.9.0", 4, "sha-old"),
        Err(UpdateError::SecurityFloorViolation { .. })
    ));
    assert!(matches!(
        slot.clone().stage_candidate("1.0.0", 10, "sha-same"),
        Err(UpdateError::RollbackDetected { .. })
    ));

    let staged = slot.stage_candidate("1.1.0", 11, "sha-v2").expect("staged");
    let pending = staged.mark_verified().expect("verified");
    let active_b = pending.activate().expect("activated");
    assert!(matches!(
        active_b,
        SlotState::Active {
            slot: UpdateSlot::SlotB,
            generation: 11,
            ..
        }
    ));

    let rolled = active_b
        .rollback_to_previous("1.0.0", 10, "sha-v1", "crash-loop")
        .expect("rolled back");
    assert!(matches!(
        rolled,
        SlotState::RolledBack {
            active: UpdateSlot::SlotA,
            failed_slot: UpdateSlot::SlotB,
            ..
        }
    ));

    let pack_bytes = b"airgap-pack-tar-zst";
    let manifest = AirgapBundleManifest {
        bundle_id: "bndl-1".into(),
        bundle_version: "2026.11.1".into(),
        created_at: now,
        entries: vec![AirgapBundleEntry {
            path: "packs/essentials.grdrpack".into(),
            pack_id: "pack-essentials".into(),
            version: "1.0.0".into(),
            sha256: canonical_sha256(pack_bytes),
            length: u64::try_from(pack_bytes.len()).expect("len"),
        }],
        halted_releases: Vec::new(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).expect("manifest json");
    let envelope = sign_dsse_envelope(
        "application/vnd.grdr.airgap-manifest+json",
        &manifest_bytes,
        &[&next_release],
    )
    .expect("airgap dsse");
    let artifacts = vec![AirgapArtifact {
        path: "packs/essentials.grdrpack".into(),
        bytes: pack_bytes.to_vec(),
    }];

    assert!(matches!(
        verify_airgap_bundle(
            &trust,
            &envelope,
            &artifacts,
            &BundleApprovalState::AwaitingTermsAcceptance,
            &[],
            now
        ),
        Err(UpdateError::TermsNotAccepted)
    ));

    let accepted = BundleApprovalState::TermsAccepted {
        operator_id: "opa_admin".into(),
        accepted_at: now,
    };
    let ok = verify_airgap_bundle(&trust, &envelope, &artifacts, &accepted, &[], now)
        .expect("airgap verified");
    assert_eq!(ok.verified_entries, 1);

    let halt = vec![RolloutHaltEntry {
        pack_id: "pack-essentials".into(),
        version: "1.0.0".into(),
        reason: "regression in ring 1".into(),
    }];
    assert!(matches!(
        verify_airgap_bundle(&trust, &envelope, &artifacts, &accepted, &halt, now),
        Err(UpdateError::HaltedRelease(_))
    ));
}

#[test]
fn rejects_role_confusion_dsse_mismatch_snapshot_len_airgap_traversal_and_staging_rollback() {
    let now = ts(1_760_000_000);
    let expires = ts(now.as_second().saturating_add(86_400));
    let release_signer = SigningKeypair::generate().expect("release");
    let rebuilder = SigningKeypair::generate().expect("rebuilder");
    let proj_root = build_project_root(
        &release_signer,
        &rebuilder,
        1,
        ts(now.as_second().saturating_add(86_400 * 365)),
    );
    let (proj_ts, proj_snap, proj_targets, proj_bins) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 1, b"bin-v1");
    let (_fleet, dep_root) = build_deployment_root(ts(now.as_second().saturating_add(86_400 * 30)));

    let mut trust = UpdateTrust::new(proj_root, now)
        .expect("proj trust")
        .with_deployment_root(dep_root.clone(), now)
        .expect("dep trust");

    // Refuse re-pinning an already trusted deployment root without rotation.
    assert!(matches!(
        trust.clone().with_deployment_root(dep_root, now),
        Err(UpdateError::UnauthorizedRoot(_))
    ));

    // Reject Targets->Binaries role confusion even when signed by authorized keys.
    let mut forged_bins_targets = BTreeMap::new();
    forged_bins_targets.insert(
        "binaries/linux/x86_64/grdr-daemon/9.9.9".into(),
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: SignerClass::ProjectBinaries,
            version: "9.9.9".into(),
            generation: 99,
            sha256: canonical_sha256(b"evil-bin"),
            length: 8,
        },
    );
    let targets_role_as_bins = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires,
            targets: forged_bins_targets,
        },
        &[&release_signer, &rebuilder],
    )
    .expect("forged binaries with Targets role");
    let mut trust_role = trust.clone();
    assert!(matches!(
        trust_role.verify_project_chain(
            &proj_ts,
            &proj_snap,
            &proj_targets,
            Some(&targets_role_as_bins),
            None,
            now,
        ),
        Err(UpdateError::UnauthorizedRoot(_))
    ));

    // Reject snapshot length tampering even if sha256 matches or vice versa.
    let mut tampered_snap_body = proj_snap.signed.clone();
    if let Some(targets_ref) = tampered_snap_body.meta.get_mut(&TufRole::Targets) {
        targets_ref.length = targets_ref.length.saturating_add(1);
    }
    let tampered_snap = sign_metadata(tampered_snap_body, &[&release_signer]).expect("snap");
    let snap_bytes = serde_json::to_vec(&tampered_snap.signed).expect("snap json");
    let mut tampered_ts_body = proj_ts.signed.clone();
    tampered_ts_body.snapshot.sha256 = canonical_sha256(&snap_bytes);
    tampered_ts_body.snapshot.length = u64::try_from(snap_bytes.len()).expect("len");
    let tampered_ts = sign_metadata(tampered_ts_body, &[&release_signer]).expect("ts");
    let mut trust_len = trust.clone();
    assert!(matches!(
        trust_len.verify_project_chain(
            &tampered_ts,
            &tampered_snap,
            &proj_targets,
            None,
            None,
            now
        ),
        Err(UpdateError::MixAndMatchDetected(_))
    ));

    // Reject unrelated DSSE envelope signed by the same valid threshold signers.
    let unrelated_dsse = sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        b"completely-different-artifact",
        &[&release_signer, &rebuilder],
    )
    .expect("unrelated dsse");
    assert!(matches!(
        trust.verify_target_artifact(
            TufRootKind::Project,
            &proj_snap,
            &proj_bins,
            None,
            &TargetArtifact {
                path: "binaries/linux/x86_64/grdr-daemon/1.0.0",
                bytes: b"bin-v1",
                dsse: Some(&unrelated_dsse),
            },
            now,
        ),
        Err(UpdateError::MixAndMatchDetected(_))
    ));

    // Reject project root attempting to sign deployment LayerDocument targets.
    let mut layer_targets = BTreeMap::new();
    layer_targets.insert(
        "policy/org/evil".into(),
        TargetDescriptor {
            role: TufRole::Targets,
            pack_kind: PackKind::LayerDocument,
            signer_class: SignerClass::ProjectContent,
            version: "1.0.0".into(),
            generation: 1,
            sha256: canonical_sha256(b"{}"),
            length: 2,
        },
    );
    let proj_layer_meta = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 2,
            expires,
            targets: layer_targets,
        },
        &[&release_signer],
    )
    .expect("proj layer meta");
    let layer_bytes = serde_json::to_vec(&proj_layer_meta.signed).expect("layer json");
    let layer_snap = sign_metadata(
        SnapshotMetadata {
            version: 2,
            expires,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 2,
                    sha256: canonical_sha256(&layer_bytes),
                    length: u64::try_from(layer_bytes.len()).expect("len"),
                },
            )]),
        },
        &[&release_signer],
    )
    .expect("layer snap");
    assert!(matches!(
        trust.verify_target_artifact(
            TufRootKind::Project,
            &layer_snap,
            &proj_layer_meta,
            None,
            &TargetArtifact {
                path: "policy/org/evil",
                bytes: b"{}",
                dsse: None,
            },
            now,
        ),
        Err(UpdateError::UnauthorizedRoot(_))
    ));

    // Reject content packs attempting to use TufRole::Timestamp for DSSE verification.
    let mut ts_role_content = BTreeMap::new();
    ts_role_content.insert(
        "content/detection/spoof".into(),
        TargetDescriptor {
            role: TufRole::Timestamp,
            pack_kind: PackKind::Detection,
            signer_class: SignerClass::ProjectContent,
            version: "1.0.0".into(),
            generation: 1,
            sha256: canonical_sha256(b"rule"),
            length: 4,
        },
    );
    let ts_role_meta = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 3,
            expires,
            targets: ts_role_content,
        },
        &[&release_signer],
    )
    .expect("ts role meta");
    let ts_role_bytes = serde_json::to_vec(&ts_role_meta.signed).expect("ts role json");
    let ts_role_snap = sign_metadata(
        SnapshotMetadata {
            version: 3,
            expires,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 3,
                    sha256: canonical_sha256(&ts_role_bytes),
                    length: u64::try_from(ts_role_bytes.len()).expect("len"),
                },
            )]),
        },
        &[&release_signer],
    )
    .expect("ts role snap");
    assert!(matches!(
        trust.verify_target_artifact(
            TufRootKind::Project,
            &ts_role_snap,
            &ts_role_meta,
            None,
            &TargetArtifact {
                path: "content/detection/spoof",
                bytes: b"rule",
                dsse: None,
            },
            now,
        ),
        Err(UpdateError::UnauthorizedRoot(_))
    ));

    // Reject 1-of-1 Content signer smuggling binaries into an airgap bundle.
    let bin_bytes = b"evil-binary";
    let smuggled_bin_manifest = AirgapBundleManifest {
        bundle_id: "bndl-bin".into(),
        bundle_version: "1.0.0".into(),
        created_at: now,
        entries: vec![AirgapBundleEntry {
            path: "binaries/linux-amd64/grdr".into(),
            pack_id: "grdr.bundle".into(),
            version: "1.0.0".into(),
            sha256: canonical_sha256(bin_bytes),
            length: u64::try_from(bin_bytes.len()).expect("len"),
        }],
        halted_releases: Vec::new(),
    };
    let single_content_env = sign_dsse_envelope(
        "application/vnd.grdr.airgap-manifest+json",
        &serde_json::to_vec(&smuggled_bin_manifest).expect("json"),
        &[&release_signer],
    )
    .expect("single content env");
    let accepted = BundleApprovalState::TermsAccepted {
        operator_id: "op_1".into(),
        accepted_at: now,
    };
    assert!(
        verify_airgap_bundle(
            &trust,
            &single_content_env,
            &[AirgapArtifact {
                path: "binaries/linux-amd64/grdr".into(),
                bytes: bin_bytes.to_vec(),
            }],
            &accepted,
            &[],
            now,
        )
        .is_err()
    );

    // Enforce expiry, snapshot link, and monotonic rollback on delegated ContentPolicy role.
    let mut policy_map = BTreeMap::new();
    policy_map.insert(
        "packs/policy/base.json".into(),
        TargetDescriptor {
            role: TufRole::ContentPolicy,
            pack_kind: PackKind::SchemaPolicy,
            signer_class: SignerClass::ProjectContent,
            version: "2.0.0".into(),
            generation: 2,
            sha256: canonical_sha256(b"{}"),
            length: 2,
        },
    );
    let mut del_root = build_project_root(
        &release_signer,
        &rebuilder,
        1,
        ts(now.as_second().saturating_add(86_400 * 365)),
    );
    del_root.signed.roles.insert(
        TufRole::ContentPolicy,
        RootKeyRole {
            key_ids: vec![release_signer.key_id().to_owned()],
            threshold: 1,
        },
    );
    let signed_del_root =
        sign_metadata(del_root.signed, &[&release_signer, &rebuilder]).expect("r");
    let mut del_trust = UpdateTrust::new(signed_del_root, now).expect("trust");
    let del_v2 = sign_metadata(
        TargetsMetadata {
            role: TufRole::ContentPolicy,
            version: 2,
            expires,
            targets: policy_map.clone(),
        },
        &[&release_signer],
    )
    .expect("del v2");
    let del_v2_bytes = serde_json::to_vec(&del_v2.signed).expect("json");
    let del_snap_v2 = sign_metadata(
        SnapshotMetadata {
            version: 2,
            expires,
            meta: BTreeMap::from([(
                TufRole::ContentPolicy,
                SnapshotTargetRef {
                    version: 2,
                    sha256: canonical_sha256(&del_v2_bytes),
                    length: u64::try_from(del_v2_bytes.len()).expect("len"),
                },
            )]),
        },
        &[&release_signer],
    )
    .expect("del snap");
    del_trust
        .verify_target_artifact(
            TufRootKind::Project,
            &del_snap_v2,
            &del_v2,
            None,
            &TargetArtifact {
                path: "packs/policy/base.json",
                bytes: b"{}",
                dsse: None,
            },
            now,
        )
        .expect("delegated content v2 ok");
    let del_v1 = sign_metadata(
        TargetsMetadata {
            role: TufRole::ContentPolicy,
            version: 1,
            expires,
            targets: policy_map,
        },
        &[&release_signer],
    )
    .expect("del v1");
    let del_v1_bytes = serde_json::to_vec(&del_v1.signed).expect("json");
    let del_snap_v1_bad_roll = sign_metadata(
        SnapshotMetadata {
            version: 3,
            expires,
            meta: BTreeMap::from([(
                TufRole::ContentPolicy,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&del_v1_bytes),
                    length: u64::try_from(del_v1_bytes.len()).expect("len"),
                },
            )]),
        },
        &[&release_signer],
    )
    .expect("del snap v3");
    assert!(matches!(
        del_trust.verify_target_artifact(
            TufRootKind::Project,
            &del_snap_v1_bad_roll,
            &del_v1,
            None,
            &TargetArtifact {
                path: "packs/policy/base.json",
                bytes: b"{}",
                dsse: None,
            },
            now,
        ),
        Err(UpdateError::RollbackDetected { .. })
    ));
    assert!(matches!(
        del_trust.verify_target_artifact(
            TufRootKind::Project,
            &del_snap_v2,
            &del_v2,
            None,
            &TargetArtifact {
                path: "packs/policy/base.json",
                bytes: b"{}",
                dsse: None,
            },
            ts(expires.as_second().saturating_add(1)),
        ),
        Err(UpdateError::MetadataExpired { .. })
    ));

    // Air-gap path traversal and unmanifested artifacts must fail closed.
    let pack_bytes = b"bad-pack";
    let traversal_manifest = AirgapBundleManifest {
        bundle_id: "bndl-bad".into(),
        bundle_version: "1.0.0".into(),
        created_at: now,
        entries: vec![AirgapBundleEntry {
            path: "../etc/passwd".into(),
            pack_id: "pack-bad".into(),
            version: "1.0.0".into(),
            sha256: canonical_sha256(pack_bytes),
            length: u64::try_from(pack_bytes.len()).expect("len"),
        }],
        halted_releases: Vec::new(),
    };
    let traversal_env = sign_dsse_envelope(
        "application/vnd.grdr.airgap-manifest+json",
        &serde_json::to_vec(&traversal_manifest).expect("json"),
        &[&release_signer],
    )
    .expect("env");
    let accepted = BundleApprovalState::TermsAccepted {
        operator_id: "op_1".into(),
        accepted_at: now,
    };
    assert!(matches!(
        verify_airgap_bundle(
            &trust,
            &traversal_env,
            &[AirgapArtifact {
                path: "../etc/passwd".into(),
                bytes: pack_bytes.to_vec(),
            }],
            &accepted,
            &[],
            now,
        ),
        Err(UpdateError::MalformedMetadata(_))
    ));

    // Rollback from Staging keeps the stored active slot metadata rather than forging new ones.
    let staged = SlotState::initial("1.0.0", 10, "sha-v1", 5)
        .stage_candidate("1.1.0", 11, "sha-v2")
        .expect("staged");
    let rolled = staged
        .rollback_to_previous("9.9.9", 99, "forged", "verify-failed")
        .expect("rollback");
    assert!(matches!(
        rolled,
        SlotState::RolledBack {
            active: UpdateSlot::SlotA,
            active_generation: 10,
            failed_slot: UpdateSlot::SlotB,
            ..
        }
    ));
}

#[test]
fn verify_initial_tuf_and_sigstore_root_fixtures() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use grdr_crypto::sha256_digest;
    use std::collections::BTreeSet;

    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let root_path = manifest_dir.join("../../deploy/release/tuf/1.root.json");
    let raw = std::fs::read_to_string(&root_path).expect("read 1.root.json");
    let parsed: SignedMetadata<RootMetadata> =
        serde_json::from_str(&raw).expect("parse 1.root.json");
    assert_eq!(parsed.signed.root_kind, TufRootKind::Project);
    assert_eq!(parsed.signed.version, 1);
    assert!(
        !parsed.signed.roles.contains_key(&TufRole::Fleet),
        "D-37 project root must not declare deployment fleet role"
    );
    assert!(parsed.signatures.len() >= 2);
    let now: Timestamp = "2026-11-27T00:00:00Z".parse().expect("now");
    assert!(
        parsed.signed.expires > now,
        "1.root.json must not be expired"
    );

    let root_kids: BTreeSet<&str> = parsed
        .signed
        .roles
        .get(&TufRole::Root)
        .expect("root role")
        .key_ids
        .iter()
        .map(String::as_str)
        .collect();
    assert!(root_kids.len() >= 2);
    let mut online_kids = BTreeSet::new();
    for online_role in [
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Content,
        TufRole::Rollout,
    ] {
        let role = parsed
            .signed
            .roles
            .get(&online_role)
            .expect("online role present");
        for kid in &role.key_ids {
            assert!(
                !root_kids.contains(kid.as_str()),
                "root key reused by online role {online_role:?}"
            );
            assert!(
                online_kids.insert(kid.as_str()),
                "online role {online_role:?} reused another online role key"
            );
        }
    }

    let trust = UpdateTrust::new(parsed, now).expect("verify initial 1.root.json");
    assert_eq!(trust.project_root_version(), 1);

    let sigstore_path = manifest_dir.join("../../deploy/release/sigstore/trusted_root.json");
    let sigstore_raw = std::fs::read_to_string(&sigstore_path).expect("read trusted_root.json");
    let sigstore_json: serde_json::Value =
        serde_json::from_str(&sigstore_raw).expect("parse trusted_root.json");
    assert_eq!(
        sigstore_json.get("mediaType").and_then(|v| v.as_str()),
        Some("application/vnd.dev.sigstore.trustedroot+json;version=0.1")
    );
    for log_section in ["tlogs", "ctlogs"] {
        let logs = sigstore_json
            .get(log_section)
            .and_then(|v| v.as_array())
            .expect("log array");
        assert!(!logs.is_empty(), "{log_section} must not be empty");
        for entry in logs {
            let spki_b64 = entry
                .get("publicKey")
                .and_then(|pk| pk.get("rawBytes"))
                .and_then(|v| v.as_str())
                .expect("rawBytes");
            let spki_der = B64.decode(spki_b64).expect("base64 SPKI");
            assert!(spki_der.len() >= 44 && spki_der.first() == Some(&0x30));
            let key_id_b64 = entry
                .get("logId")
                .and_then(|lid| lid.get("keyId"))
                .and_then(|v| v.as_str())
                .expect("logId.keyId");
            let key_id = B64.decode(key_id_b64).expect("base64 keyId");
            assert_eq!(key_id.len(), 32);
            let base_url = entry
                .get("baseUrl")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if log_section == "ctlogs" || base_url == "https://rekor.sigstore.dev" {
                assert_eq!(key_id.as_slice(), &sha256_digest(&spki_der));
            }
        }
    }
    assert!(
        sigstore_json["tlogs"]
            .as_array()
            .expect("tlogs")
            .iter()
            .any(
                |e| e.get("baseUrl").and_then(|v| v.as_str()) == Some("https://rekor.sigstore.dev")
            )
    );
    assert!(
        sigstore_json["certificateAuthorities"]
            .as_array()
            .expect("certificateAuthorities")
            .iter()
            .any(|e| e.get("uri").and_then(|v| v.as_str()) == Some("https://fulcio.sigstore.dev"))
    );
    for auth_section in ["certificateAuthorities", "timestampAuthorities"] {
        let authorities = sigstore_json
            .get(auth_section)
            .and_then(|v| v.as_array())
            .expect("authority array");
        assert!(!authorities.is_empty(), "{auth_section} must not be empty");
        for entry in authorities {
            let certs = entry
                .get("certChain")
                .and_then(|c| c.get("certificates"))
                .and_then(|c| c.as_array())
                .expect("certChain.certificates");
            assert!(
                !certs.is_empty(),
                "{auth_section} certChain must not be empty"
            );
            for cert in certs {
                let raw_b64 = cert
                    .get("rawBytes")
                    .and_then(|v| v.as_str())
                    .expect("cert rawBytes");
                let der = B64.decode(raw_b64).expect("base64 X.509 cert");
                assert!(der.len() >= 100 && der.first() == Some(&0x30));
            }
        }
    }
}

#[test]
fn root_rotation_with_new_timestamp_keys_recovers_from_a_fast_forward_attack() {
    let now = ts(1_760_000_000);
    let expires = ts(now.as_second().saturating_add(86_400 * 365));
    let release_signer = SigningKeypair::generate().expect("release");
    let rebuilder = SigningKeypair::generate().expect("rebuilder");
    let mut trust = UpdateTrust::new(
        build_project_root(&release_signer, &rebuilder, 1, expires),
        now,
    )
    .expect("trust");

    let (ts_v99, snap_v99, targets_v99, bins_v99) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 99, b"bin-v99");
    trust
        .verify_project_chain(&ts_v99, &snap_v99, &targets_v99, Some(&bins_v99), None, now)
        .expect("fast-forwarded chain is accepted before the key is rotated");

    let next_release = SigningKeypair::generate().expect("next release");
    let next_rebuilder = SigningKeypair::generate().expect("next rebuilder");
    let next_root = sign_metadata(
        build_project_root(&next_release, &next_rebuilder, 2, expires).signed,
        &[&release_signer, &rebuilder, &next_release, &next_rebuilder],
    )
    .expect("cross-signed root");
    trust
        .rotate_root(TufRootKind::Project, next_root, now)
        .expect("rotation");

    let (ts_v2, snap_v2, targets_v2, bins_v2) =
        build_project_chain_with_keys(&next_release, &next_rebuilder, expires, 2, b"bin-v2");
    trust
        .verify_project_chain(&ts_v2, &snap_v2, &targets_v2, Some(&bins_v2), None, now)
        .expect("lower versions signed by the new keys are accepted after rotation");
}

#[test]
fn root_rotation_keeping_the_signing_keys_keeps_the_rollback_watermarks() {
    let now = ts(1_760_000_000);
    let expires = ts(now.as_second().saturating_add(86_400 * 365));
    let release_signer = SigningKeypair::generate().expect("release");
    let rebuilder = SigningKeypair::generate().expect("rebuilder");
    let mut trust = UpdateTrust::new(
        build_project_root(&release_signer, &rebuilder, 1, expires),
        now,
    )
    .expect("trust");
    let (ts_v9, snap_v9, targets_v9, bins_v9) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 9, b"bin-v9");
    trust
        .verify_project_chain(&ts_v9, &snap_v9, &targets_v9, Some(&bins_v9), None, now)
        .expect("v9");

    let same_keys_v2 = build_project_root(&release_signer, &rebuilder, 2, expires);
    trust
        .rotate_root(TufRootKind::Project, same_keys_v2, now)
        .expect("rotation without key change");
    let (ts_v3, snap_v3, targets_v3, bins_v3) =
        build_project_chain_with_keys(&release_signer, &rebuilder, expires, 3, b"bin-v3");
    assert!(matches!(
        trust.verify_project_chain(&ts_v3, &snap_v3, &targets_v3, Some(&bins_v3), None, now),
        Err(UpdateError::RollbackDetected { .. })
    ));
}
