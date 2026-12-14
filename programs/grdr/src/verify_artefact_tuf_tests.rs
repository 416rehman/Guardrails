// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Tests of the pinned TUF root and watermark rules of `grdr verify-artefact`.

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_model::SigningKeypairExt as _;
use grdr_update::{RootKeyRole, SnapshotTargetRef, sign_metadata};

use super::watermarks::ArtefactTufWatermarks;
use super::*;

fn pinned_root(
    root_key: &SigningKeypair,
    online_key: &SigningKeypair,
    targets_key: &SigningKeypair,
    version: u64,
    lifetime_s: i64,
) -> PinnedTufRoot {
    let role = |key: &SigningKeypair| RootKeyRole {
        key_ids: vec![key.key_id().to_owned()],
        threshold: 1,
    };
    let expires =
        Timestamp::from_second(Timestamp::now().as_second().saturating_add(lifetime_s)).unwrap();
    let keys = [root_key, online_key, targets_key]
        .iter()
        .map(|key| (key.key_id().to_owned(), key.public_info()))
        .collect();
    let metadata = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version,
            expires,
            keys,
            roles: BTreeMap::from([
                (TufRole::Root, role(root_key)),
                (TufRole::Timestamp, role(online_key)),
                (TufRole::Snapshot, role(online_key)),
                (TufRole::Targets, role(targets_key)),
            ]),
            consistent_snapshot: None,
        },
        &[root_key],
    )
    .unwrap();
    PinnedTufRoot {
        fingerprint: root_fingerprint(&metadata.signed).unwrap(),
        file_sha256: canonical_sha256(&serde_json::to_vec(&metadata).unwrap()),
        metadata,
    }
}

struct Chain {
    timestamp: SignedMetadata<TimestampMetadata>,
    snapshot: SignedMetadata<SnapshotMetadata>,
    targets: SignedMetadata<TargetsMetadata>,
}

fn chain(key: &SigningKeypair, version: u64) -> Chain {
    let expires = Timestamp::from_second(Timestamp::now().as_second() + 86_400).unwrap();
    let reference = SnapshotTargetRef {
        version,
        sha256: "00".repeat(32),
        length: 1,
    };
    Chain {
        timestamp: sign_metadata(
            TimestampMetadata {
                version,
                expires,
                snapshot: reference,
            },
            &[key],
        )
        .unwrap(),
        snapshot: sign_metadata(
            SnapshotMetadata {
                version,
                expires,
                meta: BTreeMap::new(),
                published_unix_s: None,
            },
            &[key],
        )
        .unwrap(),
        targets: sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version,
                expires,
                targets: BTreeMap::new(),
            },
            &[key],
        )
        .unwrap(),
    }
}

fn recorded(root: &PinnedTufRoot, chain_version: u64) -> ArtefactTufWatermarks {
    ArtefactTufWatermarks {
        root_version: root.metadata.signed.version,
        root_fingerprint: root.fingerprint.clone(),
        roles: root.metadata.signed.roles.clone(),
        timestamp_version: chain_version,
        snapshot_version: chain_version,
        role_versions: BTreeMap::from([(TufRole::Targets, chain_version)]),
    }
}

#[test]
fn missing_expected_fingerprint_refuses_the_root_before_reading_it() {
    let err =
        load_pinned_tuf_root(Path::new("does-not-exist.json"), None, Timestamp::now()).unwrap_err();
    assert!(
        err.to_string().contains("--expected-root-fingerprint"),
        "{err}"
    );
}

#[test]
fn same_version_root_with_another_identity_is_refused() {
    let key = SigningKeypair::generate().unwrap();
    let original = pinned_root(&key, &key, &key, 3, 86_400);
    let swapped = pinned_root(&key, &key, &key, 3, 172_800);
    let c = chain(&key, 9);
    let err = check_watermarks(
        &recorded(&original, 9),
        &swapped,
        &c.timestamp,
        &c.snapshot,
        &c.targets,
    )
    .unwrap_err();
    assert!(matches!(err, UpdateError::MixAndMatchDetected(_)), "{err}");
}

#[test]
fn lower_chain_versions_are_a_rollback_while_the_root_is_unchanged() {
    let key = SigningKeypair::generate().unwrap();
    let root = pinned_root(&key, &key, &key, 3, 86_400);
    let c = chain(&key, 2);
    let err = check_watermarks(
        &recorded(&root, 9),
        &root,
        &c.timestamp,
        &c.snapshot,
        &c.targets,
    )
    .unwrap_err();
    assert!(matches!(err, UpdateError::RollbackDetected { .. }), "{err}");
}

#[test]
fn a_rotated_online_key_resets_timestamp_and_snapshot_but_not_targets() {
    let key = SigningKeypair::generate().unwrap();
    let new_online = SigningKeypair::generate().unwrap();
    let old = pinned_root(&key, &key, &key, 3, 86_400);
    let next = pinned_root(&key, &new_online, &key, 4, 86_400);

    let low_targets = chain(&new_online, 2);
    let err = check_watermarks(
        &recorded(&old, 9),
        &next,
        &low_targets.timestamp,
        &low_targets.snapshot,
        &low_targets.targets,
    )
    .unwrap_err();
    assert!(
        matches!(&err, UpdateError::RollbackDetected { role, .. } if role == "targets"),
        "{err}"
    );

    let mut recovered = chain(&new_online, 2);
    recovered.targets = chain(&key, 9).targets;
    check_watermarks(
        &recorded(&old, 9),
        &next,
        &recovered.timestamp,
        &recovered.snapshot,
        &recovered.targets,
    )
    .unwrap();
}

#[test]
fn a_rotated_targets_key_keeps_the_timestamp_watermark() {
    let key = SigningKeypair::generate().unwrap();
    let new_targets = SigningKeypair::generate().unwrap();
    let old = pinned_root(&key, &key, &key, 3, 86_400);
    let next = pinned_root(&key, &key, &new_targets, 4, 86_400);
    let low = chain(&key, 2);
    let err = check_watermarks(
        &recorded(&old, 9),
        &next,
        &low.timestamp,
        &low.snapshot,
        &low.targets,
    )
    .unwrap_err();
    assert!(
        matches!(&err, UpdateError::RollbackDetected { role, .. } if role == "timestamp"),
        "{err}"
    );
}

#[test]
fn binaries_and_targets_watermarks_are_tracked_separately_with_0600_mode() {
    let key = SigningKeypair::generate().unwrap();
    let bin_key = SigningKeypair::generate().unwrap();
    let mut root = pinned_root(&key, &key, &key, 1, 86_400);
    root.metadata
        .signed
        .keys
        .insert(bin_key.key_id().to_owned(), bin_key.public_info());
    root.metadata.signed.roles.insert(
        TufRole::Binaries,
        RootKeyRole {
            key_ids: vec![bin_key.key_id().to_owned()],
            threshold: 1,
        },
    );
    let expires = Timestamp::from_second(Timestamp::now().as_second() + 86_400).unwrap();
    let dir = std::env::temp_dir().join(format!("grdr-va-wm-{}", uuid::Uuid::now_v7().simple()));
    let c_targets = chain(&key, 5);
    persist_watermarks(
        &dir,
        &root,
        &c_targets.timestamp,
        &c_targets.snapshot,
        &c_targets.targets,
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::symlink_metadata(dir.join(watermarks::WATERMARK_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let binaries_v2 = sign_metadata(
        TargetsMetadata {
            role: TufRole::Binaries,
            version: 2,
            expires,
            targets: BTreeMap::new(),
        },
        &[&bin_key],
    )
    .unwrap();
    let wm = load_watermarks(&dir).unwrap();
    check_watermarks(
        &wm,
        &root,
        &c_targets.timestamp,
        &c_targets.snapshot,
        &binaries_v2,
    )
    .unwrap();
    persist_watermarks(
        &dir,
        &root,
        &c_targets.timestamp,
        &c_targets.snapshot,
        &binaries_v2,
    )
    .unwrap();

    let binaries_v1 = sign_metadata(
        TargetsMetadata {
            role: TufRole::Binaries,
            version: 1,
            expires,
            targets: BTreeMap::new(),
        },
        &[&bin_key],
    )
    .unwrap();
    let wm2 = load_watermarks(&dir).unwrap();
    assert_eq!(wm2.role_versions.get(&TufRole::Targets), Some(&5));
    assert_eq!(wm2.role_versions.get(&TufRole::Binaries), Some(&2));
    assert!(matches!(
        check_watermarks(&wm2, &root, &c_targets.timestamp, &c_targets.snapshot, &binaries_v1),
        Err(UpdateError::RollbackDetected { role, .. }) if role == "binaries"
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deployment_root_requires_out_of_band_fingerprint_pin() {
    let err = load_pinned_deployment_root(Path::new("unused.json"), None).unwrap_err();
    assert!(
        err.to_string()
            .contains("--expected-deployment-root-fingerprint"),
        "{err}"
    );
}

#[test]
fn watermark_empty_fingerprint_and_non_targets_trusted_root_pin_fail_closed() {
    use grdr_update::{PackKind, SignerClass, TargetDescriptor};

    let key = SigningKeypair::generate().unwrap();
    let root = pinned_root(&key, &key, &key, 1, 86_400);
    let c = chain(&key, 1);
    let mut bad_wm = recorded(&root, 1);
    bad_wm.root_fingerprint.clear();
    let err = check_watermarks(&bad_wm, &root, &c.timestamp, &c.snapshot, &c.targets).unwrap_err();
    assert!(matches!(err, UpdateError::MixAndMatchDetected(_)), "{err}");

    let tr_bytes = br#"{"trustedRoot":true}"#;
    let tr_sha = canonical_sha256(tr_bytes);
    let tr_len = u64::try_from(tr_bytes.len()).unwrap();
    let expires = Timestamp::from_second(Timestamp::now().as_second() + 86_400).unwrap();
    let make_targets = |outer_role: TufRole,
                        entry_role: TufRole,
                        pack_kind: PackKind,
                        signer_class: SignerClass,
                        length: u64| {
        sign_metadata(
            TargetsMetadata {
                role: outer_role,
                version: 1,
                expires,
                targets: BTreeMap::from([(
                    "meta/sigstore-trusted-root.json".to_owned(),
                    TargetDescriptor {
                        role: entry_role,
                        pack_kind,
                        signer_class,
                        version: "1.0.0".into(),
                        generation: 1,
                        sha256: tr_sha.clone(),
                        length,
                    },
                )]),
            },
            &[&key],
        )
        .unwrap()
    };

    let valid = make_targets(
        TufRole::Targets,
        TufRole::Targets,
        PackKind::SchemaPolicy,
        SignerClass::ProjectContent,
        tr_len,
    );
    assert!(trusted_root_is_pinned_by_targets(&valid, &tr_sha, tr_len));

    let delegated = make_targets(
        TufRole::Rollout,
        TufRole::Rollout,
        PackKind::Rollout,
        SignerClass::ProjectContent,
        tr_len,
    );
    assert!(!trusted_root_is_pinned_by_targets(
        &delegated, &tr_sha, tr_len
    ));

    let wrong_len = make_targets(
        TufRole::Targets,
        TufRole::Targets,
        PackKind::SchemaPolicy,
        SignerClass::ProjectContent,
        tr_len.saturating_add(1),
    );
    assert!(!trusted_root_is_pinned_by_targets(
        &wrong_len, &tr_sha, tr_len
    ));

    let wrong_signer_class = make_targets(
        TufRole::Targets,
        TufRole::Targets,
        PackKind::SchemaPolicy,
        SignerClass::Deployment,
        tr_len,
    );
    assert!(!trusted_root_is_pinned_by_targets(
        &wrong_signer_class,
        &tr_sha,
        tr_len
    ));

    let wrong_pack_kind = make_targets(
        TufRole::Targets,
        TufRole::Targets,
        PackKind::Binary,
        SignerClass::ProjectBinaries,
        tr_len,
    );
    assert!(!trusted_root_is_pinned_by_targets(
        &wrong_pack_kind,
        &tr_sha,
        tr_len
    ));
}

#[test]
fn release_manifest_binding_accepts_schema_compliant_manifest_and_rejects_oidc_drift() {
    use grdr_update::sign_dsse_envelope;

    let root_key = SigningKeypair::generate().unwrap();
    let online_key = SigningKeypair::generate().unwrap();
    let targets_key = SigningKeypair::generate().unwrap();
    let binaries_key = SigningKeypair::generate().unwrap();
    let role = |key: &SigningKeypair| RootKeyRole {
        key_ids: vec![key.key_id().to_owned()],
        threshold: 1,
    };
    let expires =
        Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400)).unwrap();
    let keys = [&root_key, &online_key, &targets_key, &binaries_key]
        .iter()
        .map(|key| (key.key_id().to_owned(), key.public_info()))
        .collect();
    let metadata = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires,
            keys,
            roles: BTreeMap::from([
                (TufRole::Root, role(&root_key)),
                (TufRole::Timestamp, role(&online_key)),
                (TufRole::Snapshot, role(&online_key)),
                (TufRole::Targets, role(&targets_key)),
                (TufRole::Binaries, role(&binaries_key)),
            ]),
            consistent_snapshot: None,
        },
        &[&root_key],
    )
    .unwrap();
    let root = PinnedTufRoot {
        fingerprint: root_fingerprint(&metadata.signed).unwrap(),
        file_sha256: canonical_sha256(&serde_json::to_vec(&metadata).unwrap()),
        metadata,
    };

    let identity = ReleaseIdentity {
        issuer: "https://token.actions.githubusercontent.com".into(),
        repository: "416rehman/Guardrails".into(),
        workflow_path: ".github/workflows/release.yml".into(),
        source_ref: "refs/heads/main".into(),
        builder_id: "https://github.com/actions/runner/github-hosted".into(),
        build_type: "https://actions.github.io/buildtypes/workflow/v1".into(),
    };
    let trusted_root_sha256 = "ab".repeat(32);
    let artefact_sha256 = "cd".repeat(32);
    let dir = std::env::temp_dir().join(format!("grdr-va-mf-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let now = Timestamp::now();

    let sign_and_check = |manifest: &serde_json::Value, name: &str| {
        let manifest_bytes = serde_json::to_vec(manifest).unwrap();
        let manifest_path = dir.join(format!("{name}.json"));
        let dsse_path = dir.join(format!("{name}.dsse.json"));
        std::fs::write(&manifest_path, &manifest_bytes).unwrap();
        let env = sign_dsse_envelope(
            RELEASE_MANIFEST_PAYLOAD_TYPE,
            &manifest_bytes,
            &[&binaries_key],
        )
        .unwrap();
        std::fs::write(&dsse_path, serde_json::to_vec(&env).unwrap()).unwrap();
        verify_release_manifest_binding(&ManifestBinding {
            manifest_path: &manifest_path,
            manifest_dsse_path: Some(&dsse_path),
            root: Some(&root),
            verified_targets: None,
            trusted_root_sha256: &trusted_root_sha256,
            identity: &identity,
            artefact_sha256: &artefact_sha256,
            now,
        })
    };

    let base_manifest = serde_json::json!({
        "schema_version": "grdr.release-manifest.v1",
        "bundle_version": "0.1.0",
        "commit": "1".repeat(40),
        "released_at": "2026-12-03T00:00:00Z",
        "channel": "stable",
        "avoid": false,
        "platform_signed": false,
        "wire_major": 1,
        "schema_rev": 1,
        "fips_module": null,
        "fips_status": "unvalidated-pending-sp-24-2",
        "trusted_root": {
            "tuf_root_version": root.metadata.signed.version,
            "tuf_root_sha256": root.file_sha256,
            "sigstore_trusted_root_sha256": trusted_root_sha256,
        },
        "oidc": {
            "issuer": identity.issuer,
            "repository": identity.repository,
            "workflow_path": identity.workflow_path,
            "source_ref": identity.source_ref,
        },
        "compat": {
            "contracts": {},
            "min_upgrade_from": "0.0.0",
            "required_stops": [],
            "postgresql_major": 18,
            "kubernetes_min": "1.35",
            "helm_min": "3.19.0",
        },
        "components": {
            "grdr-bundle": {
                "version": "0.1.0",
                "sha256": artefact_sha256,
                "signed": true,
            }
        },
        "artefacts": [{
            "name": "grdr-0.1.0-x86_64-unknown-linux-musl.tar.gz",
            "kind": "binary-tarball",
            "os": "linux",
            "arch": "x86_64",
            "uri": "https://github.com/416rehman/Guardrails/releases/download/grdr-v0.1.0/grdr-0.1.0-x86_64-unknown-linux-musl.tar.gz",
            "sha256": artefact_sha256,
            "size_bytes": 1234,
            "platform_signature_present": false,
        }]
    });
    sign_and_check(&base_manifest, "valid").expect("schema-compliant manifest passes");

    let mut missing_oidc = base_manifest.clone();
    missing_oidc.as_object_mut().unwrap().remove("oidc");
    let err = sign_and_check(&missing_oidc, "missing-oidc")
        .unwrap_err()
        .to_string();
    assert!(err.contains("missing required oidc"), "{err}");

    for (field, bad_val) in [
        ("issuer", "https://issuer.invalid"),
        ("repository", "other/Guardrails"),
        ("workflow_path", ".github/workflows/other.yml"),
        ("source_ref", "refs/heads/other"),
    ] {
        let mut drifted = base_manifest.clone();
        drifted["oidc"][field] = serde_json::json!(bad_val);
        let err = sign_and_check(&drifted, &format!("drift-{field}"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("mismatch"), "{field}: {err}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tuf_freshness_verifies_with_deployment_id_and_rejects_mismatched_or_invalid_ids() {
    use grdr_update::{FreshnessStatement, PackKind, SignerClass, TargetDescriptor};

    let dir = std::env::temp_dir().join(format!(
        "grdr-artefact-freshness-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let proj_key = SigningKeypair::generate().unwrap();
    let dep_key = SigningKeypair::generate().unwrap();
    let root = pinned_root(&proj_key, &proj_key, &proj_key, 1, 86_400);

    let now = Timestamp::now();
    let past = Timestamp::from_second(now.as_second().saturating_sub(600)).unwrap();
    let future = Timestamp::from_second(now.as_second().saturating_add(86_400)).unwrap();

    let dep_root_meta = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Deployment,
            version: 1,
            expires: future,
            keys: BTreeMap::from([(dep_key.key_id().to_owned(), dep_key.public_info())]),
            roles: BTreeMap::from([
                (
                    TufRole::Root,
                    RootKeyRole {
                        key_ids: vec![dep_key.key_id().to_owned()],
                        threshold: 1,
                    },
                ),
                (
                    TufRole::Fleet,
                    RootKeyRole {
                        key_ids: vec![dep_key.key_id().to_owned()],
                        threshold: 1,
                    },
                ),
            ]),
            consistent_snapshot: None,
        },
        &[&dep_key],
    )
    .unwrap();
    let dep_fp = root_fingerprint(&dep_root_meta.signed).unwrap();

    let artefact_bytes = b"verified-release-archive";
    let artefact_sha = canonical_sha256(artefact_bytes);
    let artefact_len = u64::try_from(artefact_bytes.len()).unwrap();
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires: future,
            targets: BTreeMap::from([(
                "bundle.tar.gz".to_owned(),
                TargetDescriptor {
                    role: TufRole::Targets,
                    pack_kind: PackKind::SchemaPolicy,
                    signer_class: SignerClass::ProjectContent,
                    version: "1.0.0".to_owned(),
                    generation: 1,
                    sha256: artefact_sha.clone(),
                    length: artefact_len,
                },
            )]),
        },
        &[&proj_key],
    )
    .unwrap();
    let targets_bytes = serde_json::to_vec(&targets).unwrap();
    let canonical_targets = grdr_update::tuf_types::canonical_json(&targets.signed).unwrap();
    let snap = sign_metadata(
        SnapshotMetadata {
            version: 1,
            expires: past,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&canonical_targets),
                    length: u64::try_from(canonical_targets.len()).unwrap(),
                },
            )]),
            published_unix_s: None,
        },
        &[&proj_key],
    )
    .unwrap();
    let snap_bytes = serde_json::to_vec(&snap).unwrap();
    let canonical_snap = grdr_update::tuf_types::canonical_json(&snap.signed).unwrap();
    let ts = sign_metadata(
        TimestampMetadata {
            version: 1,
            expires: past,
            snapshot: SnapshotTargetRef {
                version: 1,
                sha256: canonical_sha256(&canonical_snap),
                length: u64::try_from(canonical_snap.len()).unwrap(),
            },
        },
        &[&proj_key],
    )
    .unwrap();
    let freshness = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-airgap-1".to_owned(),
            issued_at: now,
            expires: future,
            project_root_version: 1,
            project_snapshot_version: 1,
            project_snapshot_sha256: canonical_sha256(&canonical_snap),
            imported_at: now,
        },
        &[&dep_key],
    )
    .unwrap();

    let ts_path = dir.join("timestamp.json");
    let snap_path = dir.join("snapshot.json");
    let targets_path = dir.join("targets.json");
    let dep_root_path = dir.join("deployment-root.json");
    let fresh_path = dir.join("freshness.json");
    std::fs::write(&ts_path, serde_json::to_vec(&ts).unwrap()).unwrap();
    std::fs::write(&snap_path, &snap_bytes).unwrap();
    std::fs::write(&targets_path, &targets_bytes).unwrap();
    std::fs::write(&dep_root_path, serde_json::to_vec(&dep_root_meta).unwrap()).unwrap();
    std::fs::write(&fresh_path, serde_json::to_vec(&freshness).unwrap()).unwrap();

    let base_inputs = |dep_id: Option<&'static str>| VerifyArtefactTufInputs {
        tuf_timestamp: Some(&ts_path),
        tuf_snapshot: Some(&snap_path),
        tuf_targets: Some(&targets_path),
        deployment_root: Some(&dep_root_path),
        expected_deployment_root_fingerprint: Some(&dep_fp),
        tuf_freshness: Some(&fresh_path),
        deployment_id: dep_id,
        ..VerifyArtefactTufInputs::default()
    };

    verify_tuf_targets_chain(
        &targets_path,
        &root,
        &base_inputs(Some("dep-airgap-1")),
        artefact_bytes,
        &artefact_sha,
        now,
    )
    .expect("matching --deployment-id satisfies --tuf-freshness across expired online roles");

    for bad_id in [
        None,
        Some("dep-other"),
        Some(" dep-airgap-1"),
        Some("dep airgap"),
    ] {
        assert!(
            verify_tuf_targets_chain(
                &targets_path,
                &root,
                &base_inputs(bad_id),
                artefact_bytes,
                &artefact_sha,
                now,
            )
            .is_err(),
            "deployment_id {bad_id:?} must fail closed"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
