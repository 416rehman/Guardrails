// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;
use grdr_model::SigningKeypairExt as _;

#[test]
fn role_verification_refuses_duplicate_pubkey_aliases_and_enforces_threshold() {
    let k1 = SigningKeypair::generate().expect("k1");
    let padded_alias = format!(" {} ", k1.public_key_b64());
    assert!(matches!(
        decode_ed25519_pubkey(&padded_alias),
        Err(UpdateError::InvalidSignature(_))
    ));
    assert!(matches!(
        decode_ed25519_pubkey(k1.public_key_b64().trim_end_matches('=')),
        Err(UpdateError::InvalidSignature(_))
    ));

    let alias_kid = "alias-keyid";
    let expires = Timestamp::from_second(1_790_000_000).expect("expires");

    let mut keys = BTreeMap::new();
    keys.insert(k1.key_id().to_owned(), k1.public_info());
    keys.insert(
        alias_kid.to_owned(),
        TrustedKeyInfo {
            key_id: alias_kid.to_owned(),
            public_key_b64: k1.public_key_b64(),
            purposes: Vec::new(),
        },
    );

    let root_thresh2 = RootMetadata {
        root_kind: TufRootKind::Project,
        version: 1,
        expires,
        keys: keys.clone(),
        roles: BTreeMap::from([(
            TufRole::Targets,
            RootKeyRole {
                key_ids: vec![k1.key_id().to_owned(), alias_kid.to_owned()],
                threshold: 2,
            },
        )]),
        consistent_snapshot: None,
    };

    assert!(matches!(
        collect_role_keys(&root_thresh2, TufRole::Targets),
        Err(UpdateError::UnauthorizedRoot(_))
    ));

    let targets = TargetsMetadata {
        role: TufRole::Targets,
        version: 1,
        expires,
        targets: BTreeMap::new(),
    };
    let raw = canonical_json(&targets).expect("canonical");
    let meta = SignedMetadata {
        signed: targets.clone(),
        signatures: vec![
            TufSignature {
                keyid: k1.key_id().to_owned(),
                sig: k1.sign_bytes(TUF_SIG_DOMAIN, &raw),
            },
            TufSignature {
                keyid: alias_kid.to_owned(),
                sig: k1.sign_bytes(TUF_SIG_DOMAIN, &raw),
            },
        ],
    };
    assert!(verify_role_signatures(&root_thresh2, TufRole::Targets, &meta).is_err());

    // Even threshold-1 refuses duplicate public keys registered under distinct keyids.
    let mut root_thresh1 = root_thresh2;
    if let Some(role) = root_thresh1.roles.get_mut(&TufRole::Targets) {
        role.threshold = 1;
    }
    assert!(matches!(
        verify_role_signatures(&root_thresh1, TufRole::Targets, &meta),
        Err(UpdateError::UnauthorizedRoot(_))
    ));
}

#[test]
fn optional_root_and_snapshot_fields_preserve_legacy_canonical_json_when_none() {
    let expires = Timestamp::from_second(1_790_000_000).expect("expires");
    let snap_none = SnapshotMetadata {
        version: 4,
        expires,
        meta: BTreeMap::new(),
        published_unix_s: None,
    };
    let canon_none = canonical_json(&snap_none).expect("canonical");
    let json_none = String::from_utf8(canon_none).expect("utf8");
    assert!(
        !json_none.contains("published_unix_s"),
        "None published_unix_s must stay omitted to keep legacy signatures valid: {json_none}"
    );

    let snap_some = SnapshotMetadata {
        version: 4,
        expires,
        meta: BTreeMap::new(),
        published_unix_s: Some(1_760_000_123),
    };
    let roundtrip: SnapshotMetadata =
        serde_json::from_slice(&canonical_json(&snap_some).expect("canonical")).expect("parse");
    assert_eq!(roundtrip.published_unix_s, Some(1_760_000_123));

    let root = RootMetadata {
        root_kind: TufRootKind::Project,
        version: 1,
        expires,
        keys: BTreeMap::new(),
        roles: BTreeMap::new(),
        consistent_snapshot: Some(true),
    };
    let root_rt: RootMetadata =
        serde_json::from_slice(&canonical_json(&root).expect("canonical")).expect("parse");
    assert_eq!(root_rt.consistent_snapshot, Some(true));
}

#[test]
fn role_verification_skips_prepended_malformed_duplicate_keyid_but_enforces_threshold() {
    let k1 = SigningKeypair::generate().expect("k1");
    let k2 = SigningKeypair::generate().expect("k2");
    let expires = Timestamp::from_second(1_790_000_000).expect("expires");

    let root = RootMetadata {
        root_kind: TufRootKind::Project,
        version: 1,
        expires,
        keys: BTreeMap::from([
            (k1.key_id().to_owned(), k1.public_info()),
            (k2.key_id().to_owned(), k2.public_info()),
        ]),
        roles: BTreeMap::from([(
            TufRole::Targets,
            RootKeyRole {
                key_ids: vec![k1.key_id().to_owned(), k2.key_id().to_owned()],
                threshold: 2,
            },
        )]),
        consistent_snapshot: None,
    };
    let targets = TargetsMetadata {
        role: TufRole::Targets,
        version: 1,
        expires,
        targets: BTreeMap::new(),
    };
    let raw = canonical_json(&targets).expect("canonical");
    let bad_k1 = TufSignature {
        keyid: k1.key_id().to_owned(),
        sig: "AAAA".into(),
    };
    let good_k1 = TufSignature {
        keyid: k1.key_id().to_owned(),
        sig: k1.sign_bytes(TUF_SIG_DOMAIN, &raw),
    };
    let good_k2 = TufSignature {
        keyid: k2.key_id().to_owned(),
        sig: k2.sign_bytes(TUF_SIG_DOMAIN, &raw),
    };

    // Prepended malformed sig with same keyid as a trailing valid sig still passes threshold-2.
    let meta = SignedMetadata {
        signed: targets,
        signatures: vec![bad_k1.clone(), good_k1.clone(), good_k2],
    };
    verify_role_signatures(&root, TufRole::Targets, &meta)
        .expect("trailing valid signatures must still satisfy threshold");

    // Repeating bad+good for k1 alone cannot satisfy threshold-2.
    let single_signer = SignedMetadata {
        signed: meta.signed,
        signatures: vec![bad_k1, good_k1.clone(), good_k1],
    };
    assert!(matches!(
        verify_role_signatures(&root, TufRole::Targets, &single_signer),
        Err(UpdateError::InvalidSignature(_))
    ));
}

#[test]
fn org_intel_targets_and_dsse_verify_under_deployment_root() {
    let root_signer = SigningKeypair::generate().expect("root");
    let targets_signer = SigningKeypair::generate().expect("targets");
    let now = Timestamp::from_second(1_780_000_000).expect("now");
    let expires = Timestamp::from_second(1_790_000_000).expect("expires");

    let artifact = br#"{"pack_id":"org.intel.tuf","kind":"intel","polarity":"protect"}"#;
    let target_path = "packs/org-intel.json";
    let proj_signer = grdr_crypto::SigningKeypair::generate().expect("proj");
    let proj_root_meta = RootMetadata {
        root_kind: TufRootKind::Project,
        version: 1,
        expires,
        keys: BTreeMap::from([(proj_signer.key_id().to_owned(), proj_signer.public_info())]),
        roles: BTreeMap::from([
            (
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![proj_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Binaries,
                RootKeyRole {
                    key_ids: vec![proj_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Targets,
                RootKeyRole {
                    key_ids: vec![proj_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Snapshot,
                RootKeyRole {
                    key_ids: vec![proj_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Timestamp,
                RootKeyRole {
                    key_ids: vec![proj_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
        ]),
        consistent_snapshot: None,
    };
    let proj_root = sign_metadata(proj_root_meta, &[&proj_signer]).expect("sign proj root");

    let root_meta = RootMetadata {
        root_kind: TufRootKind::Deployment,
        version: 1,
        expires,
        keys: BTreeMap::from([
            (root_signer.key_id().to_owned(), root_signer.public_info()),
            (
                targets_signer.key_id().to_owned(),
                targets_signer.public_info(),
            ),
        ]),
        roles: BTreeMap::from([
            (
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![root_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Targets,
                RootKeyRole {
                    key_ids: vec![targets_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Snapshot,
                RootKeyRole {
                    key_ids: vec![targets_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Timestamp,
                RootKeyRole {
                    key_ids: vec![targets_signer.key_id().to_owned()],
                    threshold: 1,
                },
            ),
        ]),
        consistent_snapshot: None,
    };
    let root = sign_metadata(root_meta, &[&root_signer]).expect("sign root");
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires,
            targets: BTreeMap::from([(
                target_path.to_owned(),
                TargetDescriptor {
                    version: "1.0.0".to_owned(),
                    generation: 1,
                    pack_kind: PackKind::OrgIntel,
                    sha256: canonical_sha256(artifact),
                    length: u64::try_from(artifact.len()).unwrap_or(0),
                    signer_class: crate::tuf_types::SignerClass::Deployment,
                    role: TufRole::Targets,
                },
            )]),
        },
        &[&targets_signer],
    )
    .expect("sign targets");
    let t_bytes = serde_json::to_vec(&targets.signed).expect("encode targets");
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: 1,
            expires,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&t_bytes),
                    length: u64::try_from(t_bytes.len()).unwrap_or(0),
                },
            )]),
            published_unix_s: Some(now.as_second()),
        },
        &[&targets_signer],
    )
    .expect("sign snapshot");
    let s_bytes = serde_json::to_vec(&snapshot.signed).expect("encode snapshot");
    let timestamp = sign_metadata(
        TimestampMetadata {
            version: 1,
            expires,
            snapshot: SnapshotTargetRef {
                version: 1,
                sha256: canonical_sha256(&s_bytes),
                length: u64::try_from(s_bytes.len()).unwrap_or(0),
            },
        },
        &[&targets_signer],
    )
    .expect("sign timestamp");

    let stmt = serde_json::to_vec(&crate::dsse::DsseTargetStatement {
        target_path: target_path.to_owned(),
        sha256: canonical_sha256(artifact),
        length: u64::try_from(artifact.len()).unwrap_or(0),
    })
    .expect("stmt");
    let dsse = crate::dsse::sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        &stmt,
        &[&targets_signer],
    )
    .expect("sign dsse");

    let mut trust = crate::tuf::UpdateTrust::new(proj_root, now)
        .expect("project trust")
        .with_deployment_root(root, now)
        .expect("deployment trust");
    trust
        .verify_deployment_chain(&timestamp, &snapshot, &targets, now)
        .expect("deployment chain");
    let desc = trust
        .verify_target_artifact(
            TufRootKind::Deployment,
            &snapshot,
            &targets,
            None,
            &crate::tuf_artifact::TargetArtifact {
                path: target_path,
                bytes: artifact,
                dsse: Some(&dsse),
            },
            now,
        )
        .expect("verify OrgIntel artifact");
    assert_eq!(desc.pack_kind, PackKind::OrgIntel);
}
