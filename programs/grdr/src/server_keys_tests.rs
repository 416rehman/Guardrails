// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! End to end: the server places its online keys in the Keys back end, two custodians certify
//! them in a deployment root, and a device verifies a policy bundle and a freshness statement
//! signed with them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_crypto::SigningKeypair;
use grdr_keys::DEPLOYMENT_KEYS_FILE;
use grdr_model::TrustedKeyInfo;
use grdr_update::{
    FreshnessStatement, OnlineKeyContribution, PackKind, RootKeyRole, RootMetadata, SignedMetadata,
    SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetArtifact, TargetDescriptor,
    TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, UpdateFreshness, UpdateTrust,
    canonical_sha256, sign_dsse_envelope, sign_metadata,
};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_ceremony::{
    CeremonyKindCli, CeremonyPhase, KeysCeremonyArgs, MirrorVouchArgs, run_keys_ceremony,
    run_mirror_vouch,
};
use crate::airgap::server_keys::{
    KeysBackendArgs, KeysRotateRootArgs, open_online_signers, rotate_root,
};

const CEREMONY: &str = "dep-ceremony-1";
const DEPLOYMENT: &str = "dep-e2e";
const DAY: i64 = 86_400;
const CUSTODIANS: [(&str, &str); 2] = [("custodian-1", "vault-a"), ("custodian-2", "vault-b")];
const POLICY_PATH: &str = "policy/org/layer-1";
const POLICY: &[u8] = br#"{"layer":"org","mode":"block"}"#;

struct Site {
    base: PathBuf,
    keys: KeysBackendArgs,
}

fn new_site() -> Site {
    let base =
        std::env::temp_dir().join(format!("grdr-keys-e2e-{}", uuid::Uuid::now_v7().simple()));
    let keys = KeysBackendArgs {
        data_dir: Some(base.join("server")),
        keys_config: None,
    };
    Site { base, keys }
}

fn args(site: &Site, phase: CeremonyPhase) -> KeysCeremonyArgs {
    KeysCeremonyArgs {
        phase,
        kind: Some(CeremonyKindCli::Deployment),
        ceremony_id: CEREMONY.into(),
        role: None,
        environment: None,
        key_dir: None,
        contributions: Vec::new(),
        signatures: Vec::new(),
        draft: None,
        online_keys: None,
        deployment_id: None,
        keys: site.keys.clone(),
        threshold: 1,
        expires_days: Some(365),
        out: None,
        out_dir: None,
        json: false,
    }
}

fn place(site: &Site) -> Result<PathBuf, AirgapCliError> {
    let out = site.base.join("online-keys.json");
    run_keys_ceremony(&KeysCeremonyArgs {
        deployment_id: Some(DEPLOYMENT.into()),
        out: Some(out.clone()),
        ..args(site, CeremonyPhase::Place)
    })?;
    Ok(out)
}

/// Runs contribute, draft, sign and combine; returns the root and the draft file.
fn ceremony(site: &Site, online: &Path) -> (SignedMetadata<RootMetadata>, PathBuf) {
    let mut contributions = Vec::new();
    for (role, env) in CUSTODIANS {
        let out = site.base.join(format!("{role}.contribution.json"));
        run_keys_ceremony(&KeysCeremonyArgs {
            role: Some(role.into()),
            environment: Some(env.into()),
            key_dir: Some(site.base.join(format!("keys-{role}"))),
            out: Some(out.clone()),
            ..args(site, CeremonyPhase::Contribute)
        })
        .unwrap();
        contributions.push(out);
    }
    let draft = site.base.join("root.draft.json");
    run_keys_ceremony(&KeysCeremonyArgs {
        contributions,
        online_keys: Some(online.to_path_buf()),
        out: Some(draft.clone()),
        ..args(site, CeremonyPhase::Draft)
    })
    .unwrap();
    let signature = site.base.join("custodian-1.signature.json");
    run_keys_ceremony(&sign_args(site, &draft, Some(online), &signature)).unwrap();
    let out_dir = site.base.join("root");
    run_keys_ceremony(&KeysCeremonyArgs {
        draft: Some(draft.clone()),
        signatures: vec![signature],
        out_dir: Some(out_dir.clone()),
        ..args(site, CeremonyPhase::Combine)
    })
    .unwrap();
    let raw = std::fs::read(out_dir.join("1.root.json")).unwrap();
    (serde_json::from_slice(&raw).unwrap(), draft)
}

fn sign_args(site: &Site, draft: &Path, online: Option<&Path>, out: &Path) -> KeysCeremonyArgs {
    let (role, env) = CUSTODIANS[0];
    KeysCeremonyArgs {
        role: Some(role.into()),
        environment: Some(env.into()),
        key_dir: Some(site.base.join(format!("keys-{role}"))),
        draft: Some(draft.to_path_buf()),
        online_keys: online.map(Path::to_path_buf),
        out: Some(out.to_path_buf()),
        ..args(site, CeremonyPhase::Sign)
    }
}

fn at(offset_days: i64) -> Timestamp {
    Timestamp::from_second(Timestamp::now().as_second() + offset_days * DAY).unwrap()
}

/// A project root and its expired timestamp and snapshot, as a device holds them offline.
fn project() -> (
    SignedMetadata<RootMetadata>,
    TimestampMetadata,
    SignedMetadata<SnapshotMetadata>,
    TargetsMetadata,
) {
    let key = SigningKeypair::generate().unwrap();
    let id = key.key_id().to_owned();
    let root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires: at(365),
            keys: BTreeMap::from([(
                id.clone(),
                TrustedKeyInfo {
                    key_id: id.clone(),
                    public_key_b64: key.public_key_b64(),
                    purposes: Vec::new(),
                },
            )]),
            roles: BTreeMap::from([(
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![id],
                    threshold: 1,
                },
            )]),
        },
        &[&key],
    )
    .unwrap();
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: 7,
            expires: at(-1),
            meta: BTreeMap::new(),
        },
        &[&key],
    )
    .unwrap();
    let timestamp = TimestampMetadata {
        version: 7,
        expires: at(-2),
        snapshot: SnapshotTargetRef {
            version: 7,
            sha256: "00".repeat(32),
            length: 1,
        },
    };
    let targets = TargetsMetadata {
        role: TufRole::Targets,
        version: 7,
        expires: at(20),
        targets: BTreeMap::new(),
    };
    (root, timestamp, snapshot, targets)
}

fn vouch(
    site: &Site,
    root: &Path,
    snapshot: &Path,
    deployment_id: Option<&str>,
) -> Result<SignedMetadata<FreshnessStatement>, AirgapCliError> {
    let out = site.base.join("freshness.json");
    run_mirror_vouch(&MirrorVouchArgs {
        deployment_root: root.to_path_buf(),
        keys: site.keys.clone(),
        deployment_key_dir: None,
        deployment_keys: Vec::new(),
        deployment_id: deployment_id.map(Into::into),
        project_root_version: 1,
        project_snapshot: snapshot.to_path_buf(),
        valid_hours: None,
        out: out.clone(),
        json: false,
    })?;
    Ok(serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap())
}

type DeploymentChain = (
    SignedMetadata<TimestampMetadata>,
    SignedMetadata<SnapshotMetadata>,
    SignedMetadata<TargetsMetadata>,
);

/// Signs a policy bundle as the deployment's `content` target does, with the online keys.
fn sign_policy(site: &Site) -> (DeploymentChain, grdr_update::DsseEnvelope) {
    let (_, signers) = open_online_signers(&site.keys).unwrap();
    let key = |role| signers.signer(role).unwrap();
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires: at(30),
            targets: BTreeMap::from([(
                POLICY_PATH.into(),
                TargetDescriptor {
                    role: TufRole::Targets,
                    pack_kind: PackKind::LayerDocument,
                    signer_class: SignerClass::Deployment,
                    version: "1.0.0".into(),
                    generation: 1,
                    sha256: canonical_sha256(POLICY),
                    length: u64::try_from(POLICY.len()).unwrap(),
                },
            )]),
        },
        &[key("targets")],
    )
    .unwrap();
    let targets_raw = serde_json::to_vec(&targets.signed).unwrap();
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: 1,
            expires: at(7),
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&targets_raw),
                    length: u64::try_from(targets_raw.len()).unwrap(),
                },
            )]),
        },
        &[key("snapshot")],
    )
    .unwrap();
    let snapshot_raw = serde_json::to_vec(&snapshot.signed).unwrap();
    let timestamp = sign_metadata(
        TimestampMetadata {
            version: 1,
            expires: at(1),
            snapshot: SnapshotTargetRef {
                version: 1,
                sha256: canonical_sha256(&snapshot_raw),
                length: u64::try_from(snapshot_raw.len()).unwrap(),
            },
        },
        &[key("timestamp")],
    )
    .unwrap();
    let dsse = sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        POLICY,
        &[key("targets")],
    )
    .unwrap();
    ((timestamp, snapshot, targets), dsse)
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

#[test]
fn placed_keys_sign_a_policy_bundle_and_freshness_statement_a_device_accepts() {
    device_accepts_what_the_placed_keys_sign(&new_site());
}

#[test]
#[ignore = "needs an OpenBao dev server"]
fn openbao_held_keys_sign_what_a_device_accepts() {
    let mut site = new_site();
    let config = site.base.join("keys.json");
    std::fs::create_dir_all(&site.base).unwrap();
    write_json(
        &config,
        &serde_json::json!({
            "backend": "openbao_transit",
            "address": std::env::var("GRDR_TEST_OPENBAO_ADDR").unwrap(),
            "key_name": "grdr-root",
            "token_file": std::env::var("GRDR_TEST_OPENBAO_TOKEN_FILE").unwrap(),
        }),
    );
    site.keys.keys_config = Some(config);
    device_accepts_what_the_placed_keys_sign(&site);
    assert!(!site.keys.data_dir.unwrap().join("root.key").exists());
}

fn device_accepts_what_the_placed_keys_sign(site: &Site) {
    let online = place(site).unwrap();
    let data_dir = site.keys.data_dir.clone().unwrap();
    let held = std::fs::read_to_string(data_dir.join(DEPLOYMENT_KEYS_FILE)).unwrap();
    let (_, signers) = open_online_signers(&site.keys).unwrap();
    for role in ["targets", "snapshot", "timestamp", "fleet"] {
        assert!(
            !held.contains(&signers.signer(role).unwrap().seed_b64()),
            "{role} in the clear"
        );
    }
    assert_eq!(
        std::fs::read_to_string(data_dir.join("deployment.id")).unwrap(),
        DEPLOYMENT
    );

    let (dep_root, _) = ceremony(site, &online);
    let root_file = site.base.join("1.root.json");
    write_json(&root_file, &dep_root);
    let (project_root, project_ts, project_snap, project_targets) = project();
    let snap_file = site.base.join("project-snapshot.json");
    write_json(&snap_file, &project_snap);

    let mut device = UpdateTrust::new(project_root, Timestamp::now())
        .unwrap()
        .with_deployment_root(dep_root, Timestamp::now())
        .unwrap()
        .with_deployment_id(DEPLOYMENT)
        .unwrap();

    let ((timestamp, snapshot, targets), dsse) = sign_policy(site);
    device
        .verify_deployment_chain(&timestamp, &snapshot, &targets, Timestamp::now())
        .unwrap();
    let artifact = TargetArtifact {
        path: POLICY_PATH,
        bytes: POLICY,
        dsse: Some(&dsse),
    };
    device
        .verify_target_artifact(
            TufRootKind::Deployment,
            &snapshot,
            &targets,
            None,
            &artifact,
            Timestamp::now(),
        )
        .unwrap();

    let statement = vouch(site, &root_file, &snap_file, None).unwrap();
    let fresh = device
        .evaluate_freshness(
            &project_ts,
            &project_snap.signed,
            &project_targets,
            None,
            Some(&statement),
            Timestamp::now(),
        )
        .unwrap();
    assert_eq!(
        fresh.freshness,
        UpdateFreshness::Current,
        "{:?}",
        fresh.reason
    );

    let rotated = rotate_root(&KeysRotateRootArgs {
        keys: site.keys.clone(),
        json: false,
    })
    .unwrap();
    assert!(rotated.root_version >= 2);
    assert!(rotated.deployment_keys_rewrapped);
    assert_ne!(
        std::fs::read_to_string(data_dir.join(DEPLOYMENT_KEYS_FILE)).unwrap(),
        held
    );
    let again = vouch(site, &root_file, &snap_file, Some(DEPLOYMENT)).unwrap();
    let fresh = device
        .evaluate_freshness(
            &project_ts,
            &project_snap.signed,
            &project_targets,
            None,
            Some(&again),
            Timestamp::now(),
        )
        .unwrap();
    assert_eq!(fresh.freshness, UpdateFreshness::Current);
}

#[test]
fn a_statement_signed_by_another_key_leaves_the_device_stale() {
    let site = new_site();
    let online = place(&site).unwrap();
    let (dep_root, _) = ceremony(&site, &online);
    let (project_root, project_ts, project_snap, project_targets) = project();
    let device = UpdateTrust::new(project_root, Timestamp::now())
        .unwrap()
        .with_deployment_root(dep_root.clone(), Timestamp::now())
        .unwrap()
        .with_deployment_id(DEPLOYMENT)
        .unwrap();

    let other = site_with_root(&dep_root);
    let snap_file = other.base.join("project-snapshot.json");
    write_json(&snap_file, &project_snap);
    let foreign = vouch(&other, &other.base.join("1.root.json"), &snap_file, None);
    assert!(
        foreign.is_err(),
        "another server's fleet key is not in this root"
    );

    let mut forged = vouch(&site, &write_root(&site, &dep_root), &snap_file, None).unwrap();
    forged.signed.expires = at(2);
    let fresh = device
        .evaluate_freshness(
            &project_ts,
            &project_snap.signed,
            &project_targets,
            None,
            Some(&forged),
            Timestamp::now(),
        )
        .unwrap();
    assert_eq!(fresh.freshness, UpdateFreshness::Stale);
}

fn write_root(site: &Site, root: &SignedMetadata<RootMetadata>) -> PathBuf {
    let path = site.base.join("1.root.json");
    write_json(&path, root);
    path
}

/// A second server with its own online keys, holding the first deployment's root.
fn site_with_root(root: &SignedMetadata<RootMetadata>) -> Site {
    let other = new_site();
    run_keys_ceremony(&KeysCeremonyArgs {
        deployment_id: Some(DEPLOYMENT.into()),
        out: Some(other.base.join("online-keys.json")),
        ..args(&other, CeremonyPhase::Place)
    })
    .unwrap();
    write_root(&other, root);
    other
}

#[test]
fn a_second_placement_and_a_foreign_deployment_id_are_refused() {
    let site = new_site();
    place(&site).unwrap();
    let again = place(&site).unwrap_err();
    assert!(again.to_string().contains("already holds"), "{again}");

    let other = new_site();
    std::fs::create_dir_all(other.keys.data_dir.as_ref().unwrap()).unwrap();
    std::fs::write(
        other.keys.data_dir.as_ref().unwrap().join("deployment.id"),
        "dep-other",
    )
    .unwrap();
    let err = place(&other).unwrap_err();
    assert!(err.to_string().contains("dep-other"), "{err}");
    assert!(
        !other
            .keys
            .data_dir
            .as_ref()
            .unwrap()
            .join(DEPLOYMENT_KEYS_FILE)
            .exists()
    );
}

#[test]
fn a_custodian_signs_only_the_online_keys_it_was_given() {
    let site = new_site();
    let online = place(&site).unwrap();
    let (_, draft) = ceremony(&site, &online);
    let out = site.base.join("again.signature.json");
    let missing = run_keys_ceremony(&sign_args(&site, &draft, None, &out)).unwrap_err();
    assert!(missing.to_string().contains("--online-keys"), "{missing}");

    let mut swapped: Vec<OnlineKeyContribution> =
        serde_json::from_slice(&std::fs::read(&online).unwrap()).unwrap();
    let rogue = SigningKeypair::generate().unwrap();
    swapped[0].key_id = rogue.key_id().into();
    swapped[0].public_key_b64 = rogue.public_key_b64();
    let swapped_file = site.base.join("swapped-online-keys.json");
    write_json(&swapped_file, &swapped);
    assert!(run_keys_ceremony(&sign_args(&site, &draft, Some(&swapped_file), &out)).is_err());
    assert!(!out.exists());
}

#[test]
fn vouching_needs_placed_keys_for_the_named_deployment() {
    let site = new_site();
    let (_, _, project_snap, _) = project();
    std::fs::create_dir_all(&site.base).unwrap();
    let snap_file = site.base.join("project-snapshot.json");
    write_json(&snap_file, &project_snap);
    let root_file = site.base.join("1.root.json");
    let online = place(&site).unwrap();
    let (dep_root, _) = ceremony(&site, &online);
    write_json(&root_file, &dep_root);
    let wrong = vouch(&site, &root_file, &snap_file, Some("dep-other")).unwrap_err();
    assert!(wrong.to_string().contains(DEPLOYMENT), "{wrong}");

    let empty = new_site();
    std::fs::create_dir_all(empty.keys.data_dir.as_ref().unwrap()).unwrap();
    let none = vouch(&empty, &root_file, &snap_file, None).unwrap_err();
    assert!(none.to_string().contains("holds no online keys"), "{none}");
}

#[test]
fn an_unusable_deployment_id_is_refused_before_anything_is_written() {
    for id in ["dep \"x\"", r"dep\x", "déploiement"] {
        let site = new_site();
        let err = run_keys_ceremony(&KeysCeremonyArgs {
            deployment_id: Some(id.into()),
            out: Some(site.base.join("online-keys.json")),
            ..args(&site, CeremonyPhase::Place)
        })
        .unwrap_err();
        assert!(
            matches!(
                err,
                AirgapCliError::InvalidInput(_) | AirgapCliError::Update(_)
            ),
            "{id}: {err}"
        );
        let data_dir = site.keys.data_dir.unwrap();
        assert!(!data_dir.join("deployment.id").exists(), "{id}");
        assert!(!data_dir.join(DEPLOYMENT_KEYS_FILE).exists(), "{id}");
    }
}
