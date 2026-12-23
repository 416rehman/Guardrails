// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! End to end: the server places its online keys in the Keys back end, two custodians certify
//! them in a deployment root, and a device verifies a policy bundle and a freshness statement
//! signed with them, for each back end and each server storage profile.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use clap::Parser as _;
use grdr_crypto::{KeyFileScope, SigningKeypair, read_verified_key_bytes, write_private_key_bytes};
use grdr_keys::testkit::TransitServer;
use grdr_keys::{LocalRootKeys, LocalRootSource, OnlineKeySet, OpenBaoTransit};
use grdr_model::TrustedKeyInfo;
use grdr_ports::{KeyBackendKind, KeyError, KeyPort, RootBinding, SecretBytes, WrappedRootSecret};
use grdr_server_config::identity::{adopt_or_create_deployment_id, new_deployment_id};
use grdr_server_config::state_layout::{
    DEPLOYMENT_ID_FILE, DEPLOYMENT_KEYS_FILE, DEPLOYMENT_KEYS_LOCK_FILE, ROOT_KEY_FILE,
    ROOT_KEY_LOCK_FILE, embedded_entry_for, resolve_cluster_dirs,
};
use grdr_update::{
    FreshnessStatement, OnlineKeyContribution, PackKind, RootKeyRole, RootMetadata, SignedMetadata,
    SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetArtifact, TargetDescriptor,
    TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, UpdateFreshness, UpdateTrust,
    canonical_sha256, sign_dsse_envelope, sign_metadata,
};
use jiff::Timestamp;

use crate::airgap::airgap_ceremony::{
    CeremonyKindCli, CeremonyOutcome, CeremonyPhase, KeysCeremonyArgs, run_keys_ceremony, run_place,
};
use crate::airgap::airgap_mirror_vouch::{
    MirrorVouchArgs, run_mirror_vouch, run_mirror_vouch_with,
};
use crate::airgap::server_keys::{
    KeyStore, KeysBackendArgs, KeysRotateRootArgs, ServerProfileArg, rotate_root,
};
use crate::airgap::{AirgapCliError, CODE_ONLINE_KEYS};

const CEREMONY: &str = "dep-ceremony-1";
const DEPLOYMENT: &str = "dep-e2e";
const DAY: i64 = 86_400;
const CUSTODIANS: [(&str, &str); 2] = [("custodian-1", "vault-a"), ("custodian-2", "vault-b")];
const POLICY_PATH: &str = "policy/org/layer-1";
const POLICY: &[u8] = br#"{"layer":"org","mode":"block"}"#;
const MAX_ID: u64 = 256;

struct Site {
    base: PathBuf,
    keys: KeysBackendArgs,
    /// A back end opened in process (the test Transit API); `None` opens it from `keys`.
    port: Option<Arc<dyn KeyPort>>,
}

impl Site {
    fn embedded() -> Self {
        let base =
            std::env::temp_dir().join(format!("grdr-keys-e2e-{}", uuid::Uuid::now_v7().simple()));
        let keys = KeysBackendArgs {
            data_dir: Some(base.join("server")),
            ..KeysBackendArgs::default()
        };
        Self {
            base,
            keys,
            port: None,
        }
    }

    fn transit() -> Self {
        let port = OpenBaoTransit::new(TransitServer::new().unwrap(), None, "transit", "grdr-root")
            .unwrap();
        port.verify().unwrap();
        let mut site = Self::embedded();
        site.port = Some(Arc::new(port));
        site
    }

    /// An `ha` server given only its data directory, which keeps state in `<data>/state`.
    fn ha() -> Self {
        let mut site = Self::embedded();
        site.keys.profile = ServerProfileArg::Ha;
        site
    }

    fn store(&self) -> KeyStore {
        match &self.port {
            Some(port) => KeyStore::new(self.identity(), port.clone()).unwrap(),
            None => self.keys.open().unwrap(),
        }
    }

    fn identity(&self) -> PathBuf {
        self.keys.identity_dir().unwrap()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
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
        env_keys: Vec::new(),
        contribution_digests: Vec::new(),
        out: None,
        out_dir: None,
        json: false,
    }
}

fn place_as(
    site: &Site,
    ceremony_id: &str,
    deployment_id: Option<&str>,
) -> Result<(PathBuf, CeremonyOutcome), AirgapCliError> {
    let out = site.base.join(format!("online-keys-{ceremony_id}.json"));
    let ceremony_args = KeysCeremonyArgs {
        ceremony_id: ceremony_id.into(),
        deployment_id: deployment_id.map(Into::into),
        out: Some(out.clone()),
        ..args(site, CeremonyPhase::Place)
    };
    let outcome = match &site.port {
        Some(_) => run_place(&ceremony_args, &site.store())?,
        None => run_keys_ceremony(&ceremony_args)?,
    };
    Ok((out, outcome))
}

fn place(site: &Site) -> Result<PathBuf, AirgapCliError> {
    place_as(site, CEREMONY, Some(DEPLOYMENT)).map(|(out, _)| out)
}

/// Runs contribute, draft, sign and combine; returns the root, the draft file and the outcome
/// of the custodian's sign phase.
fn ceremony(
    site: &Site,
    online: &Path,
) -> (SignedMetadata<RootMetadata>, PathBuf, CeremonyOutcome) {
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
    let signed = run_keys_ceremony(&sign_args(site, &draft, Some(online), &signature)).unwrap();
    let out_dir = site.base.join("root");
    run_keys_ceremony(&KeysCeremonyArgs {
        draft: Some(draft.clone()),
        signatures: vec![signature],
        out_dir: Some(out_dir.clone()),
        ..args(site, CeremonyPhase::Combine)
    })
    .unwrap();
    let raw = std::fs::read(out_dir.join("1.root.json")).unwrap();
    (serde_json::from_slice(&raw).unwrap(), draft, signed)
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
            consistent_snapshot: None,
        },
        &[&key],
    )
    .unwrap();
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: 7,
            expires: at(-1),
            meta: BTreeMap::new(),
            published_unix_s: None,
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
    let args = MirrorVouchArgs {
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
    };
    match &site.port {
        Some(_) => run_mirror_vouch_with(&args, Some(&site.store()))?,
        None => run_mirror_vouch(&args)?,
    }
    Ok(serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap())
}

type DeploymentChain = (
    SignedMetadata<TimestampMetadata>,
    SignedMetadata<SnapshotMetadata>,
    SignedMetadata<TargetsMetadata>,
);

/// Signs a policy bundle as the deployment's `content` target does, with the online keys.
fn sign_policy(site: &Site) -> (DeploymentChain, grdr_update::DsseEnvelope) {
    let (_, signers) = site.store().open_signers().unwrap();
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
            published_unix_s: None,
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
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn write_root(site: &Site, root: &SignedMetadata<RootMetadata>) -> PathBuf {
    let path = site.base.join("1.root.json");
    write_json(&path, root);
    path
}

#[test]
fn local_held_keys_sign_what_a_device_accepts() {
    let site = Site::embedded();
    place(&site).unwrap();
    device_accepts_what_the_placed_keys_sign(&site, DEPLOYMENT);
}

#[test]
fn openbao_transit_held_keys_sign_what_a_device_accepts() {
    let site = Site::transit();
    place(&site).unwrap();
    device_accepts_what_the_placed_keys_sign(&site, DEPLOYMENT);
    assert!(!site.identity().join(ROOT_KEY_FILE).exists());
}

#[test]
#[ignore = "needs an OpenBao dev server"]
fn openbao_dev_server_held_keys_sign_what_a_device_accepts() {
    let mut site = Site::embedded();
    let config = site.base.join("keys.json");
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
    place(&site).unwrap();
    device_accepts_what_the_placed_keys_sign(&site, DEPLOYMENT);
    assert!(!site.identity().join(ROOT_KEY_FILE).exists());
}

/// An `ha` server keeps its deployment id in its state directory. Keys placed before its first
/// start bind the id it then adopts, and statements signed later carry the id it pins.
#[test]
fn ha_keys_bind_the_deployment_id_the_server_adopts() {
    let site = Site::ha();
    let data_dir = site.keys.data_dir.clone().unwrap();
    let state_dir = resolve_cluster_dirs(Some(data_dir.clone()), None, "ha", CODE_ONLINE_KEYS)
        .unwrap()
        .state_dir;
    assert_eq!(site.identity(), state_dir);

    let (_, outcome) = place_as(&site, CEREMONY, None).unwrap();
    assert_eq!(outcome.online_keys.len(), 4);
    let server_id =
        adopt_or_create_deployment_id(&state_dir, &new_deployment_id().unwrap(), MAX_ID).unwrap();
    assert!(state_dir.join(DEPLOYMENT_KEYS_FILE).is_file());
    assert!(!data_dir.join(DEPLOYMENT_ID_FILE).exists());
    assert!(!data_dir.join(DEPLOYMENT_KEYS_FILE).exists());
    device_accepts_what_the_placed_keys_sign(&site, &server_id);
}

/// A server that started first keeps its id; placing adopts it without --deployment-id.
#[test]
fn placing_after_the_server_started_adopts_its_deployment_id() {
    let site = Site::ha();
    let state_dir = site.identity();
    let server_id = adopt_or_create_deployment_id(&state_dir, "dep-running", MAX_ID).unwrap();
    let (online, _) = place_as(&site, CEREMONY, None).unwrap();
    let keys: Vec<OnlineKeyContribution> =
        serde_json::from_slice(&std::fs::read(online).unwrap()).unwrap();
    assert!(keys.iter().all(|k| k.deployment_id == server_id));
    let err = place_as(&site, "dep-ceremony-2", Some("dep-other")).unwrap_err();
    assert!(err.to_string().contains("dep-running"), "{err}");
}

fn device_accepts_what_the_placed_keys_sign(site: &Site, deployment_id: &str) {
    let online = site.base.join(format!("online-keys-{CEREMONY}.json"));
    let held = std::fs::read_to_string(site.identity().join(DEPLOYMENT_KEYS_FILE)).unwrap();
    let (_, signers) = site.store().open_signers().unwrap();
    for role in ["targets", "snapshot", "timestamp", "fleet"] {
        assert!(
            !held.contains(&signers.signer(role).unwrap().seed_b64()),
            "{role} in the clear"
        );
    }
    assert_eq!(
        std::fs::read_to_string(site.identity().join(DEPLOYMENT_ID_FILE)).unwrap(),
        deployment_id
    );

    let (dep_root, _, _) = ceremony(site, &online);
    let root_file = write_root(site, &dep_root);
    let (project_root, project_ts, project_snap, project_targets) = project();
    let snap_file = site.base.join("project-snapshot.json");
    write_json(&snap_file, &project_snap);

    let mut device = UpdateTrust::new(project_root, Timestamp::now())
        .unwrap()
        .with_deployment_root(dep_root, Timestamp::now())
        .unwrap()
        .with_deployment_id(deployment_id)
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

    let evaluate = |statement: &SignedMetadata<FreshnessStatement>| {
        device
            .evaluate_freshness(
                &project_ts,
                &project_snap.signed,
                &project_targets,
                None,
                Some(statement),
                Timestamp::now(),
            )
            .unwrap()
    };
    let statement = vouch(site, &root_file, &snap_file, None).unwrap();
    let fresh = evaluate(&statement);
    assert_eq!(
        fresh.freshness,
        UpdateFreshness::Current,
        "{:?}",
        fresh.reason
    );

    let rotated = site.store().rotate_root().unwrap();
    assert!(rotated.root_version >= Some(2));
    assert!(rotated.deployment_keys_rewrapped);
    assert_ne!(
        std::fs::read_to_string(site.identity().join(DEPLOYMENT_KEYS_FILE)).unwrap(),
        held
    );
    let again = vouch(site, &root_file, &snap_file, Some(deployment_id)).unwrap();
    assert_eq!(evaluate(&again).freshness, UpdateFreshness::Current);
}

#[test]
fn a_statement_signed_by_another_key_leaves_the_device_stale() {
    let site = Site::embedded();
    let online = place(&site).unwrap();
    let (dep_root, _, _) = ceremony(&site, &online);
    let (project_root, project_ts, project_snap, project_targets) = project();
    let device = UpdateTrust::new(project_root, Timestamp::now())
        .unwrap()
        .with_deployment_root(dep_root.clone(), Timestamp::now())
        .unwrap()
        .with_deployment_id(DEPLOYMENT)
        .unwrap();

    let other = Site::embedded();
    place(&other).unwrap();
    let other_root = write_root(&other, &dep_root);
    let snap_file = other.base.join("project-snapshot.json");
    write_json(&snap_file, &project_snap);
    let foreign = vouch(&other, &other_root, &snap_file, None);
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

/// Placing again re-exports the set the server holds, for a restarted ceremony or a lost
/// export, and never makes a second set.
#[test]
fn placing_again_re_exports_the_held_keys_for_the_new_ceremony() {
    let site = Site::embedded();
    let (first, placed) = place_as(&site, CEREMONY, Some(DEPLOYMENT)).unwrap();
    let held = std::fs::read(site.identity().join(DEPLOYMENT_KEYS_FILE)).unwrap();
    std::fs::remove_file(&first).unwrap();
    let (second, again) = place_as(&site, "dep-ceremony-2", None).unwrap();
    assert_eq!(again.online_keys, placed.online_keys);
    assert_ne!(again.online_keys_sha256, placed.online_keys_sha256);
    let keys: Vec<OnlineKeyContribution> =
        serde_json::from_slice(&std::fs::read(&second).unwrap()).unwrap();
    assert!(keys.iter().all(|k| k.ceremony_id == "dep-ceremony-2"));
    assert_eq!(
        keys.iter().map(|k| k.role).collect::<Vec<_>>(),
        vec![
            TufRole::Targets,
            TufRole::Snapshot,
            TufRole::Timestamp,
            TufRole::Fleet
        ]
    );
    assert_eq!(
        std::fs::read(site.identity().join(DEPLOYMENT_KEYS_FILE)).unwrap(),
        held
    );
    let other = place_as(&site, "dep-ceremony-3", Some("dep-other")).unwrap_err();
    assert!(other.to_string().contains(DEPLOYMENT), "{other}");
}

#[test]
fn custodians_see_the_digest_of_the_export_they_certify() {
    let site = Site::embedded();
    let (online, placed) = place_as(&site, CEREMONY, Some(DEPLOYMENT)).unwrap();
    let digest = placed.online_keys_sha256.clone().unwrap();
    assert_eq!(
        digest,
        grdr_crypto::sha256_hex(&std::fs::read(&online).unwrap())
    );
    let roles: Vec<&str> = placed.online_keys.iter().map(|k| k.role.as_str()).collect();
    assert_eq!(roles, ["targets", "snapshot", "timestamp", "fleet"]);
    let (_, _, signed) = ceremony(&site, &online);
    assert_eq!(signed.online_keys_sha256, Some(digest));
    assert_eq!(signed.online_keys, placed.online_keys);
}

#[test]
fn a_foreign_deployment_id_is_refused() {
    let site = Site::embedded();
    let dir = site.identity();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(DEPLOYMENT_ID_FILE), "dep-other").unwrap();
    let err = place(&site).unwrap_err();
    assert!(err.to_string().contains("dep-other"), "{err}");
    assert!(err.to_string().starts_with("GRDR-AIRGAP-0017"), "{err}");
    assert!(!dir.join(DEPLOYMENT_KEYS_FILE).exists());
    assert!(!dir.join(ROOT_KEY_FILE).exists());
    assert!(!dir.join(DEPLOYMENT_KEYS_LOCK_FILE).exists());
    assert!(!dir.join(ROOT_KEY_LOCK_FILE).exists());
}

/// Keys bound to one deployment never sign for another, even if `deployment.id` is replaced.
#[test]
fn keys_bound_to_another_deployment_than_the_server_pins_do_not_sign() {
    let site = Site::embedded();
    place(&site).unwrap();
    std::fs::write(site.identity().join(DEPLOYMENT_ID_FILE), "dep-replaced").unwrap();
    let err = site.store().open_signers().unwrap_err();
    assert!(err.to_string().contains("dep-replaced"), "{err}");
}

#[test]
fn a_custodian_signs_only_the_online_keys_it_was_given() {
    let site = Site::embedded();
    let online = place(&site).unwrap();
    let (_, draft, _) = ceremony(&site, &online);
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
    let site = Site::embedded();
    let (_, _, project_snap, _) = project();
    let snap_file = site.base.join("project-snapshot.json");
    write_json(&snap_file, &project_snap);
    let online = place(&site).unwrap();
    let (dep_root, _, _) = ceremony(&site, &online);
    let root_file = write_root(&site, &dep_root);
    let wrong = vouch(&site, &root_file, &snap_file, Some("dep-other")).unwrap_err();
    assert!(wrong.to_string().contains(DEPLOYMENT), "{wrong}");

    let empty = Site::embedded();
    std::fs::create_dir_all(empty.identity()).unwrap();
    let none = vouch(&empty, &root_file, &snap_file, None).unwrap_err();
    assert!(none.to_string().contains("holds no online keys"), "{none}");
}

#[test]
fn an_unusable_deployment_id_is_refused_before_anything_is_written() {
    for id in ["dep \"x\"", r"dep\x", "déploiement"] {
        let site = Site::embedded();
        let err = place_as(&site, CEREMONY, Some(id)).unwrap_err();
        assert!(
            matches!(err, AirgapCliError::Update(_) | AirgapCliError::Coded(_)),
            "{id}: {err}"
        );
        let dir = site.identity();
        assert!(!dir.join(DEPLOYMENT_ID_FILE).exists(), "{id}");
        assert!(!dir.join(DEPLOYMENT_KEYS_FILE).exists(), "{id}");
        assert!(!dir.join(ROOT_KEY_FILE).exists(), "{id}");
        assert!(!dir.join(DEPLOYMENT_KEYS_LOCK_FILE).exists(), "{id}");
        assert!(!dir.join(ROOT_KEY_LOCK_FILE).exists(), "{id}");
    }
}

/// Everything placing and rotating leave in an embedded data directory is something the
/// server owns, so `grdr server migrate` can move it.
#[test]
fn placing_and_rotating_leave_only_layout_entries() {
    let site = Site::embedded();
    place(&site).unwrap();
    site.store().rotate_root().unwrap();
    for entry in std::fs::read_dir(site.identity()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            embedded_entry_for(&name).is_some(),
            "`{name}` is not in the layout"
        );
    }
}

/// `server airgap import --data-dir` vouches with the fleet key the server holds, for the
/// deployment it pins, and refuses custodian key files beside it.
#[test]
fn airgap_import_vouches_with_the_server_held_fleet_key() {
    use crate::airgap::airgap_import::{
        CommonImportOptions, ImportOptions, ServerAirgapImportArgs, run_server_airgap_import,
    };
    use crate::airgap::airgap_s31_authority::{build_with_authority, create_authority};
    use crate::airgap::airgap_verify_flow::tests::{request, setup_packs};

    let site = Site::embedded();
    let online = place(&site).unwrap();
    let (dep_root, _, _) = ceremony(&site, &online);
    let root_file = write_root(&site, &dep_root);
    let packs = setup_packs(&site.base);
    let authority = create_authority(&site.base.join("authority"), "ceremony-import").unwrap();
    let tar = site.base.join("bundle.tar");
    let summary = build_with_authority(&request(&packs, &tar, "1.0.0"), &authority).unwrap();
    let import = |name: &str, deployment_keys: Vec<PathBuf>| {
        run_server_airgap_import(&ServerAirgapImportArgs {
            bundle: tar.clone(),
            options: ImportOptions {
                common: CommonImportOptions {
                    root: Some(authority.root_path.clone()),
                    expected_fingerprint: Some(authority.fingerprint.clone()),
                    state_dir: site.base.join(format!("state-{name}")),
                    blob_store_dir: site.base.join(format!("blobs-{name}")),
                    mirror_dir: None,
                    org_id: "site-org".into(),
                    registry_out: None,
                    installed_base_sha256: None,
                    print_root: false,
                    accept_terms: Some(summary.manifest_sha256.clone()),
                    operator_id: "op".into(),
                    yanks_file: None,
                    deployment_root: Some(root_file.clone()),
                    resume_session: None,
                    pause_after_blobs: None,
                    json: false,
                },
                keys: site.keys.clone(),
                deployment_key_dir: None,
                deployment_keys,
                valid_hours: None,
            },
        })
    };
    let audit = import("held", Vec::new()).unwrap();
    assert!(audit.freshness_vouch_issued);
    let raw = std::fs::read(site.base.join("state-held").join("freshness-vouch.json")).unwrap();
    let statement: SignedMetadata<FreshnessStatement> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(statement.signed.deployment_id, DEPLOYMENT);

    let both = import(
        "both",
        vec![site.base.join("keys-custodian-1/custodian-1.key")],
    );
    assert!(both.is_err());
}

struct FailingWrapPort;

impl KeyPort for FailingWrapPort {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::Local
    }

    fn key_ref(&self) -> &str {
        "local:failing-test"
    }

    fn root_wrap(
        &self,
        _binding: &RootBinding<'_>,
        _secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        Err(KeyError::unavailable("kms down", "retry"))
    }

    fn root_unwrap(
        &self,
        _binding: &RootBinding<'_>,
        _wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        Err(KeyError::unavailable("kms down", "retry"))
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        Err(KeyError::unavailable("kms down", "retry"))
    }
}

fn read_placed_set(site: &Site) -> OnlineKeySet {
    let path = site.identity().join(DEPLOYMENT_KEYS_FILE);
    let raw = read_verified_key_bytes(&path, 65_536, KeyFileScope::User)
        .unwrap()
        .unwrap();
    serde_json::from_slice(&raw).unwrap()
}

fn write_placed_set(site: &Site, set: &OnlineKeySet) {
    let path = site.identity().join(DEPLOYMENT_KEYS_FILE);
    let raw = serde_json::to_vec_pretty(set).unwrap();
    write_private_key_bytes(&path, &raw, KeyFileScope::User, true).unwrap();
}

#[test]
fn rotate_root_rejects_foreign_or_corrupted_deployment_keys_before_rotating() {
    let foreign = Site::embedded();
    place(&foreign).unwrap();
    let before_keys = std::fs::read(foreign.identity().join(DEPLOYMENT_KEYS_FILE)).unwrap();
    let before_root = std::fs::read(foreign.identity().join(ROOT_KEY_FILE)).unwrap();
    std::fs::write(foreign.identity().join(DEPLOYMENT_ID_FILE), "dep-other").unwrap();
    assert!(foreign.store().rotate_root().is_err());
    assert_eq!(
        std::fs::read(foreign.identity().join(DEPLOYMENT_KEYS_FILE)).unwrap(),
        before_keys
    );
    assert_eq!(
        std::fs::read(foreign.identity().join(ROOT_KEY_FILE)).unwrap(),
        before_root
    );
    std::fs::remove_file(foreign.identity().join(DEPLOYMENT_ID_FILE)).unwrap();
    assert!(foreign.store().rotate_root().is_err());
    assert_eq!(
        std::fs::read(foreign.identity().join(ROOT_KEY_FILE)).unwrap(),
        before_root
    );

    let missing_role = Site::embedded();
    place(&missing_role).unwrap();
    let mut broken = read_placed_set(&missing_role);
    broken.keys.pop();
    write_placed_set(&missing_role, &broken);
    let root_before = std::fs::read(missing_role.identity().join(ROOT_KEY_FILE)).unwrap();
    assert!(missing_role.store().rotate_root().is_err());
    assert_eq!(
        std::fs::read(missing_role.identity().join(ROOT_KEY_FILE)).unwrap(),
        root_before
    );

    let tampered_seed = Site::embedded();
    place(&tampered_seed).unwrap();
    let mut tampered = read_placed_set(&tampered_seed);
    let rogue = SigningKeypair::generate().unwrap();
    tampered.keys[0].public_key_b64 = rogue.public_key_b64();
    write_placed_set(&tampered_seed, &tampered);
    let root_before = std::fs::read(tampered_seed.identity().join(ROOT_KEY_FILE)).unwrap();
    assert!(tampered_seed.store().rotate_root().is_err());
    assert_eq!(
        std::fs::read(tampered_seed.identity().join(ROOT_KEY_FILE)).unwrap(),
        root_before
    );
}

#[test]
fn place_defers_persisting_deployment_id_until_validation_and_backend_succeed() {
    let conflicting = Site::embedded();
    place(&conflicting).unwrap();
    std::fs::remove_file(conflicting.identity().join(DEPLOYMENT_ID_FILE)).unwrap();
    assert!(place_as(&conflicting, "dep-ceremony-2", Some("dep-other")).is_err());
    assert!(!conflicting.identity().join(DEPLOYMENT_ID_FILE).exists());

    let failing = Site::embedded();
    let store = KeyStore::new(failing.identity(), Arc::new(FailingWrapPort)).unwrap();
    let mut a = args(&failing, CeremonyPhase::Place);
    a.deployment_id = Some(DEPLOYMENT.into());
    a.out = Some(failing.base.join("out.json"));
    assert!(run_place(&a, &store).is_err());
    assert!(!failing.identity().join(DEPLOYMENT_ID_FILE).exists());
    assert!(!failing.identity().join(DEPLOYMENT_KEYS_FILE).exists());
}

#[test]
fn concurrent_place_runs_agree_on_one_key_set_and_layout() {
    let site = Site::embedded();
    let _ = site.store();
    let barrier = Barrier::new(4);
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|idx| {
                let store = site.store();
                let b = &barrier;
                s.spawn(move || {
                    b.wait();
                    store.place(&format!("c-{idx}"), Some(DEPLOYMENT))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for res in &results {
        let placed = res.as_ref().unwrap();
        assert_eq!(placed.deployment_id, DEPLOYMENT);
        assert_eq!(placed.keys.len(), 4);
    }
    let first_ids: Vec<_> = results[0]
        .as_ref()
        .unwrap()
        .keys
        .iter()
        .map(|k| (&k.role, &k.key_id))
        .collect();
    for res in &results[1..] {
        let ids: Vec<_> = res
            .as_ref()
            .unwrap()
            .keys
            .iter()
            .map(|k| (&k.role, &k.key_id))
            .collect();
        assert_eq!(ids, first_ids);
    }
    assert!(site.store().open_signers().is_ok());
}

#[test]
fn concurrent_rotate_root_never_overwrites_with_an_older_version() {
    let site = Site::embedded();
    place(&site).unwrap();
    let barrier = Barrier::new(4);
    let outcomes: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let store = site.store();
                let b = &barrier;
                s.spawn(move || {
                    b.wait();
                    store.rotate_root()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut versions: Vec<u32> = outcomes
        .into_iter()
        .map(|o| {
            let outcome = o.unwrap();
            assert!(outcome.deployment_keys_rewrapped);
            outcome.root_version.unwrap()
        })
        .collect();
    versions.sort_unstable();
    assert_eq!(versions, vec![2, 3, 4, 5]);
    let set = read_placed_set(&site);
    assert!(
        set.kek.ciphertext.starts_with("v5."),
        "stale wrap left behind: {}",
        set.kek.ciphertext
    );
    assert!(site.store().open_signers().is_ok());
}

#[test]
fn concurrent_place_and_rotate_root_wrap_under_the_latest_root_version() {
    for _ in 0..4 {
        let site = Site::embedded();
        let _ = site.store();
        let barrier = Barrier::new(2);
        let place_store = site.store();
        let rotate_store = site.store();
        let (placed, rotated) = std::thread::scope(|s| {
            let p = s.spawn(|| {
                barrier.wait();
                place_store.place(CEREMONY, Some(DEPLOYMENT))
            });
            let r = s.spawn(|| {
                barrier.wait();
                rotate_store.rotate_root()
            });
            (p.join().unwrap(), r.join().unwrap())
        });
        assert!(placed.is_ok(), "{placed:?}");
        let rotated = rotated.unwrap();
        assert_eq!(rotated.root_version, Some(2));
        let set = read_placed_set(&site);
        assert!(
            set.kek.ciphertext.starts_with("v2."),
            "deployment keys were left wrapped under stale version: {}",
            set.kek.ciphertext
        );
        assert!(site.store().open_signers().is_ok());
    }
}

#[test]
fn run_sign_refuses_online_keys_on_a_project_root() {
    let site = Site::embedded();
    let online = place(&site).unwrap();
    let mut contribs = Vec::new();
    let mut keys_dir = BTreeMap::new();
    for k in grdr_update::PROJECT_ROOT_KEYS {
        let env = match k.custodian {
            grdr_update::ProjectCustodian::ReleaseSigner => "env-a",
            grdr_update::ProjectCustodian::Rebuilder => "env-b",
        };
        let dir = site.base.join(format!("proj-{}", k.role));
        let out = site.base.join(format!("proj-{}.contrib.json", k.role));
        run_keys_ceremony(&KeysCeremonyArgs {
            kind: Some(CeremonyKindCli::Project),
            ceremony_id: "proj-c1".into(),
            role: Some(k.role.into()),
            environment: Some(env.into()),
            key_dir: Some(dir.clone()),
            out: Some(out.clone()),
            ..args(&site, CeremonyPhase::Contribute)
        })
        .unwrap();
        contribs.push(out);
        keys_dir.insert(k.role, dir);
    }
    let draft = site.base.join("proj.draft.json");
    run_keys_ceremony(&KeysCeremonyArgs {
        kind: Some(CeremonyKindCli::Project),
        ceremony_id: "proj-c1".into(),
        contributions: contribs,
        out: Some(draft.clone()),
        ..args(&site, CeremonyPhase::Draft)
    })
    .unwrap();
    let sig_out = site.base.join("proj-root.sig.json");
    let err = run_keys_ceremony(&KeysCeremonyArgs {
        kind: Some(CeremonyKindCli::Project),
        ceremony_id: "proj-c1".into(),
        role: Some("release-signer-root".into()),
        environment: Some("env-a".into()),
        key_dir: Some(keys_dir["release-signer-root"].clone()),
        draft: Some(draft),
        online_keys: Some(online),
        out: Some(sig_out.clone()),
        ..args(&site, CeremonyPhase::Sign)
    })
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("--online-keys applies to a deployment root only"),
        "{err}"
    );
    assert!(!sig_out.exists());
}

#[test]
fn cli_keys_backend_args_conflicts_hints_and_update_import_omission() {
    assert!(!KeysBackendArgs::default().is_set());
    assert!(
        KeysBackendArgs {
            keys_config: Some(PathBuf::from("openbao.json")),
            ..KeysBackendArgs::default()
        }
        .is_set()
    );
    assert!(
        KeysBackendArgs {
            profile: ServerProfileArg::Ha,
            ..KeysBackendArgs::default()
        }
        .is_set()
    );

    assert!(
        crate::Cli::try_parse_from([
            "grdr",
            "server",
            "mirror",
            "vouch",
            "--deployment-root",
            "1.root.json",
            "--project-snapshot",
            "snap.json",
            "--project-root-version",
            "1",
            "--out",
            "vouch.json",
            "--keys-config",
            "openbao.json",
            "--deployment-key",
            "k.key",
        ])
        .is_err()
    );
    assert!(
        crate::Cli::try_parse_from([
            "grdr",
            "server",
            "airgap",
            "import",
            "--bundle",
            "b.tar",
            "--state-dir",
            "state",
            "--blob-store-dir",
            "blobs",
            "--keys-config",
            "openbao.json",
            "--deployment-key-dir",
            "keys",
        ])
        .is_err()
    );
    assert!(
        crate::Cli::try_parse_from([
            "grdr",
            "server",
            "airgap",
            "import",
            "--bundle",
            "b.tar",
            "--state-dir",
            "state",
            "--blob-store-dir",
            "blobs",
            "--keys-config",
            "openbao.json",
            "--deployment-key",
            "k.key",
        ])
        .is_err()
    );

    for bad_flag in [
        &["--data-dir", "srv"][..],
        &["--object-store-dir", "obj"][..],
        &["--keys-config", "openbao.json"][..],
        &["--profile", "ha"][..],
    ] {
        let mut argv = vec![
            "grdr",
            "update",
            "import",
            "bundle.tar",
            "--state-dir",
            "state",
            "--blob-store-dir",
            "blobs",
        ];
        argv.extend_from_slice(bad_flag);
        assert!(
            crate::Cli::try_parse_from(&argv).is_err(),
            "update import accepted {bad_flag:?}"
        );
    }

    let site = Site::embedded();
    let online = place(&site).unwrap();
    let (dep_root, _, _) = ceremony(&site, &online);
    let root_file = write_root(&site, &dep_root);
    let (_, _, project_snap, _) = project();
    let snap_file = site.base.join("snap.json");
    write_json(&snap_file, &project_snap);
    let mut keys_only = MirrorVouchArgs {
        deployment_root: root_file,
        keys: KeysBackendArgs {
            keys_config: Some(site.base.join("keys.json")),
            ..KeysBackendArgs::default()
        },
        deployment_key_dir: None,
        deployment_keys: Vec::new(),
        deployment_id: None,
        project_root_version: 1,
        project_snapshot: snap_file,
        valid_hours: None,
        out: site.base.join("vouch.json"),
        json: false,
    };
    let err = run_mirror_vouch(&keys_only).unwrap_err();
    assert!(err.to_string().contains("--data-dir"), "{err}");
    keys_only.keys = KeysBackendArgs {
        profile: ServerProfileArg::Ha,
        ..KeysBackendArgs::default()
    };
    let err = run_mirror_vouch(&keys_only).unwrap_err();
    assert!(
        err.to_string().contains("--object-store-dir or --data-dir"),
        "{err}"
    );
}

struct ScriptedLocalPort {
    inner: LocalRootKeys,
    wraps: AtomicUsize,
    unwraps: AtomicUsize,
    rotates: AtomicUsize,
    fail_next_wrap: AtomicBool,
    fail_next_unwrap: AtomicBool,
}

impl ScriptedLocalPort {
    fn open(path: PathBuf, max_versions: u32) -> Arc<Self> {
        let inner = LocalRootKeys::open(LocalRootSource::File(path), max_versions).unwrap();
        Arc::new(Self {
            inner,
            wraps: AtomicUsize::new(0),
            unwraps: AtomicUsize::new(0),
            rotates: AtomicUsize::new(0),
            fail_next_wrap: AtomicBool::new(false),
            fail_next_unwrap: AtomicBool::new(false),
        })
    }

    fn counts(&self) -> (usize, usize, usize) {
        (
            self.wraps.load(Ordering::SeqCst),
            self.unwraps.load(Ordering::SeqCst),
            self.rotates.load(Ordering::SeqCst),
        )
    }

    fn reset_counts(&self) {
        self.wraps.store(0, Ordering::SeqCst);
        self.unwraps.store(0, Ordering::SeqCst);
        self.rotates.store(0, Ordering::SeqCst);
    }
}

impl KeyPort for ScriptedLocalPort {
    fn backend(&self) -> KeyBackendKind {
        self.inner.backend()
    }

    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }

    fn root_wrap(
        &self,
        binding: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        self.wraps.fetch_add(1, Ordering::SeqCst);
        if self.fail_next_wrap.swap(false, Ordering::SeqCst) {
            return Err(KeyError::unavailable(
                "transient wrap fault",
                "Retry the operation.",
            ));
        }
        self.inner.root_wrap(binding, secret)
    }

    fn root_unwrap(
        &self,
        binding: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        if self.fail_next_unwrap.swap(false, Ordering::SeqCst) {
            return Err(KeyError::unavailable(
                "transient unwrap fault",
                "Retry the operation.",
            ));
        }
        self.inner.root_unwrap(binding, wrapped)
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        self.rotates.fetch_add(1, Ordering::SeqCst);
        self.inner.rotate_root()
    }
}

fn assert_no_local_root_or_lock(dir: &Path) {
    assert!(
        !dir.join(ROOT_KEY_FILE).exists(),
        "unexpected root.key in {}",
        dir.display()
    );
    assert!(
        !dir.join(ROOT_KEY_LOCK_FILE).exists(),
        "unexpected root.key.lock in {}",
        dir.display()
    );
}

fn assert_no_root_or_locks(dir: &Path) {
    assert_no_local_root_or_lock(dir);
    assert!(
        !dir.join(DEPLOYMENT_KEYS_LOCK_FILE).exists(),
        "unexpected deployment-keys.lock in {}",
        dir.display()
    );
}

#[test]
fn interrupted_rotate_root_recovers_via_rewrap_only_even_at_max_versions() {
    assert!(
        crate::Cli::try_parse_from([
            "grdr",
            "server",
            "keys",
            "rotate-root",
            "--rewrap-only",
            "--data-dir",
            "srv",
            "--json",
        ])
        .is_ok()
    );

    let budget_site = Site::embedded();
    let budget_port = ScriptedLocalPort::open(budget_site.identity().join(ROOT_KEY_FILE), 4);
    let budget_store = KeyStore::new(budget_site.identity(), budget_port.clone()).unwrap();
    budget_store.place(CEREMONY, Some(DEPLOYMENT)).unwrap();
    budget_port.reset_counts();
    let ok_rot = budget_store.rotate_root().unwrap();
    assert_eq!(ok_rot.root_version, Some(2));
    assert_eq!(budget_port.counts(), (1, 2, 1));
    budget_port.reset_counts();
    let ok_rewrap = budget_store.rewrap_current().unwrap();
    assert_eq!(ok_rewrap.root_version, None);
    assert!(ok_rewrap.deployment_keys_rewrapped);
    assert_eq!(budget_port.counts(), (1, 1, 0));

    let site = Site::embedded();
    let port = ScriptedLocalPort::open(site.identity().join(ROOT_KEY_FILE), 2);
    let store = KeyStore::new(site.identity(), port.clone()).unwrap();
    store.place(CEREMONY, Some(DEPLOYMENT)).unwrap();
    assert!(read_placed_set(&site).kek.ciphertext.starts_with("v1."));

    port.fail_next_wrap.store(true, Ordering::SeqCst);
    let err = match store.rotate_root() {
        Ok(outcome) => panic!("expected wrap fault after rotation, got {outcome:?}"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(msg.contains("--rewrap-only"), "{msg}");
    assert!(msg.contains("version 2"), "{msg}");
    assert!(read_placed_set(&site).kek.ciphertext.starts_with("v1."));

    let cap_err = store.rotate_root().unwrap_err();
    assert!(
        cap_err.to_string().contains("already has 2 versions"),
        "{cap_err}"
    );

    port.fail_next_unwrap.store(true, Ordering::SeqCst);
    port.reset_counts();
    assert!(store.rewrap_current().is_err());
    assert_eq!(port.counts(), (0, 1, 0));

    port.reset_counts();
    let recovered = store.rewrap_current().unwrap();
    assert_eq!(recovered.root_version, None);
    assert!(recovered.deployment_keys_rewrapped);
    assert_eq!(port.counts(), (1, 1, 0));
    assert!(read_placed_set(&site).kek.ciphertext.starts_with("v2."));
    assert_eq!(store.open_signers().unwrap().0, DEPLOYMENT);

    let empty_rewrap_site = Site::embedded();
    let empty_rewrap_port =
        ScriptedLocalPort::open(empty_rewrap_site.identity().join(ROOT_KEY_FILE), 2);
    let empty_rewrap_store =
        KeyStore::new(empty_rewrap_site.identity(), empty_rewrap_port.clone()).unwrap();
    assert!(empty_rewrap_store.rewrap_current().is_err());
    assert_eq!(empty_rewrap_port.counts(), (0, 0, 0));

    let mut set = read_placed_set(&site);
    set.deployment_id = "dep-other".into();
    write_placed_set(&site, &set);
    port.reset_counts();
    assert!(store.rewrap_current().is_err());
    assert_eq!(port.counts(), (0, 0, 0));

    let cli_site = Site::embedded();
    let v1_online = place(&cli_site).unwrap();
    let v1_keys = std::fs::read(cli_site.identity().join(DEPLOYMENT_KEYS_FILE)).unwrap();
    let (dep_root, _, _) = ceremony(&cli_site, &v1_online);
    let root_file = write_root(&cli_site, &dep_root);

    let rotated = rotate_root(&KeysRotateRootArgs {
        keys: cli_site.keys.clone(),
        rewrap_only: false,
        json: false,
    })
    .unwrap();
    assert_eq!(rotated.root_version, Some(2));
    write_private_key_bytes(
        &cli_site.identity().join(DEPLOYMENT_KEYS_FILE),
        &v1_keys,
        KeyFileScope::User,
        true,
    )
    .unwrap();
    assert!(read_placed_set(&cli_site).kek.ciphertext.starts_with("v1."));

    let rewrapped = rotate_root(&KeysRotateRootArgs {
        keys: cli_site.keys.clone(),
        rewrap_only: true,
        json: false,
    })
    .unwrap();
    assert_eq!(rewrapped.root_version, None);
    assert!(rewrapped.deployment_keys_rewrapped);
    assert!(read_placed_set(&cli_site).kek.ciphertext.starts_with("v2."));
    assert_freshness_current(&cli_site, &dep_root, &root_file);
}

fn assert_freshness_current(
    site: &Site,
    dep_root: &SignedMetadata<RootMetadata>,
    root_file: &Path,
) {
    let (project_root, project_ts, project_snap, project_targets) = project();
    let snap_file = site.base.join("snap-verify.json");
    write_json(&snap_file, &project_snap);
    let statement = vouch(site, root_file, &snap_file, Some(DEPLOYMENT)).unwrap();
    let device = UpdateTrust::new(project_root, Timestamp::now())
        .unwrap()
        .with_deployment_root(dep_root.clone(), Timestamp::now())
        .unwrap()
        .with_deployment_id(DEPLOYMENT)
        .unwrap();
    let eval = device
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
        eval.freshness,
        UpdateFreshness::Current,
        "{:?}",
        eval.reason
    );
}

#[test]
fn non_creating_paths_and_input_validation_leave_no_root_key_or_locks() {
    use crate::airgap::airgap_import::{
        CommonImportOptions, ImportOptions, ServerAirgapImportArgs, run_server_airgap_import,
    };
    use crate::airgap::airgap_s31_authority::{build_with_authority, create_authority};
    use crate::airgap::airgap_verify_flow::tests::{request, setup_packs};

    let bad_kind_site = Site::embedded();
    let err = run_keys_ceremony(&KeysCeremonyArgs {
        kind: Some(CeremonyKindCli::Project),
        out: Some(bad_kind_site.base.join("out.json")),
        ..args(&bad_kind_site, CeremonyPhase::Place)
    })
    .unwrap_err();
    assert!(err.to_string().contains("deployment"), "{err}");
    assert!(!bad_kind_site.identity().exists());

    let no_out_site = Site::embedded();
    assert!(run_keys_ceremony(&args(&no_out_site, CeremonyPhase::Place)).is_err());
    assert!(!no_out_site.identity().exists());

    let dir_out_site = Site::embedded();
    let dir_out = dir_out_site.base.join("out-dir");
    std::fs::create_dir_all(&dir_out).unwrap();
    assert!(
        run_keys_ceremony(&KeysCeremonyArgs {
            out: Some(dir_out),
            ..args(&dir_out_site, CeremonyPhase::Place)
        })
        .is_err()
    );
    assert!(!dir_out_site.identity().exists());

    let blank_ceremony_site = Site::embedded();
    assert!(place_as(&blank_ceremony_site, "   ", Some(DEPLOYMENT)).is_err());
    assert!(!blank_ceremony_site.identity().exists());

    let mismatch_site = Site::embedded();
    place(&mismatch_site).unwrap();
    std::fs::write(
        mismatch_site.identity().join(DEPLOYMENT_ID_FILE),
        "dep-other",
    )
    .unwrap();
    let failing_store = KeyStore::new(mismatch_site.identity(), Arc::new(FailingWrapPort)).unwrap();
    let err = failing_store.place(CEREMONY, Some(DEPLOYMENT)).unwrap_err();
    assert!(err.to_string().contains("dep-other"), "{err}");

    let transit_site = Site::transit();
    let transit_online = place(&transit_site).unwrap();
    let (dep_root, _, _) = ceremony(&transit_site, &transit_online);
    let root_file = write_root(&transit_site, &dep_root);
    let (_, _, snap, _) = project();
    let snap_file = transit_site.base.join("snap.json");
    write_json(&snap_file, &snap);
    let dir = transit_site.identity();
    assert_no_local_root_or_lock(&dir);
    assert!(dir.join(DEPLOYMENT_KEYS_LOCK_FILE).is_file());

    let omit_place = run_keys_ceremony(&KeysCeremonyArgs {
        ceremony_id: "retry-place".into(),
        deployment_id: Some(DEPLOYMENT.into()),
        out: Some(transit_site.base.join("retry-place.json")),
        ..args(&transit_site, CeremonyPhase::Place)
    })
    .unwrap_err();
    assert!(
        omit_place.to_string().contains("--keys-config"),
        "{omit_place}"
    );
    assert_no_local_root_or_lock(&dir);

    let omit_vouch = run_mirror_vouch(&MirrorVouchArgs {
        deployment_root: root_file.clone(),
        keys: transit_site.keys.clone(),
        deployment_key_dir: None,
        deployment_keys: Vec::new(),
        deployment_id: None,
        project_root_version: 1,
        project_snapshot: snap_file.clone(),
        valid_hours: None,
        out: transit_site.base.join("vouch.json"),
        json: false,
    })
    .unwrap_err();
    assert!(
        omit_vouch.to_string().contains("--keys-config"),
        "{omit_vouch}"
    );
    assert_no_local_root_or_lock(&dir);

    for rewrap_only in [false, true] {
        let omit_rot = rotate_root(&KeysRotateRootArgs {
            keys: transit_site.keys.clone(),
            rewrap_only,
            json: false,
        })
        .unwrap_err();
        assert!(omit_rot.to_string().contains("--keys-config"), "{omit_rot}");
        assert_no_local_root_or_lock(&dir);
    }

    let empty_existing_site = Site::embedded();
    std::fs::create_dir_all(empty_existing_site.identity()).unwrap();
    assert!(empty_existing_site.keys.open_for_signing().is_err());
    assert!(empty_existing_site.keys.open_for_rotate(false).is_err());
    assert_no_root_or_locks(&empty_existing_site.identity());

    let empty_site = Site::embedded();
    let err = run_mirror_vouch(&MirrorVouchArgs {
        deployment_root: root_file.clone(),
        keys: empty_site.keys.clone(),
        deployment_key_dir: None,
        deployment_keys: Vec::new(),
        deployment_id: None,
        project_root_version: 1,
        project_snapshot: snap_file,
        valid_hours: None,
        out: empty_site.base.join("vouch.json"),
        json: false,
    })
    .unwrap_err();
    assert!(err.to_string().contains("holds no online keys"), "{err}");
    assert!(!empty_site.identity().exists());

    for rewrap_only in [false, true] {
        let rot_empty = rotate_root(&KeysRotateRootArgs {
            keys: empty_site.keys.clone(),
            rewrap_only,
            json: false,
        })
        .unwrap_err();
        assert!(
            rot_empty.to_string().contains("does not exist")
                || rot_empty.to_string().contains("holds no online keys"),
            "{rot_empty}"
        );
        assert!(!empty_site.identity().exists());
    }

    let packs = setup_packs(&empty_site.base);
    let authority = create_authority(&empty_site.base.join("authority"), "ceremony-empty").unwrap();
    let tar = empty_site.base.join("bundle.tar");
    let summary = build_with_authority(&request(&packs, &tar, "1.0.0"), &authority).unwrap();
    let import_err = run_server_airgap_import(&ServerAirgapImportArgs {
        bundle: tar,
        options: ImportOptions {
            common: CommonImportOptions {
                root: Some(authority.root_path.clone()),
                expected_fingerprint: Some(authority.fingerprint.clone()),
                state_dir: empty_site.base.join("state"),
                blob_store_dir: empty_site.base.join("blobs"),
                mirror_dir: None,
                org_id: "site-org".into(),
                registry_out: None,
                installed_base_sha256: None,
                print_root: false,
                accept_terms: Some(summary.manifest_sha256),
                operator_id: "op".into(),
                yanks_file: None,
                deployment_root: Some(root_file),
                resume_session: None,
                pause_after_blobs: None,
                json: false,
            },
            keys: empty_site.keys.clone(),
            deployment_key_dir: None,
            deployment_keys: Vec::new(),
            valid_hours: None,
        },
    })
    .unwrap_err();
    assert!(
        import_err.to_string().contains("holds no online keys"),
        "{import_err}"
    );
    assert!(!empty_site.identity().exists());
}

#[test]
fn concurrent_open_signers_and_fleet_signer_run_in_parallel_with_rotate_root() {
    let site = Site::embedded();
    let online = place(&site).unwrap();
    let (dep_root, _, _) = ceremony(&site, &online);
    let root_file = write_root(&site, &dep_root);

    let barrier = Barrier::new(4);
    std::thread::scope(|s| {
        s.spawn(|| {
            barrier.wait();
            for _ in 0..6 {
                let outcome = site
                    .keys
                    .open_for_rotate(false)
                    .unwrap()
                    .rotate_root()
                    .unwrap();
                assert!(outcome.deployment_keys_rewrapped);
            }
        });
        for _ in 0..3 {
            s.spawn(|| {
                barrier.wait();
                for _ in 0..16 {
                    let store = site.keys.open_for_signing().unwrap();
                    let (dep, _) = store.open_signers().unwrap();
                    assert_eq!(dep, DEPLOYMENT);
                    let (fleet_dep, _) = store.fleet_signer().unwrap();
                    assert_eq!(fleet_dep, DEPLOYMENT);
                }
            });
        }
    });

    assert_freshness_current(&site, &dep_root, &root_file);
}

#[test]
fn post_migration_directory_without_lock_files_locks_before_reading() {
    use crate::airgap::server_keys::{keys_limits, load_key_set_if_present};

    let site = Site::embedded();
    let online = place(&site).unwrap();
    let (dep_root, _, _) = ceremony(&site, &online);
    let root_file = write_root(&site, &dep_root);
    let dir = site.identity();
    let limits = keys_limits().unwrap();

    let remove_locks = || {
        let _ = std::fs::remove_file(dir.join(DEPLOYMENT_KEYS_LOCK_FILE));
        let _ = std::fs::remove_file(dir.join(ROOT_KEY_LOCK_FILE));
        assert!(!dir.join(DEPLOYMENT_KEYS_LOCK_FILE).exists());
        assert!(!dir.join(ROOT_KEY_LOCK_FILE).exists());
    };

    remove_locks();
    let loaded = load_key_set_if_present(&dir, &limits).unwrap().unwrap();
    assert_eq!(loaded.deployment_id, DEPLOYMENT);
    assert!(dir.join(DEPLOYMENT_KEYS_LOCK_FILE).is_file());

    remove_locks();
    let store = site
        .keys
        .open_for_place("dep-ceremony-post-migrate", Some(DEPLOYMENT))
        .unwrap();
    assert!(dir.join(DEPLOYMENT_KEYS_LOCK_FILE).is_file());
    assert!(dir.join(ROOT_KEY_LOCK_FILE).is_file());
    let placed = store
        .place("dep-ceremony-post-migrate", Some(DEPLOYMENT))
        .unwrap();
    assert_eq!(placed.deployment_id, DEPLOYMENT);

    remove_locks();
    let site_ref = &site;
    let barrier = Barrier::new(4);
    let barrier_ref = &barrier;
    std::thread::scope(|s| {
        s.spawn(move || {
            barrier_ref.wait();
            for _ in 0..8 {
                let outcome = site_ref
                    .keys
                    .open_for_rotate(false)
                    .unwrap()
                    .rotate_root()
                    .unwrap();
                assert!(outcome.deployment_keys_rewrapped);
            }
        });
        for idx in 0..3 {
            s.spawn(move || {
                barrier_ref.wait();
                for iter in 0..16 {
                    if (idx + iter) % 2 == 0 {
                        let store = site_ref.keys.open_for_signing().unwrap();
                        let (dep, _) = store.fleet_signer().unwrap();
                        assert_eq!(dep, DEPLOYMENT);
                    } else {
                        let store = site_ref
                            .keys
                            .open_for_place("dep-ceremony-reexport", Some(DEPLOYMENT))
                            .unwrap();
                        let placed = store
                            .place("dep-ceremony-reexport", Some(DEPLOYMENT))
                            .unwrap();
                        assert_eq!(placed.deployment_id, DEPLOYMENT);
                    }
                }
            });
        }
    });

    assert!(dir.join(DEPLOYMENT_KEYS_LOCK_FILE).is_file());
    assert!(dir.join(ROOT_KEY_LOCK_FILE).is_file());
    assert_freshness_current(&site, &dep_root, &root_file);
}

fn parse_ceremony_cli(argv: &[&str]) -> KeysCeremonyArgs {
    let cli = crate::Cli::try_parse_from(argv).expect("valid ceremony CLI args");
    let crate::Command::Server { action } = cli.command else {
        panic!("expected `server` command");
    };
    let crate::server_cmd::ServerCommand::Site(site_cmd) = action else {
        panic!("expected site server command");
    };
    let crate::airgap::airgap_site_cmd::SiteServerCommand::Keys { action: keys_cmd } = *site_cmd
    else {
        panic!("expected `server keys` command");
    };
    let crate::airgap::airgap_site_cmd::KeysCommand::Init(init) = keys_cmd else {
        panic!("expected `server keys init` command");
    };
    init.ceremony_args
}

#[test]
fn deployment_ceremony_defaults_to_threshold_one_when_omitted() {
    let site = Site::embedded();
    let online = place(&site).unwrap();

    let mut contributions = Vec::new();
    for (role, env) in CUSTODIANS {
        let out = site.base.join(format!("{role}.default.json"));
        let contribute_args = parse_ceremony_cli(&[
            "grdr",
            "server",
            "keys",
            "init",
            "--ceremony",
            "--phase",
            "contribute",
            "--kind",
            "deployment",
            "--ceremony-id",
            CEREMONY,
            "--role",
            role,
            "--environment",
            env,
            "--key-dir",
            site.base.join(format!("keys-{role}")).to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]);
        run_keys_ceremony(&contribute_args).unwrap();
        contributions.push(out);
    }

    let draft_path = site.base.join("default-threshold.draft.json");
    let draft_args = parse_ceremony_cli(&[
        "grdr",
        "server",
        "keys",
        "init",
        "--ceremony",
        "--phase",
        "draft",
        "--kind",
        "deployment",
        "--ceremony-id",
        CEREMONY,
        "--contribution",
        contributions[0].to_str().unwrap(),
        "--contribution",
        contributions[1].to_str().unwrap(),
        "--online-keys",
        online.to_str().unwrap(),
        "--out",
        draft_path.to_str().unwrap(),
    ]);
    assert_eq!(draft_args.threshold, 1);
    run_keys_ceremony(&draft_args).unwrap();

    let (role, env) = CUSTODIANS[0];
    let sig_path = site.base.join("custodian-1.default.sig.json");
    let sign_cli_args = parse_ceremony_cli(&[
        "grdr",
        "server",
        "keys",
        "init",
        "--ceremony",
        "--phase",
        "sign",
        "--kind",
        "deployment",
        "--ceremony-id",
        CEREMONY,
        "--role",
        role,
        "--environment",
        env,
        "--key-dir",
        site.base.join(format!("keys-{role}")).to_str().unwrap(),
        "--draft",
        draft_path.to_str().unwrap(),
        "--online-keys",
        online.to_str().unwrap(),
        "--out",
        sig_path.to_str().unwrap(),
    ]);
    assert_eq!(sign_cli_args.threshold, 1);
    run_keys_ceremony(&sign_cli_args).unwrap();

    let out_dir = site.base.join("default-out");
    let combine_args = parse_ceremony_cli(&[
        "grdr",
        "server",
        "keys",
        "init",
        "--ceremony",
        "--phase",
        "combine",
        "--draft",
        draft_path.to_str().unwrap(),
        "--signature",
        sig_path.to_str().unwrap(),
        "--out-dir",
        out_dir.to_str().unwrap(),
    ]);
    run_keys_ceremony(&combine_args).unwrap();

    let raw = std::fs::read(out_dir.join("1.root.json")).unwrap();
    let root: SignedMetadata<RootMetadata> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(root.signed.roles[&TufRole::Root].threshold, 1);
}
