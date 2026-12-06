// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! End to end: the server places its online keys in the Keys back end, two custodians certify
//! them in a deployment root, and a device verifies a policy bundle and a freshness statement
//! signed with them, for each back end and each server storage profile.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_keys::OpenBaoTransit;
use grdr_keys::testkit::TransitServer;
use grdr_model::TrustedKeyInfo;
use grdr_ports::KeyPort;
use grdr_server_config::identity::{adopt_or_create_deployment_id, new_deployment_id};
use grdr_server_config::state_layout::{
    DEPLOYMENT_ID_FILE, DEPLOYMENT_KEYS_FILE, ROOT_KEY_FILE, embedded_entry_for,
    resolve_cluster_dirs,
};
use grdr_update::{
    FreshnessStatement, OnlineKeyContribution, PackKind, RootKeyRole, RootMetadata, SignedMetadata,
    SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetArtifact, TargetDescriptor,
    TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, UpdateFreshness, UpdateTrust,
    canonical_sha256, sign_dsse_envelope, sign_metadata,
};
use jiff::Timestamp;

use crate::airgap::airgap_ceremony::{
    CeremonyKindCli, CeremonyOutcome, CeremonyPhase, KeysCeremonyArgs, MirrorVouchArgs,
    run_keys_ceremony, run_mirror_vouch, run_mirror_vouch_with, run_place,
};
use crate::airgap::server_keys::{KeyStore, KeysBackendArgs, ServerProfileArg};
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
    let outcome = run_place(
        &KeysCeremonyArgs {
            ceremony_id: ceremony_id.into(),
            deployment_id: deployment_id.map(Into::into),
            out: Some(out.clone()),
            ..args(site, CeremonyPhase::Place)
        },
        &site.store(),
    )?;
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
    assert!(rotated.root_version >= 2);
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
        ImportOptions, ServerAirgapImportArgs, run_server_airgap_import,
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
                keys: site.keys.clone(),
                deployment_key_dir: None,
                deployment_keys,
                valid_hours: None,
                resume_session: None,
                pause_after_blobs: None,
                json: false,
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
