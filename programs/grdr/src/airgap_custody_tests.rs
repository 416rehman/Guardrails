// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Root custodians whose threshold keys are held through a Keys back end: the ceremony and
//! manifest signing use them, and the transcript names how each key is held.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use grdr_crypto::{KeyFileScope, write_private_key_bytes};
use grdr_keys::OpenBaoTransit;
use grdr_keys::testkit::TransitServer;
use grdr_ports::{KeyBackendKind, KeyError, KeyPort, RootBinding, SecretBytes, WrappedRootSecret};
use grdr_update::{
    AirgapBundleManifest, CeremonyContribution, CeremonyTranscript, DsseEnvelope, KeyCustody,
    TargetsMetadata, canonical_sha256,
};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_online::{airgap_targets, sign_targets_file};
use crate::airgap::airgap_bundle_sign::sign_manifest_file;
use crate::airgap::airgap_ceremony::{
    CeremonyKindCli, CeremonyPhase, KeysCeremonyArgs, run_contribute, run_keys_ceremony, run_sign,
};
use crate::airgap::airgap_custody::{KeyHolder, RootAccess};

const CEREMONY: &str = "custody-1";

struct Site(PathBuf);

impl Site {
    fn new() -> Self {
        let base =
            std::env::temp_dir().join(format!("grdr-custody-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&base).unwrap();
        Self(base)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn transit_port() -> Arc<dyn KeyPort> {
    let port =
        OpenBaoTransit::new(TransitServer::new().unwrap(), None, "transit", "grdr-root").unwrap();
    port.verify().unwrap();
    Arc::new(port)
}

fn transit_holder() -> KeyHolder {
    KeyHolder::Keys {
        port: transit_port(),
        local_root_key: None,
    }
}

struct RacingKeyPort {
    inner: Arc<dyn KeyPort>,
    plant: Mutex<Option<(PathBuf, Vec<u8>)>>,
}

impl KeyPort for RacingKeyPort {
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
        let wrapped = self.inner.root_wrap(binding, secret)?;
        if let Some((target, bytes)) = self.plant.lock().unwrap().take() {
            write_private_key_bytes(&target, &bytes, KeyFileScope::User, false).unwrap();
        }
        Ok(wrapped)
    }

    fn root_unwrap(
        &self,
        binding: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        self.inner.root_unwrap(binding, wrapped)
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        self.inner.rotate_root()
    }
}

fn args(phase: CeremonyPhase) -> KeysCeremonyArgs {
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
        keys: Default::default(),
        threshold: 1,
        expires_days: Some(90),
        env_keys: Vec::new(),
        contribution_digests: Vec::new(),
        out: None,
        out_dir: None,
        json: false,
    }
}

fn contribute_args(site: &Site, role: &str, env: &str) -> KeysCeremonyArgs {
    KeysCeremonyArgs {
        role: Some(role.into()),
        environment: Some(env.into()),
        key_dir: Some(site.path(&format!("keys/{role}"))),
        out: Some(site.path(&format!("{role}.json"))),
        ..args(CeremonyPhase::Contribute)
    }
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn draft(site: &Site, roles: &[&str]) -> PathBuf {
    let out = site.path("root.draft.json");
    run_keys_ceremony(&KeysCeremonyArgs {
        contributions: roles
            .iter()
            .map(|r| site.path(&format!("{r}.json")))
            .collect(),
        out: Some(out.clone()),
        ..args(CeremonyPhase::Draft)
    })
    .unwrap();
    out
}

fn sign_args(site: &Site, role: &str, env: &str, draft: &Path) -> KeysCeremonyArgs {
    KeysCeremonyArgs {
        role: Some(role.into()),
        environment: Some(env.into()),
        key_dir: Some(site.path(&format!("keys/{role}"))),
        draft: Some(draft.to_path_buf()),
        out: Some(site.path(&format!("{role}.sig.json"))),
        ..args(CeremonyPhase::Sign)
    }
}

#[test]
fn a_custodian_holding_its_key_through_a_keys_back_end_contributes_signs_and_is_named_in_the_transcript()
 {
    let site = Site::new();
    let held = transit_holder();

    run_contribute(
        &contribute_args(&site, "custodian-1", "vault-a"),
        &KeyHolder::File,
    )
    .unwrap();
    let outcome = run_contribute(&contribute_args(&site, "custodian-2", "vault-b"), &held).unwrap();
    assert!(outcome.key_id.is_some());
    assert_eq!(
        outcome.custody,
        Some(KeyCustody::Keys(KeyBackendKind::OpenbaoTransit))
    );

    let held_dir = site.path("keys/custodian-2");
    assert!(held_dir.join("custodian-2.custody.json").is_file());
    assert!(!held_dir.join("custodian-2.key").exists());
    let record = fs::read_to_string(held_dir.join("custodian-2.custody.json")).unwrap();
    assert!(!record.contains("seed_b64"));

    let held_contribution: CeremonyContribution = read(&site.path("custodian-2.json"));
    assert_eq!(
        held_contribution.custody,
        KeyCustody::Keys(KeyBackendKind::OpenbaoTransit)
    );
    let file_contribution: CeremonyContribution = read(&site.path("custodian-1.json"));
    assert_eq!(file_contribution.custody, KeyCustody::File);

    let draft = draft(&site, &["custodian-1", "custodian-2"]);
    let sign = sign_args(&site, "custodian-2", "vault-b", &draft);
    let signed = run_sign(&sign, &held).unwrap();
    assert_eq!(
        signed.key_id.as_deref(),
        Some(held_contribution.key_id.as_str())
    );

    run_keys_ceremony(&KeysCeremonyArgs {
        draft: Some(draft),
        signatures: vec![site.path("custodian-2.sig.json")],
        out_dir: Some(site.path("root")),
        ..args(CeremonyPhase::Combine)
    })
    .unwrap();

    let transcript: CeremonyTranscript = read(&site.path("root/ceremony-transcript.json"));
    assert_eq!(
        transcript.signature_key_ids,
        std::slice::from_ref(&held_contribution.key_id)
    );
    let custody_of = |role: &str| {
        transcript
            .participants
            .iter()
            .find(|p| p.role == role)
            .map(|p| p.custody)
    };
    assert_eq!(custody_of("custodian-1"), Some(KeyCustody::File));
    assert_eq!(
        custody_of("custodian-2"),
        Some(KeyCustody::Keys(KeyBackendKind::OpenbaoTransit))
    );
}

#[test]
fn file_keys_in_one_directory_are_still_refused_with_the_custody_code() {
    let site = Site::new();
    let shared = site.path("shared");
    for (role, env) in [("custodian-1", "vault-a"), ("custodian-2", "vault-b")] {
        let mut contribute = contribute_args(&site, role, env);
        contribute.key_dir = Some(shared.clone());
        let result = run_contribute(&contribute, &KeyHolder::File);
        if role == "custodian-2" {
            assert!(
                matches!(&result, Err(AirgapCliError::InvalidInput(m)) if m.starts_with("GRDR-AIRGAP-0003")),
                "{result:?}"
            );
        } else {
            result.unwrap();
        }
    }
    assert!(!shared.join("custodian-2.key").exists());
}

#[test]
fn held_keys_do_not_need_a_directory_of_their_own() {
    let site = Site::new();
    let held = transit_holder();
    let shared = site.path("shared");
    for (role, env) in [("custodian-1", "vault-a"), ("custodian-2", "vault-b")] {
        let mut contribute = contribute_args(&site, role, env);
        contribute.key_dir = Some(shared.clone());
        run_contribute(&contribute, &held).unwrap();
    }
    assert!(shared.join("custodian-1.custody.json").is_file());
    assert!(shared.join("custodian-2.custody.json").is_file());
}

#[test]
fn a_custody_file_does_not_open_under_another_root_key() {
    let site = Site::new();
    run_contribute(
        &contribute_args(&site, "custodian-1", "vault-a"),
        &transit_holder(),
    )
    .unwrap();
    let draft = draft(&site, &["custodian-1"]);
    let other = transit_holder();
    let sign = sign_args(&site, "custodian-1", "vault-a", &draft);
    let refused = run_sign(&sign, &other).unwrap_err();
    assert!(matches!(refused, AirgapCliError::Keys(_)), "{refused:?}");
    assert!(!site.path("custodian-1.sig.json").exists());
}

#[test]
fn a_custody_file_signed_for_as_a_key_file_is_refused() {
    let site = Site::new();
    let held = transit_holder();
    run_contribute(&contribute_args(&site, "custodian-1", "vault-a"), &held).unwrap();
    let draft = draft(&site, &["custodian-1"]);
    let sign = sign_args(&site, "custodian-1", "vault-a", &draft);
    let refused = run_sign(&sign, &KeyHolder::File).unwrap_err();
    assert!(
        matches!(&refused, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003")),
        "{refused:?}"
    );
}

#[test]
fn a_custody_file_moved_to_another_role_is_refused() {
    let site = Site::new();
    let held = transit_holder();
    run_contribute(&contribute_args(&site, "custodian-1", "vault-a"), &held).unwrap();
    let dir = site.path("keys/custodian-1");
    let copied = fs::read(dir.join("custodian-1.custody.json")).unwrap();
    write_private_key_bytes(
        &dir.join("custodian-2.custody.json"),
        &copied,
        KeyFileScope::User,
        false,
    )
    .unwrap();
    let mut contribute = contribute_args(&site, "custodian-2", "vault-b");
    contribute.key_dir = Some(dir);
    let refused = run_contribute(&contribute, &held).unwrap_err();
    assert!(
        matches!(&refused, AirgapCliError::InvalidInput(m) if m.contains("not `custodian-2`")),
        "{refused:?}"
    );
}

fn write_config(site: &Site, value: &serde_json::Value) -> PathBuf {
    let path = site.path("keys-config.json");
    fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
    path
}

#[test]
fn keys_config_selects_the_keys_back_end_for_contribute_and_sign() {
    let site = Site::new();
    fs::create_dir_all(site.path("root")).unwrap();
    let config = write_config(
        &site,
        &serde_json::json!({"backend": "local", "key_file": site.path("root/custody-root.key")}),
    );
    let mut contribute = contribute_args(&site, "custodian-1", "vault-a");
    contribute.keys.keys_config = Some(config.clone());
    run_keys_ceremony(&contribute).unwrap();
    let held_contribution: CeremonyContribution = read(&site.path("custodian-1.json"));
    assert_eq!(
        held_contribution.custody,
        KeyCustody::Keys(KeyBackendKind::Local)
    );

    let draft = draft(&site, &["custodian-1"]);
    let mut sign = sign_args(&site, "custodian-1", "vault-a", &draft);
    sign.keys.keys_config = Some(config);
    run_keys_ceremony(&sign).unwrap();
    assert!(site.path("custodian-1.sig.json").is_file());
}

#[test]
fn keys_config_that_cannot_hold_a_key_is_refused() {
    let site = Site::new();
    for (value, needle) in [
        (serde_json::json!({"backend": "local"}), "without a root"),
        (
            serde_json::json!({"backend": "local", "key_fiel": "x"}),
            "not a Keys back end setting",
        ),
    ] {
        let config = write_config(&site, &value);
        let refused = KeyHolder::open(Some(&config), RootAccess::CreateIfMissing)
            .err()
            .unwrap();
        assert!(refused.to_string().contains(needle), "{refused}");
    }
    let missing = KeyHolder::open(Some(&site.path("none.json")), RootAccess::ExistingOnly);
    assert!(missing.is_err());
}

fn staged_manifest(site: &Site) -> (PathBuf, String) {
    let manifest = AirgapBundleManifest {
        bundle_id: "stable".into(),
        bundle_version: "1.0.0".into(),
        created_at: Timestamp::from_second(1_800_000_000).unwrap(),
        entries: Vec::new(),
        halted_releases: Vec::new(),
    };
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let path = site.path("bundle.manifest.json");
    fs::write(&path, &bytes).unwrap();
    (path, canonical_sha256(&bytes))
}

#[test]
fn sign_manifest_and_sign_targets_sign_with_a_held_key() {
    let site = Site::new();
    let held = transit_holder();
    let dir = site.path("keys/binaries");
    let key = held
        .load_or_create(&dir, "release-signer-binaries")
        .unwrap();
    let key_path = held.key_path(&dir, "release-signer-binaries");
    let (manifest, sha256) = staged_manifest(&site);

    let manifest_sig = site.path("manifest.sig.json");
    let key_id =
        sign_manifest_file(&manifest, &sha256, &key_path, &held, &manifest_sig, &|_| {}).unwrap();
    assert_eq!(key_id, key.keypair.key_id());
    let envelope: DsseEnvelope = read(&manifest_sig);
    assert_eq!(envelope.signatures.len(), 1);
    assert_eq!(envelope.signatures[0].keyid, key_id);

    let manifest_bytes = fs::read(&manifest).unwrap();
    let targets = airgap_targets(
        "1.0.0",
        1,
        &manifest_bytes,
        Timestamp::from_second(1_900_000_000).unwrap(),
    )
    .unwrap();
    let targets_path = site.path("bundle.targets.json");
    fs::write(&targets_path, serde_json::to_vec(&targets).unwrap()).unwrap();
    let targets_sig = site.path("targets.sig.json");
    let targets_key_id = sign_targets_file(
        &targets_path,
        &manifest,
        &sha256,
        &key_path,
        &held,
        &targets_sig,
    )
    .unwrap();
    assert_eq!(targets_key_id, key_id);
    let signed: grdr_update::SignedMetadata<TargetsMetadata> = read(&targets_sig);
    assert_eq!(signed.signatures[0].keyid, key_id);

    let as_file = sign_manifest_file(
        &manifest,
        &sha256,
        &key_path,
        &KeyHolder::File,
        &site.path("as-file.sig.json"),
        &|_| {},
    );
    assert!(as_file.is_err(), "a custody file is not a key file");
}

#[test]
fn local_root_key_overlapping_custody_directory_is_refused() {
    let site = Site::new();
    let root_dir = site.path("root");
    fs::create_dir_all(&root_dir).unwrap();
    let root_key = root_dir.join("custody-root.key");
    let config = write_config(
        &site,
        &serde_json::json!({
            "backend": "local",
            "key_file": root_dir.join(".").join("custody-root.key"),
        }),
    );
    let holder = KeyHolder::open(Some(&config), RootAccess::CreateIfMissing).unwrap();
    assert!(root_key.is_file());

    for bad_dir in [root_dir.clone(), site.0.clone(), root_dir.join("nested")] {
        let direct_create = holder
            .load_or_create(&bad_dir, "custodian-1")
            .err()
            .unwrap();
        assert!(
            matches!(&direct_create, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003")),
            "{direct_create:?}"
        );
        let direct_load = holder
            .load_existing(
                &holder.key_path(&bad_dir, "custodian-1"),
                Some("custodian-1"),
            )
            .err()
            .unwrap();
        assert!(
            matches!(&direct_load, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003")),
            "{direct_load:?}"
        );
        let mut contribute = contribute_args(&site, "custodian-1", "vault-a");
        contribute.key_dir = Some(bad_dir.clone());
        let err = run_contribute(&contribute, &holder).err().unwrap();
        assert!(
            matches!(&err, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003")),
            "expected GRDR-AIRGAP-0003 for {}: {err:?}",
            bad_dir.display()
        );
        assert!(!bad_dir.join("custodian-1.custody.json").exists());
    }

    #[cfg(unix)]
    {
        let alias = site.path("root-alias");
        std::os::unix::fs::symlink(&root_dir, &alias).unwrap();
        let err = holder
            .refuse_shared_directory(&holder.key_path(&alias, "custodian-1"))
            .unwrap_err();
        assert!(
            matches!(&err, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003")),
            "{err:?}"
        );
    }

    let sibling = site.path("root2");
    let mut allowed = contribute_args(&site, "custodian-1", "vault-a");
    allowed.key_dir = Some(sibling.clone());
    run_contribute(&allowed, &holder).unwrap();
    assert!(sibling.join("custodian-1.custody.json").is_file());
}

#[test]
fn run_sign_and_env_keys_refuse_custody_file_with_wrong_role() {
    let site = Site::new();
    let held = transit_holder();
    run_contribute(&contribute_args(&site, "custodian-1", "vault-a"), &held).unwrap();
    run_contribute(&contribute_args(&site, "custodian-2", "vault-a"), &held).unwrap();
    let draft = draft(&site, &["custodian-1", "custodian-2"]);

    let swapped_dir = site.path("swapped");
    fs::create_dir_all(&swapped_dir).unwrap();
    let swapped = swapped_dir.join("custodian-2.custody.json");
    let copied = fs::read(site.path("keys/custodian-1/custodian-1.custody.json")).unwrap();
    write_private_key_bytes(&swapped, &copied, KeyFileScope::User, false).unwrap();

    let direct_err = held
        .load_existing(&swapped, Some("custodian-2"))
        .err()
        .unwrap();
    assert!(
        matches!(&direct_err, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003") && m.contains("custodian-1") && m.contains("custodian-2")),
        "{direct_err:?}"
    );

    let mut wrong_signer = sign_args(&site, "custodian-2", "vault-a", &draft);
    wrong_signer.key_dir = Some(swapped_dir);
    let sign_err = run_sign(&wrong_signer, &held).unwrap_err();
    assert!(
        matches!(&sign_err, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003") && m.contains("custodian-1") && m.contains("custodian-2")),
        "{sign_err:?}"
    );

    let mut wrong_env = sign_args(&site, "custodian-1", "vault-a", &draft);
    wrong_env.env_keys = vec![format!("custodian-2={}", swapped.display())];
    let env_err = run_sign(&wrong_env, &held).unwrap_err();
    assert!(
        matches!(&env_err, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003") && m.contains("custodian-1") && m.contains("custodian-2")),
        "{env_err:?}"
    );
}

#[test]
fn load_or_create_does_not_clobber_raced_custody_file() {
    let site = Site::new();
    let inner = transit_port();
    let winner_holder = KeyHolder::Keys {
        port: Arc::clone(&inner),
        local_root_key: None,
    };

    let winner_dir = site.path("winner");
    let winner_key = winner_holder
        .load_or_create(&winner_dir, "custodian-1")
        .unwrap();
    let winner_path = winner_holder.key_path(&winner_dir, "custodian-1");
    let winner_bytes = fs::read(&winner_path).unwrap();

    let race_dir = site.path("race-same-role");
    let race_path = race_dir.join("custodian-1.custody.json");
    let racing_same = KeyHolder::Keys {
        port: Arc::new(RacingKeyPort {
            inner: Arc::clone(&inner),
            plant: Mutex::new(Some((race_path.clone(), winner_bytes.clone()))),
        }),
        local_root_key: None,
    };
    let loaded = racing_same
        .load_or_create(&race_dir, "custodian-1")
        .unwrap();
    assert_eq!(loaded.keypair.key_id(), winner_key.keypair.key_id());
    assert_eq!(fs::read(&race_path).unwrap(), winner_bytes);

    let wrong_role_dir = site.path("race-wrong-role");
    let wrong_role_path = wrong_role_dir.join("custodian-2.custody.json");
    let racing_wrong = KeyHolder::Keys {
        port: Arc::new(RacingKeyPort {
            inner,
            plant: Mutex::new(Some((wrong_role_path.clone(), winner_bytes.clone()))),
        }),
        local_root_key: None,
    };
    let err = racing_wrong
        .load_or_create(&wrong_role_dir, "custodian-2")
        .err()
        .unwrap();
    assert!(
        matches!(&err, AirgapCliError::InvalidInput(m) if m.starts_with("GRDR-AIRGAP-0003") && m.contains("custodian-1") && m.contains("custodian-2")),
        "{err:?}"
    );
    assert_eq!(fs::read(&wrong_role_path).unwrap(), winner_bytes);
}
