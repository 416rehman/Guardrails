// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Root custodians whose threshold keys are held through a Keys back end: the ceremony and
//! manifest signing use them, and the transcript names how each key is held.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_keys::OpenBaoTransit;
use grdr_keys::testkit::TransitServer;
use grdr_ports::KeyBackendKind;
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

fn transit_holder() -> KeyHolder {
    let port =
        OpenBaoTransit::new(TransitServer::new().unwrap(), None, "transit", "grdr-root").unwrap();
    port.verify().unwrap();
    KeyHolder::Keys(Arc::new(port))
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
    fs::copy(
        dir.join("custodian-1.custody.json"),
        dir.join("custodian-2.custody.json"),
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
