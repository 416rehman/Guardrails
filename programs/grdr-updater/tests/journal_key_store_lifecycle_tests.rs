// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Journal key custody end to end with a P-256 store, as every real backend signs, and uninstall.

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_model::InstallProfile;
use grdr_model::api::TrustedKeyInfo;
use grdr_os_keystore::device_keystore::KeyCustodyTier;
use grdr_update::{RootKeyRole, RootMetadata, SignedMetadata, TufRole, TufRootKind, sign_metadata};
use grdr_updater::cohort_fips::commit_agent_config_generation;
use grdr_updater::error::UpdaterError;
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyRemoval, JournalKeyStore, JournalKeyStoreProbe,
    load_journal_signer, remove_journal_key, resolve_journal_key_location,
};
use grdr_updater::worker::{UpdaterWorkerConfig, UpdaterWorkerState};
use support::memory_store::{Curve, MemoryStore, Op, broken, not_answering};

const SLOT_JOURNAL: &str = "slots.journal.json";
const TUF_JOURNAL: &str = "tuf-state.journal.json";
const AGENT_JOURNAL: &str = "agent-config.journal.json";

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn make_dir(label: &str) -> std::io::Result<PathBuf> {
    let base = std::env::var_os(if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    })
    .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "grdr-updater-journal-life-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).map(|()| dir)
}

fn ready(store: &Arc<MemoryStore>) -> JournalKeyStoreProbe {
    JournalKeyStoreProbe::Ready(JournalKeyStore::new(Arc::<MemoryStore>::clone(store)))
}

fn config(
    store: &Arc<MemoryStore>,
    project_root: Option<SignedMetadata<RootMetadata>>,
) -> UpdaterWorkerConfig {
    UpdaterWorkerConfig {
        journal_key_store: ready(store),
        project_root,
        ..UpdaterWorkerConfig::default()
    }
}

fn open(root: &Path, config: UpdaterWorkerConfig) -> Result<UpdaterWorkerState, UpdaterError> {
    UpdaterWorkerState::open_with_config(
        root.to_path_buf(),
        config,
        &grdr_os_clock::SystemClock::new(),
    )
}

/// A one-day project root signed by a fresh key, so the worker pins it and writes a TUF journal.
fn project_root() -> TestResult<SignedMetadata<RootMetadata>> {
    let signer = SigningKeypair::generate()?;
    let key_id = signer.key_id().to_string();
    let keys = BTreeMap::from([(
        key_id.clone(),
        TrustedKeyInfo {
            key_id: key_id.clone(),
            public_key_b64: signer.public_key_b64(),
            purposes: Vec::new(),
        },
    )]);
    let roles = [
        TufRole::Root,
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
        TufRole::Binaries,
    ]
    .into_iter()
    .map(|role| {
        (
            role,
            RootKeyRole {
                key_ids: vec![key_id.clone()],
                threshold: 1,
            },
        )
    })
    .collect();
    let expires = jiff::Timestamp::now().checked_add(jiff::Span::new().seconds(86_400))?;
    Ok(sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires,
            keys,
            roles,
            consistent_snapshot: None,
        },
        &[&signer],
    )?)
}

#[test]
fn a_p256_store_key_seals_and_verifies_every_journal() {
    let root = make_dir("p256").unwrap();
    let store = Arc::new(MemoryStore::with_curve(Curve::P256));
    let worker = open(&root, config(&store, Some(project_root().unwrap()))).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    let signer = load_journal_signer(
        InstallProfile::User,
        &root,
        JournalKeyCreation::ExistingOnly,
        &ready(&store),
    )
    .unwrap();
    commit_agent_config_generation(&root, &signer, 1, b"{}").unwrap();
    for journal in [SLOT_JOURNAL, TUF_JOURNAL, AGENT_JOURNAL] {
        assert!(root.join(journal).exists(), "{journal} was written");
    }

    let reopened = open(&root, config(&store, None)).unwrap();
    assert_eq!(reopened.security_floor(), 1);
    drop(reopened);
    commit_agent_config_generation(&root, &signer, 2, b"{\"g\":2}").unwrap();

    store.replace_keys().unwrap();
    assert_eq!(
        open(&root, config(&store, None)).err().map(|e| e.code()),
        Some("GRDR-UPDATER-0015"),
        "journals from the old P-256 key no longer verify"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstall_removes_the_store_item_and_the_state_it_sealed() {
    let root = make_dir("uninstall").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, config(&store, None)).unwrap());
    assert!(root.join(SLOT_JOURNAL).exists());

    let removal = remove_journal_key(InstallProfile::User, &root, &ready(&store)).unwrap();
    assert_eq!(removal, JournalKeyRemoval::Complete);
    assert_eq!(store.len(), 0, "the store item is gone");
    assert!(!root.join(SLOT_JOURNAL).exists());
    assert!(!root.join("slot_a.bin").exists());

    remove_journal_key(InstallProfile::User, &root, &ready(&store)).unwrap();
    let reinstalled = open(&root, config(&store, None)).unwrap();
    assert_eq!(reinstalled.security_floor(), 1);
    drop(reinstalled);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstall_removes_a_file_key_on_a_host_without_a_store() {
    let root = make_dir("uninstall-file").unwrap();
    drop(open(&root, UpdaterWorkerConfig::default()).unwrap());
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    assert!(location.path.exists());
    let removal = remove_journal_key(
        InstallProfile::User,
        &root,
        &JournalKeyStoreProbe::NotOnThisHost,
    )
    .unwrap();
    assert_eq!(removal, JournalKeyRemoval::Complete);
    assert!(!location.path.exists());
    assert!(!root.join(SLOT_JOURNAL).exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstall_reports_a_store_that_did_not_answer() {
    let root = make_dir("uninstall-unanswered").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, config(&store, None)).unwrap());
    let removal = remove_journal_key(
        InstallProfile::User,
        &root,
        &JournalKeyStoreProbe::NotAnswering {
            reason: "TPM service stopped".into(),
            key_may_remain: true,
        },
    )
    .unwrap();
    assert_eq!(
        removal,
        JournalKeyRemoval::StoreNotChecked {
            reason: "TPM service stopped".into()
        }
    );
    assert!(!root.join(SLOT_JOURNAL).exists());
    assert_eq!(store.len(), 1, "the store key it could not reach remains");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstall_waits_for_the_running_updater() {
    let root = make_dir("uninstall-live").unwrap();
    let store = Arc::new(MemoryStore::default());
    let worker = open(&root, config(&store, None)).unwrap();
    assert_eq!(
        remove_journal_key(InstallProfile::User, &root, &ready(&store))
            .err()
            .map(|e| e.code()),
        Some("GRDR-UPDATER-0022")
    );
    assert!(root.join(SLOT_JOURNAL).exists());
    assert_eq!(store.len(), 1);
    drop(worker);
    remove_journal_key(InstallProfile::User, &root, &ready(&store)).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstalling_one_install_leaves_another_installs_key() {
    let (gone, kept) = (make_dir("gone").unwrap(), make_dir("kept").unwrap());
    let store = Arc::new(MemoryStore::default());
    drop(open(&gone, config(&store, None)).unwrap());
    drop(open(&kept, config(&store, None)).unwrap());
    remove_journal_key(InstallProfile::User, &gone, &ready(&store)).unwrap();
    assert_eq!(store.len(), 1);
    let still_running = open(&kept, config(&store, None)).unwrap();
    assert_eq!(still_running.security_floor(), 1);
    drop(still_running);
    let _ = std::fs::remove_dir_all(&gone);
    let _ = std::fs::remove_dir_all(&kept);
}

#[test]
fn uninstall_cleans_local_key_state_when_store_delete_fails() {
    let root = make_dir("uninstall-delete-fails").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, config(&store, None)).unwrap());
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    let keys = location.path.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(
        keys.join(format!("{}.tpm2", location.store_label)),
        b"sealed",
    )
    .unwrap();
    assert!(root.join("updater.lock").exists());

    store.fail(Op::Delete, Some(not_answering()));
    let removal = remove_journal_key(InstallProfile::User, &root, &ready(&store)).unwrap();
    match removal {
        JournalKeyRemoval::StoreNotChecked { reason } => {
            assert!(!reason.contains("someone"), "reason leaked path: {reason}");
        }
        JournalKeyRemoval::Complete => panic!("expected StoreNotChecked when delete fails"),
    }
    assert!(!root.join(SLOT_JOURNAL).exists());
    assert!(!keys.exists(), "keys folder and sealed blob must be gone");
    assert!(
        !root.join("updater.lock").exists(),
        "lock file must be gone"
    );
    assert_eq!(store.len(), 1);
    let _ = std::fs::remove_dir_all(&root);

    let broken_root = make_dir("uninstall-delete-broken").unwrap();
    let broken_store = Arc::new(MemoryStore::default());
    drop(open(&broken_root, config(&broken_store, None)).unwrap());
    let broken_keys = resolve_journal_key_location(InstallProfile::User, &broken_root)
        .path
        .parent()
        .unwrap()
        .to_path_buf();
    std::fs::create_dir_all(&broken_keys).unwrap();
    broken_store.fail(Op::Delete, Some(broken()));
    assert_eq!(
        remove_journal_key(InstallProfile::User, &broken_root, &ready(&broken_store))
            .err()
            .map(|e| e.code()),
        Some("GRDR-UPDATER-0014")
    );
    assert!(!broken_root.join(SLOT_JOURNAL).exists());
    assert!(!broken_keys.exists(), "keys folder must still be removed");
    assert!(!broken_root.join("updater.lock").exists());
    assert_eq!(broken_store.len(), 1);
    let _ = std::fs::remove_dir_all(&broken_root);
}
