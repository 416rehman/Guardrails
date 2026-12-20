// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Journal key custody for each answer the host's store probe gives, and what uninstall leaves.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_model::InstallProfile;
use grdr_os_keystore::device_keystore::{
    DeviceKeyBackendKind, DeviceKeyError, KeyCustodyTier, PRECONDITION_KEYCHAIN_ENTITLEMENT,
};
use grdr_updater::error::UpdaterError;
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyRemoval, JournalKeyStore, JournalKeyStoreProbe, load_file_signer,
    load_journal_signer, remove_journal_key, resolve_journal_key_location,
};
use grdr_updater::slots::{SlotActivationManager, UpdateAuthority};
use grdr_updater::worker::{UpdaterWorkerConfig, UpdaterWorkerState};
use support::memory_store::{MemoryStore, broken, not_answering, precondition_unmet};

const SLOT_JOURNAL: &str = "slots.journal.json";
const LOCK_FILE: &str = "updater.lock";

fn make_dir(label: &str) -> std::io::Result<PathBuf> {
    let base = std::env::var_os(if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    })
    .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "grdr-updater-journal-probe-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).map(|()| dir)
}

fn ready(store: &Arc<MemoryStore>) -> JournalKeyStoreProbe {
    JournalKeyStoreProbe::Ready(JournalKeyStore::new(Arc::<MemoryStore>::clone(store)))
}

fn busy() -> JournalKeyStoreProbe {
    JournalKeyStoreProbe::from_store_error(&not_answering())
}

fn open(root: &Path, probe: JournalKeyStoreProbe) -> Result<UpdaterWorkerState, UpdaterError> {
    let config = UpdaterWorkerConfig {
        journal_key_store: probe,
        ..UpdaterWorkerConfig::default()
    };
    UpdaterWorkerState::open_with_config(
        root.to_path_buf(),
        config,
        &grdr_os_clock::SystemClock::new(),
    )
}

fn assert_code<T>(res: Result<T, UpdaterError>, code: &str) {
    assert_eq!(
        res.err().map(|err| err.code()),
        Some(code),
        "expected {code}"
    );
}

/// Plant an owner-only key file and re-seal the journals with it, as anyone able to write the
/// state folder could.
fn plant_key_file_and_reseal(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let location = resolve_journal_key_location(InstallProfile::User, root);
    let planted = load_file_signer(&location, JournalKeyCreation::FirstStart)?;
    std::fs::remove_file(root.join(SLOT_JOURNAL))?;
    SlotActivationManager::init_new(
        root.to_path_buf(),
        UpdateAuthority::SelfManaged,
        planted,
        "9.9.9",
        1,
        b"forged",
    )?;
    Ok(())
}

#[test]
fn probe_failures_split_into_unusable_hosts_and_stores_that_did_not_answer() {
    let no_store = DeviceKeyError::Unavailable {
        backend: DeviceKeyBackendKind::SoftwareFile,
        detail: "no hardware key store exists for this OS".into(),
    };
    assert!(matches!(
        JournalKeyStoreProbe::from_store_error(&no_store),
        JournalKeyStoreProbe::NotOnThisHost
    ));
    assert!(matches!(
        JournalKeyStoreProbe::from_store_error(&precondition_unmet()),
        JournalKeyStoreProbe::Unusable { .. }
    ));
    assert!(matches!(
        JournalKeyStoreProbe::from_store_error(&broken()),
        JournalKeyStoreProbe::Failed { .. }
    ));
    let JournalKeyStoreProbe::NotAnswering { reason, .. } = busy() else {
        panic!("a busy TPM must be retried");
    };
    assert!(
        !reason.contains("someone"),
        "reason is free of paths: {reason}"
    );
}

#[test]
fn a_store_that_does_not_answer_once_journals_exist_is_retried_and_nothing_is_reset() {
    let root = make_dir("busy-journals").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    let journal_before = std::fs::read(root.join(SLOT_JOURNAL)).unwrap();

    assert_code(open(&root, busy()), "GRDR-UPDATER-0021");
    assert_code(
        load_journal_signer(
            InstallProfile::User,
            &root,
            JournalKeyCreation::ExistingOnly,
            &busy(),
        ),
        "GRDR-UPDATER-0021",
    );
    assert_eq!(
        std::fs::read(root.join(SLOT_JOURNAL)).unwrap(),
        journal_before
    );
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    assert!(!location.path.exists(), "no key file is written");

    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_planted_key_file_is_refused_while_the_store_does_not_answer() {
    let root = make_dir("planted-busy").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    plant_key_file_and_reseal(&root).unwrap();
    let forged = std::fs::read(root.join(SLOT_JOURNAL)).unwrap();

    assert_code(open(&root, busy()), "GRDR-UPDATER-0021");
    assert_code(open(&root, ready(&store)), "GRDR-UPDATER-0014");
    assert_eq!(std::fs::read(root.join(SLOT_JOURNAL)).unwrap(), forged);
    assert_eq!(store.len(), 1, "the store key is untouched");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_first_start_while_the_store_does_not_answer_never_seals_with_a_key_file() {
    let root = make_dir("busy-first-start").unwrap();
    let store = Arc::new(MemoryStore::default());
    // An earlier start created the store key and stopped before its first journal.
    let store_key = load_journal_signer(
        InstallProfile::User,
        &root,
        JournalKeyCreation::FirstStart,
        &ready(&store),
    )
    .unwrap();

    assert_code(open(&root, busy()), "GRDR-UPDATER-0021");
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    assert!(!location.path.exists());
    assert!(!root.join(SLOT_JOURNAL).exists());

    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    let reloaded = load_journal_signer(
        InstallProfile::User,
        &root,
        JournalKeyCreation::ExistingOnly,
        &ready(&store),
    )
    .unwrap();
    assert_eq!(reloaded.key_id(), store_key.key_id());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_host_that_cannot_use_its_store_keeps_the_key_file() {
    let root = make_dir("unusable").unwrap();
    let unusable = || JournalKeyStoreProbe::from_store_error(&precondition_unmet());
    let worker = open(&root, unusable()).unwrap();
    assert_eq!(
        worker.journal_key_custody(),
        KeyCustodyTier::SoftwareFallback
    );
    drop(worker);
    let reopened = open(&root, unusable()).unwrap();
    assert_eq!(reopened.security_floor(), 1);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

/// A known gap: where the same user can delete the store key
/// (a Linux sealed blob in `keys`, a User-scope PCP key), deleting it and planting a key file
/// moves the journals to file custody. Only the access-group Secure Enclave key and the
/// Protected profile keep the store key out of that user's reach.
#[test]
fn a_deleted_store_key_and_a_planted_key_file_fall_back_to_file_custody() {
    let root = make_dir("store-key-deleted").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    store.clear();
    plant_key_file_and_reseal(&root).unwrap();

    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(
        worker.journal_key_custody(),
        KeyCustodyTier::SoftwareFallback
    );
    drop(worker);
    assert_eq!(store.len(), 0, "no store key is minted over the journals");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstall_removes_the_keys_folder_and_the_lock_even_when_the_store_does_not_answer() {
    let root = make_dir("uninstall-busy").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    let keys = location.path.parent().unwrap().to_path_buf();
    // Stand-in for the Linux TPM sealed blob, which needs no TPM to destroy.
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(
        keys.join(format!("{}.tpm2", location.store_label)),
        b"sealed",
    )
    .unwrap();
    assert!(root.join(LOCK_FILE).exists());

    let removal = remove_journal_key(InstallProfile::User, &root, &busy()).unwrap();
    assert!(matches!(removal, JournalKeyRemoval::StoreNotChecked { .. }));
    assert!(
        !keys.exists(),
        "the keys folder and the sealed blob are gone"
    );
    assert!(!root.join(LOCK_FILE).exists(), "the lock file is gone");
    assert!(!root.join(SLOT_JOURNAL).exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstall_without_a_state_folder_deletes_the_store_key_and_creates_nothing() {
    let root = make_dir("uninstall-missing").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    std::fs::remove_dir_all(&root).unwrap();

    let removal = remove_journal_key(InstallProfile::User, &root, &ready(&store)).unwrap();
    assert_eq!(removal, JournalKeyRemoval::Complete);
    assert_eq!(store.len(), 0);
    assert!(!root.exists(), "uninstall creates no state folder");
}

#[test]
fn uninstall_reports_a_store_key_only_when_one_can_remain() {
    let unavailable = |backend| DeviceKeyError::Unavailable {
        backend,
        detail: "device busy".into(),
    };
    let unmet = |backend, precondition: &str| DeviceKeyError::PreconditionUnmet {
        backend,
        precondition: precondition.into(),
        detail: "unmet".into(),
    };
    let cases = [
        (
            "Linux TPM busy: the key is the sealed blob in the keys folder",
            unavailable(DeviceKeyBackendKind::LinuxTpm2),
            true,
        ),
        (
            "Linux host without a TPM device",
            unmet(DeviceKeyBackendKind::LinuxTpm2, "tpm_2_0_device"),
            true,
        ),
        (
            "Windows host without a TPM: the TPM may have held a key before it went missing",
            unmet(DeviceKeyBackendKind::WindowsCngTpm, "tpm_2_0_device"),
            false,
        ),
        (
            "macOS build without the keychain entitlement",
            unmet(
                DeviceKeyBackendKind::MacOsSecureEnclave,
                PRECONDITION_KEYCHAIN_ENTITLEMENT,
            ),
            true,
        ),
        (
            "macOS enclave refusing access: a key may sit in the keychain",
            unmet(
                DeviceKeyBackendKind::MacOsSecureEnclave,
                "secure_enclave_keychain_access",
            ),
            false,
        ),
        (
            "Windows TPM busy: a key may sit in it",
            unavailable(DeviceKeyBackendKind::WindowsCngTpm),
            false,
        ),
        (
            "Windows TPM owned by someone else: a key may sit in it",
            unmet(DeviceKeyBackendKind::WindowsCngTpm, "tpm_2_0_owner_auth"),
            false,
        ),
        ("a store that reports a fault", broken(), false),
    ];
    for (name, error, complete) in cases {
        let root = make_dir("uninstall-key-remains").unwrap();
        let store = Arc::new(MemoryStore::default());
        drop(open(&root, ready(&store)).unwrap());
        let probe = JournalKeyStoreProbe::from_store_error(&error);

        let removal = remove_journal_key(InstallProfile::User, &root, &probe).unwrap();
        assert_eq!(
            removal == JournalKeyRemoval::Complete,
            complete,
            "{name}: {removal:?}"
        );
        assert!(!root.join(SLOT_JOURNAL).exists(), "{name}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn uninstall_reports_store_not_checked_even_when_a_key_file_exists() {
    let root = make_dir("uninstall-file-custody").unwrap();
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    drop(load_file_signer(&location, JournalKeyCreation::FirstStart).unwrap());
    assert!(location.path.exists());
    let probe = JournalKeyStoreProbe::from_store_error(&DeviceKeyError::PreconditionUnmet {
        backend: DeviceKeyBackendKind::WindowsCngTpm,
        precondition: "tpm_2_0_device".into(),
        detail: "no TPM".into(),
    });

    let removal = remove_journal_key(InstallProfile::User, &root, &probe).unwrap();
    assert!(matches!(removal, JournalKeyRemoval::StoreNotChecked { .. }));
    assert!(!location.path.exists());

    let failed_root = make_dir("uninstall-failed-probe").unwrap();
    let failed_location = resolve_journal_key_location(InstallProfile::User, &failed_root);
    drop(load_file_signer(&failed_location, JournalKeyCreation::FirstStart).unwrap());
    let failed = JournalKeyStoreProbe::from_store_error(&broken());
    let failed_removal = remove_journal_key(InstallProfile::User, &failed_root, &failed).unwrap();
    assert!(matches!(
        failed_removal,
        JournalKeyRemoval::StoreNotChecked { .. }
    ));
    assert!(!failed_location.path.exists());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&failed_root);
}
