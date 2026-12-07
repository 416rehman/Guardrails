// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Journal key custody on a host whose hardware store is usable, through a store test double.

mod support;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

use grdr_model::InstallProfile;
use grdr_os_keystore::device_keystore::KeyCustodyTier;
use grdr_updater::error::UpdaterError;
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyStore, JournalKeyStoreProbe, load_file_signer,
    load_journal_signer, resolve_journal_key_location,
};
use grdr_updater::slots::{SlotActivationManager, UpdateAuthority};
use grdr_updater::worker::{UpdaterWorkerConfig, UpdaterWorkerState};
use grdr_wire::messages::UpdaterCommandFrame;
use support::memory_store::{MemoryStore, Op, broken, not_answering, precondition_unmet};

const SLOT_JOURNAL: &str = "slots.journal.json";
const SLOT_A: &str = "slot_a.bin";

pub(crate) fn make_dir(label: &str) -> std::io::Result<PathBuf> {
    let base = std::env::var_os(if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    })
    .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "grdr-updater-journal-store-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).map(|()| dir)
}

fn key_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            out.extend(key_files(&path)?);
        } else if path.extension().is_some_and(|ext| ext == "key") {
            out.push(path);
        }
    }
    Ok(out)
}

fn ready(store: &Arc<MemoryStore>) -> JournalKeyStoreProbe {
    JournalKeyStoreProbe::Ready(JournalKeyStore::new(Arc::<MemoryStore>::clone(store)))
}

fn with_store(store: &Arc<MemoryStore>) -> UpdaterWorkerConfig {
    UpdaterWorkerConfig {
        journal_key_store: ready(store),
        ..UpdaterWorkerConfig::default()
    }
}

fn open(root: &Path, config: UpdaterWorkerConfig) -> Result<UpdaterWorkerState, UpdaterError> {
    let clock = grdr_os_clock::SystemClock::new();
    UpdaterWorkerState::open_with_config(root.to_path_buf(), config, &clock)
}

fn assert_code<T>(res: Result<T, UpdaterError>, code: &str) {
    assert_eq!(
        res.err().map(|err| err.code()),
        Some(code),
        "expected {code}"
    );
}

#[test]
fn capable_host_creates_no_key_file_and_reports_hardware_custody() {
    let root = make_dir("capable").unwrap();
    let store = Arc::new(MemoryStore::default());
    let mut worker = open(&root, with_store(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    let event = worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "custody".into(),
            action: "query_slots".into(),
            security_floor: 0,
            payload: Vec::new(),
        },
        &grdr_os_clock::SystemClock::new(),
    );
    assert_eq!(event.journal_key_custody, "hardware-tpm");
    drop(worker);

    assert!(key_files(&root).unwrap().is_empty());
    assert_eq!(store.len(), 1);
    let reopened = open(&root, with_store(&store)).unwrap();
    assert_eq!(reopened.security_floor(), 1);
    assert_eq!(store.len(), 1, "a restart reuses the store key");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn each_install_has_its_own_store_key() {
    let (first, second) = (make_dir("first").unwrap(), make_dir("second").unwrap());
    let store = Arc::new(MemoryStore::default());
    drop(open(&first, with_store(&store)).unwrap());
    drop(open(&second, with_store(&store)).unwrap());
    assert_eq!(store.len(), 2);
    let label = resolve_journal_key_location(InstallProfile::User, &first).store_label;
    assert!(label.starts_with("grdr-updater-journal-") && label.len() <= 64);
    assert_ne!(
        label,
        resolve_journal_key_location(InstallProfile::User, &second).store_label
    );
    let _ = std::fs::remove_dir_all(&first);
    let _ = std::fs::remove_dir_all(&second);
}

#[test]
fn two_concurrent_first_starts_end_with_one_key() {
    let root = make_dir("concurrent").unwrap();
    let store = Arc::new(MemoryStore::default());
    let gate = Arc::new(Barrier::new(2));
    let starts: Vec<_> = (0..2)
        .map(|_| {
            let root = root.clone();
            let store = ready(&store);
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                gate.wait();
                load_journal_signer(
                    InstallProfile::User,
                    &root,
                    JournalKeyCreation::FirstStart,
                    &store,
                )
                .map(|signer| signer.key_id().to_owned())
            })
        })
        .collect();
    let ids: Vec<String> = starts
        .into_iter()
        .map(|start| start.join().unwrap().unwrap())
        .collect();
    assert_eq!(ids.first(), ids.get(1));
    assert_eq!(store.len(), 1);
    assert!(key_files(&root).unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_second_worker_on_the_same_state_is_refused() {
    let root = make_dir("second-worker").unwrap();
    let store = Arc::new(MemoryStore::default());
    let worker = open(&root, with_store(&store)).unwrap();
    assert_code(open(&root, with_store(&store)), "GRDR-UPDATER-0018");
    drop(worker);
    drop(open(&root, with_store(&store)).unwrap());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_store_key_beside_journals_is_refused_and_never_recreated() {
    let root = make_dir("store-key-gone").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, with_store(&store)).unwrap());
    store.clear();

    assert_code(open(&root, with_store(&store)), "GRDR-UPDATER-0014");
    assert_eq!(store.len(), 0, "no key is minted over an existing journal");
    assert!(
        key_files(&root).unwrap().is_empty(),
        "no file key replaces it either"
    );
    assert_code(
        open(&root, UpdaterWorkerConfig::default()),
        "GRDR-UPDATER-0014",
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn journals_sealed_by_a_replaced_store_key_are_refused() {
    let root = make_dir("store-key-swapped").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, with_store(&store)).unwrap());
    let journal_before = std::fs::read(root.join(SLOT_JOURNAL)).unwrap();
    store.replace_keys().unwrap();

    assert_code(open(&root, with_store(&store)), "GRDR-UPDATER-0015");
    assert_eq!(
        std::fs::read(root.join(SLOT_JOURNAL)).unwrap(),
        journal_before
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_existing_key_file_is_kept_when_a_store_appears() {
    let root = make_dir("file-then-store").unwrap();
    drop(open(&root, UpdaterWorkerConfig::default()).unwrap());
    let store = Arc::new(MemoryStore::default());
    let worker = open(&root, with_store(&store)).unwrap();
    assert_eq!(
        worker.journal_key_custody(),
        KeyCustodyTier::SoftwareFallback
    );
    assert_eq!(
        worker.journal_key_custody().status_protection_label(),
        "software_file"
    );
    assert_eq!(store.len(), 0, "journals stay sealed by the key file");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_key_file_planted_beside_the_store_key_is_refused() {
    let root = make_dir("planted-file").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, with_store(&store)).unwrap());

    // Plant an owner-only key file and re-seal the journals with it.
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    let planted = load_file_signer(&location, JournalKeyCreation::FirstStart).unwrap();
    std::fs::remove_file(root.join(SLOT_JOURNAL)).unwrap();
    std::fs::remove_file(root.join(SLOT_A)).unwrap();
    SlotActivationManager::init_new(
        root.clone(),
        UpdateAuthority::SelfManaged,
        planted,
        "9.9.9",
        1,
        b"forged",
    )
    .unwrap();
    let forged = std::fs::read(root.join(SLOT_JOURNAL)).unwrap();

    assert_code(open(&root, with_store(&store)), "GRDR-UPDATER-0014");
    assert_eq!(std::fs::read(root.join(SLOT_JOURNAL)).unwrap(), forged);
    assert!(location.path.exists(), "the evidence is left in place");
    assert_eq!(store.len(), 1, "the store key is untouched");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_stray_key_file_before_any_journal_gives_way_to_the_store_key() {
    let root = make_dir("stray-file").unwrap();
    let store = Arc::new(MemoryStore::default());
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    let store_key = load_journal_signer(
        InstallProfile::User,
        &root,
        JournalKeyCreation::FirstStart,
        &ready(&store),
    )
    .unwrap();
    load_file_signer(&location, JournalKeyCreation::FirstStart).unwrap();

    let worker = open(&root, with_store(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    assert!(!location.path.exists());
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
fn a_store_the_host_cannot_create_in_leaves_the_key_in_the_key_file() {
    let root = make_dir("create-precondition").unwrap();
    let store = Arc::new(MemoryStore::default());
    store.fail(Op::Create, Some(precondition_unmet()));
    let worker = open(&root, with_store(&store)).unwrap();
    assert_eq!(
        worker.journal_key_custody(),
        KeyCustodyTier::SoftwareFallback
    );
    drop(worker);
    assert_eq!(store.len(), 0);
    assert_eq!(key_files(&root).unwrap().len(), 1);

    store.fail(Op::Create, None);
    let worker = open(&root, with_store(&store)).unwrap();
    assert_eq!(
        worker.journal_key_custody(),
        KeyCustodyTier::SoftwareFallback,
        "journals stay with the key that sealed them"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_broken_store_on_create_stops_the_first_start() {
    let root = make_dir("create-broken").unwrap();
    let store = Arc::new(MemoryStore::default());
    store.fail(Op::Create, Some(broken()));
    assert_code(open(&root, with_store(&store)), "GRDR-UPDATER-0014");
    assert!(key_files(&root).unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_store_that_does_not_answer_on_first_start_is_retried_not_replaced() {
    let root = make_dir("load-unavailable-first").unwrap();
    let store = Arc::new(MemoryStore::default());
    store.fail(Op::Load, Some(not_answering()));
    assert_code(open(&root, with_store(&store)), "GRDR-UPDATER-0017");
    assert!(key_files(&root).unwrap().is_empty());

    store.fail(Op::Load, None);
    let worker = open(&root, with_store(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_store_the_host_cannot_use_on_load_leaves_the_key_in_the_file() {
    let root = make_dir("load-precondition").unwrap();
    let store = Arc::new(MemoryStore::default());
    store.fail(Op::Load, Some(precondition_unmet()));
    let worker = open(&root, with_store(&store)).unwrap();
    assert_eq!(
        worker.journal_key_custody(),
        KeyCustodyTier::SoftwareFallback
    );
    drop(worker);
    assert_eq!(store.len(), 0);
    drop(open(&root, with_store(&store)).unwrap());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_store_that_does_not_answer_once_journals_exist_is_retried_not_replaced() {
    let root = make_dir("load-unavailable").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, with_store(&store)).unwrap());
    let journal_before = std::fs::read(root.join(SLOT_JOURNAL)).unwrap();

    store.fail(Op::Load, Some(not_answering()));
    let refused = open(&root, with_store(&store)).err().unwrap();
    assert_eq!(refused.code(), "GRDR-UPDATER-0017");
    assert!(
        !refused.to_string().contains("someone"),
        "store detail is free of local paths: {refused}"
    );
    store.fail(Op::Load, Some(broken()));
    assert_code(open(&root, with_store(&store)), "GRDR-UPDATER-0014");
    assert!(key_files(&root).unwrap().is_empty());
    assert_eq!(
        std::fs::read(root.join(SLOT_JOURNAL)).unwrap(),
        journal_before
    );

    store.fail(Op::Load, None);
    drop(open(&root, with_store(&store)).unwrap());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn store_signatures_are_checked_before_use() {
    let root = make_dir("sign-check").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, with_store(&store)).unwrap());
    let signer = load_journal_signer(
        InstallProfile::User,
        &root,
        JournalKeyCreation::ExistingOnly,
        &ready(&store),
    )
    .unwrap();
    let good = signer.sign_bytes("grdr.test.v1", b"payload").unwrap();
    assert!(signer.verifies("grdr.test.v1", b"payload", &good));

    store.fail(Op::Sign, Some(not_answering()));
    assert_code(
        signer.sign_bytes("grdr.test.v1", b"payload"),
        "GRDR-UPDATER-0017",
    );
    store.fail(Op::Sign, None);
    store.sign_with_stranger(true);
    assert_code(
        signer.sign_bytes("grdr.test.v1", b"payload"),
        "GRDR-UPDATER-0014",
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_command_that_needs_an_existing_key_says_so_without_journals() {
    let root = make_dir("existing-only").unwrap();
    let refused = load_journal_signer(
        InstallProfile::User,
        &root,
        JournalKeyCreation::ExistingOnly,
        &JournalKeyStoreProbe::NotOnThisHost,
    )
    .err()
    .unwrap();
    assert_eq!(refused.code(), "GRDR-UPDATER-0014");
    assert!(refused.to_string().contains("first start creates one"));
    let _ = std::fs::remove_dir_all(&root);
}
