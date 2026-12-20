// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! First-start creation of the journal key when the store fails part-way, and the custody a
//! store left behind by an earlier start or a failed probe keeps.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_model::InstallProfile;
use grdr_os_keystore::device_keystore::KeyCustodyTier;
use grdr_updater::error::UpdaterError;
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyRemoval, JournalKeyStore, JournalKeyStoreProbe, load_file_signer,
    remove_journal_key, resolve_journal_key_location,
};
use grdr_updater::worker::{UpdaterWorkerConfig, UpdaterWorkerState};
use support::memory_store::{MemoryStore, Op, broken, not_answering, precondition_unmet};

const SLOT_JOURNAL: &str = "slots.journal.json";

fn make_dir(label: &str) -> std::io::Result<PathBuf> {
    let base = std::env::var_os(if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    })
    .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "grdr-updater-journal-create-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).map(|()| dir)
}

fn ready(store: &Arc<MemoryStore>) -> JournalKeyStoreProbe {
    JournalKeyStoreProbe::Ready(JournalKeyStore::new(Arc::<MemoryStore>::clone(store)))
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

fn key_file(root: &Path) -> PathBuf {
    resolve_journal_key_location(InstallProfile::User, root).path
}

fn assert_code<T>(res: Result<T, UpdaterError>, code: &str) -> String {
    let err = res.err();
    assert_eq!(
        err.as_ref().map(UpdaterError::code),
        Some(code),
        "expected {code}"
    );
    err.map(|e| e.to_string()).unwrap_or_default()
}

#[test]
fn a_store_that_keeps_the_key_and_then_stops_answering_signs_with_that_key() {
    let root = make_dir("kept-busy").unwrap();
    let store = Arc::new(MemoryStore::default());
    store.fail_after_keeping_key(Some(not_answering()));

    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    assert!(
        !key_file(&root).exists(),
        "no key file seals the first journals"
    );

    store.fail_after_keeping_key(None);
    let reopened = open(&root, ready(&store)).unwrap();
    assert_eq!(reopened.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    assert_eq!(store.len(), 1);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_store_that_keeps_the_key_and_then_reports_a_missing_precondition_signs_with_that_key() {
    let root = make_dir("kept-precondition").unwrap();
    let store = Arc::new(MemoryStore::default());
    store.fail_after_keeping_key(Some(precondition_unmet()));

    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    assert!(!key_file(&root).exists());

    store.fail_after_keeping_key(None);
    drop(open(&root, ready(&store)).unwrap());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_store_that_does_not_answer_on_create_is_retried_never_replaced_by_the_file() {
    let root = make_dir("create-busy").unwrap();
    let store = Arc::new(MemoryStore::default());
    store.fail(Op::Create, Some(not_answering()));

    assert_code(open(&root, ready(&store)), "GRDR-UPDATER-0021");
    assert!(!key_file(&root).exists());
    assert!(!root.join(SLOT_JOURNAL).exists());

    store.fail(Op::Create, None);
    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_stray_key_file_on_a_first_start_gives_way_to_a_new_store_key() {
    let root = make_dir("stray-no-store-key").unwrap();
    let store = Arc::new(MemoryStore::default());
    let location = resolve_journal_key_location(InstallProfile::User, &root);
    load_file_signer(&location, JournalKeyCreation::FirstStart).unwrap();

    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    assert!(!location.path.exists(), "the stray key file is retired");
    assert_eq!(store.len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_store_that_refuses_access_once_journals_exist_keeps_its_custody() {
    let root = make_dir("refused-journals").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    let journal_before = std::fs::read(root.join(SLOT_JOURNAL)).unwrap();

    store.fail(Op::Load, Some(precondition_unmet()));
    let message = assert_code(open(&root, ready(&store)), "GRDR-UPDATER-0014");
    assert!(message.contains("unusable here"), "{message}");
    assert!(!message.contains("start over"), "{message}");
    assert!(!key_file(&root).exists(), "no key file is written");
    assert_eq!(
        std::fs::read(root.join(SLOT_JOURNAL)).unwrap(),
        journal_before
    );

    store.fail(Op::Load, None);
    let worker = open(&root, ready(&store)).unwrap();
    assert_eq!(worker.journal_key_custody(), KeyCustodyTier::HardwareTpm);
    drop(worker);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_faulty_store_at_probe_time_fails_closed_without_file_fallback() {
    let faulty = || JournalKeyStoreProbe::from_store_error(&broken());
    let root = make_dir("faulty-probe").unwrap();
    assert_code(open(&root, faulty()), "GRDR-UPDATER-0014");
    assert!(!key_file(&root).exists());
    assert!(!root.join(SLOT_JOURNAL).exists());
    let _ = std::fs::remove_dir_all(&root);

    let sealed = make_dir("faulty-probe-sealed").unwrap();
    let store = Arc::new(MemoryStore::default());
    drop(open(&sealed, ready(&store)).unwrap());
    assert_code(open(&sealed, faulty()), "GRDR-UPDATER-0014");
    assert!(!key_file(&sealed).exists());
    let _ = std::fs::remove_dir_all(&sealed);
}

#[test]
fn uninstall_after_the_state_folder_is_gone_finds_the_key_by_any_spelling() {
    let base = make_dir("spelling").unwrap();
    let real = base.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let root = real.join("state");
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(store.len(), 1);

    let other_spelling = other_spelling_of(&base, &real).unwrap().join("state");
    let removal =
        remove_journal_key(InstallProfile::User, &other_spelling, &ready(&store)).unwrap();
    assert_eq!(removal, JournalKeyRemoval::Complete);
    assert_eq!(store.len(), 0, "the store key the worker made is deleted");
    let software_removal = remove_journal_key(
        InstallProfile::User,
        &other_spelling,
        &JournalKeyStoreProbe::NotOnThisHost,
    )
    .unwrap();
    assert_eq!(software_removal, JournalKeyRemoval::Complete);
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn uninstall_rejects_symlinks_when_state_folder_exists() {
    use std::os::unix::fs::symlink;

    let base = make_dir("symlink-exists").unwrap();
    let real = base.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let root = real.join("state");
    let store = Arc::new(MemoryStore::default());
    drop(open(&root, ready(&store)).unwrap());
    assert_eq!(store.len(), 1);

    let link_parent = base.join("link");
    symlink(&real, &link_parent).unwrap();
    assert_code(
        remove_journal_key(
            InstallProfile::User,
            &link_parent.join("state"),
            &ready(&store),
        ),
        "GRDR-UPDATER-0011",
    );
    assert!(root.join(SLOT_JOURNAL).exists());
    assert_eq!(store.len(), 1);

    let link_root = base.join("state-link");
    symlink(&root, &link_root).unwrap();
    assert_code(
        remove_journal_key(InstallProfile::User, &link_root, &ready(&store)),
        "GRDR-UPDATER-0011",
    );
    assert!(root.join(SLOT_JOURNAL).exists());
    assert_eq!(store.len(), 1);

    let victim_file = base.join("victim.txt");
    std::fs::write(&victim_file, b"keep").unwrap();
    let file_state = make_dir("symlink-key-file").unwrap();
    let location = resolve_journal_key_location(InstallProfile::User, &file_state);
    std::fs::create_dir_all(location.path.parent().unwrap()).unwrap();
    symlink(&victim_file, &location.path).unwrap();
    assert_code(
        remove_journal_key(
            InstallProfile::User,
            &file_state,
            &JournalKeyStoreProbe::NotOnThisHost,
        ),
        "GRDR-UPDATER-0011",
    );
    assert_eq!(std::fs::read(&victim_file).unwrap(), b"keep");

    let victim_dir = base.join("victim-dir");
    std::fs::create_dir_all(&victim_dir).unwrap();
    std::fs::write(victim_dir.join("inside.txt"), b"keep").unwrap();
    let keys_link_state = make_dir("symlink-keys-dir").unwrap();
    symlink(&victim_dir, keys_link_state.join("keys")).unwrap();
    assert_code(
        remove_journal_key(
            InstallProfile::User,
            &keys_link_state,
            &JournalKeyStoreProbe::NotOnThisHost,
        ),
        "GRDR-UPDATER-0011",
    );
    assert_eq!(
        std::fs::read(victim_dir.join("inside.txt")).unwrap(),
        b"keep"
    );

    let _ = std::fs::remove_dir_all(&file_state);
    let _ = std::fs::remove_dir_all(&keys_link_state);
    let _ = std::fs::remove_dir_all(&base);
}

/// A symlinked parent on Unix, a differently cased parent on Windows.
#[cfg(unix)]
fn other_spelling_of(base: &Path, real: &Path) -> std::io::Result<PathBuf> {
    let link = base.join("link");
    std::os::unix::fs::symlink(real, &link)?;
    Ok(link)
}

#[cfg(windows)]
#[test]
fn missing_state_root_folds_case_consistently_for_store_label() {
    let base = make_dir("case-fold").unwrap();
    let lower = base.join("missing-leaf").join("state");
    let upper = base.join("MISSING-LEAF").join("STATE");
    assert_eq!(
        resolve_journal_key_location(InstallProfile::User, &lower).store_label,
        resolve_journal_key_location(InstallProfile::User, &upper).store_label
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
fn other_spelling_of(_base: &Path, real: &Path) -> std::io::Result<PathBuf> {
    Ok(PathBuf::from(real.to_string_lossy().to_uppercase()))
}
