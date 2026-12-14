// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};

use grdr_crypto::{KeyFileScope, SigningKeypair, verify_key_file_permissions};
use grdr_model::InstallProfile;
use grdr_updater::cohort_fips::commit_agent_config_generation;
use grdr_updater::error::UpdaterError;
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyLocation, JournalKeyStoreProbe, load_file_signer,
    load_journal_signer, resolve_journal_key_location,
};
use grdr_updater::journal_signer::JournalSigner;
use grdr_updater::slots::{SlotActivationManager, UpdateAuthority};
use grdr_updater::worker::UpdaterWorkerState;

const SLOT_JOURNAL: &str = "slots.journal.json";
const LEGACY_KEY: &str = "slot-journal.key";

/// A base directory the updater's ancestor-ownership checks accept on this host.
fn private_test_base_dir() -> PathBuf {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(any(unix, windows))]
    for key in keys {
        if let Some(val) = std::env::var_os(key) {
            let candidate = PathBuf::from(val);
            if candidate.is_absolute()
                && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                    .and_then(|dir| {
                        grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                    })
                    .is_ok()
            {
                return candidate;
            }
        }
    }
    std::env::temp_dir()
}

fn make_dir(label: &str) -> PathBuf {
    let dir = private_test_base_dir().join(format!(
        "grdr-updater-journal-key-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    assert!(std::fs::create_dir_all(&dir).is_ok(), "create test dir");
    dir
}

fn files_under(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            out.extend(files_under(&path)?);
        } else {
            out.push(path);
        }
    }
    Ok(out)
}

fn assert_code<T>(res: Result<T, UpdaterError>, code: &str) {
    let actual = res.err().map(|err| err.code());
    assert_eq!(actual, Some(code), "expected {code}");
}

fn user_key(root: &Path) -> JournalKeyLocation {
    resolve_journal_key_location(InstallProfile::User, root)
}

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn current_signer(root: &Path) -> TestResult<JournalSigner> {
    Ok(load_journal_signer(
        InstallProfile::User,
        root,
        JournalKeyCreation::ExistingOnly,
        &JournalKeyStoreProbe::NotOnThisHost,
    )?)
}

/// Write the pre-GA key beside the journals, the way older builds did.
fn write_legacy_key(root: &Path) -> TestResult<JournalSigner> {
    let legacy = SigningKeypair::generate()?;
    std::fs::write(root.join(LEGACY_KEY), legacy.seed_b64())?;
    Ok(legacy.into())
}

fn init_slots(root: &Path, signer: &JournalSigner) -> TestResult<()> {
    SlotActivationManager::init_new(
        root.to_path_buf(),
        UpdateAuthority::SelfManaged,
        signer.clone(),
        "0.1.0",
        1,
        b"slot-a",
    )?;
    Ok(())
}

#[test]
fn resolver_keeps_key_in_the_private_keys_folder_for_every_profile() {
    let root = Path::new("/var/lib/grdr/updater-slots");
    for (profile, scope) in [
        (InstallProfile::User, KeyFileScope::User),
        (InstallProfile::Protected, KeyFileScope::Protected),
    ] {
        let location = resolve_journal_key_location(profile, root);
        assert_eq!(location.scope, scope);
        assert_eq!(location.path, root.join("keys").join(LEGACY_KEY));
    }
}

#[test]
fn per_user_install_keeps_only_the_owner_only_key_file_and_never_beside_the_journal() {
    let root = make_dir("per-user");
    let worker = UpdaterWorkerState::open(root.clone()).unwrap();
    drop(worker);
    let location = user_key(&root);
    verify_key_file_permissions(&location.path, KeyFileScope::User).unwrap();
    let key_files: Vec<_> = files_under(&root)
        .unwrap()
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "key"))
        .collect();
    assert_eq!(key_files, vec![location.path.clone()]);
    assert!(!root.join(LEGACY_KEY).exists());
    let reopened = UpdaterWorkerState::open(root.clone()).unwrap();
    assert_eq!(reopened.security_floor(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_key_with_existing_journal_is_refused_not_recreated() {
    let root = make_dir("key-absent");
    drop(UpdaterWorkerState::open(root.clone()).unwrap());
    let location = user_key(&root);
    std::fs::remove_file(&location.path).unwrap();
    assert_code(UpdaterWorkerState::open(root.clone()), "GRDR-UPDATER-0014");
    assert!(
        !location.path.exists(),
        "no key is minted over an existing journal"
    );
    assert_code(
        load_file_signer(&location, JournalKeyCreation::ExistingOnly),
        "GRDR-UPDATER-0014",
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn deleted_slot_journal_beside_other_signed_journals_is_refused() {
    let root = make_dir("slot-journal-gone");
    drop(UpdaterWorkerState::open(root.clone()).unwrap());
    commit_agent_config_generation(&root, &current_signer(&root).unwrap(), 1, b"{}").unwrap();
    std::fs::remove_file(root.join(SLOT_JOURNAL)).unwrap();
    let slots_dir = root.join("slots");
    if slots_dir.exists() {
        std::fs::remove_dir_all(&slots_dir).unwrap();
    }
    assert_code(UpdaterWorkerState::open(root.clone()), "GRDR-UPDATER-0015");
    assert!(
        !root.join(SLOT_JOURNAL).exists(),
        "the journal is not recreated"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn service_key_file_is_owner_only_and_wider_modes_are_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = make_dir("unix-perms");
    let location = resolve_journal_key_location(InstallProfile::Protected, &root);
    let signer = load_file_signer(&location, JournalKeyCreation::FirstStart).unwrap();
    let mode = std::fs::metadata(&location.path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = std::fs::metadata(location.path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let reread = load_file_signer(&location, JournalKeyCreation::ExistingOnly).unwrap();
    assert_eq!(signer.key_id(), reread.key_id());

    for wide in [0o640u32, 0o644, 0o604] {
        std::fs::set_permissions(&location.path, std::fs::Permissions::from_mode(wide)).unwrap();
        assert_code(
            load_file_signer(&location, JournalKeyCreation::FirstStart),
            "GRDR-UPDATER-0014",
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn key_file_gets_owner_only_acl_and_wider_acl_is_refused() {
    let root = make_dir("win-acl");
    let location = user_key(&root);
    let signer = load_file_signer(&location, JournalKeyCreation::FirstStart).unwrap();
    verify_key_file_permissions(&location.path, KeyFileScope::User).unwrap();
    let reread = load_file_signer(&location, JournalKeyCreation::ExistingOnly).unwrap();
    assert_eq!(signer.key_id(), reread.key_id());

    let status = std::process::Command::new("icacls")
        .arg(&location.path)
        .args(["/grant", "*S-1-1-0:(R)"])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert_code(
        load_file_signer(&location, JournalKeyCreation::FirstStart),
        "GRDR-UPDATER-0014",
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn canonical_verbatim_state_root_still_reaches_the_key_file() {
    use std::path::{Component, Prefix};

    let root = make_dir("win-verbatim");
    let canonical = std::fs::canonicalize(&root).unwrap();
    let is_verbatim = |path: &Path| {
        path.components().any(|c| {
            matches!(c, Component::Prefix(p) if matches!(
                p.kind(),
                Prefix::Verbatim(_) | Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(..)
            ))
        })
    };
    assert!(
        is_verbatim(&canonical),
        "canonicalize returns a verbatim path"
    );
    let location = user_key(&canonical);
    assert!(!is_verbatim(&location.path), "{}", location.path.display());
    let first = load_journal_signer(
        InstallProfile::User,
        &canonical,
        JournalKeyCreation::FirstStart,
        &JournalKeyStoreProbe::NotOnThisHost,
    )
    .unwrap();
    let again = load_file_signer(&location, JournalKeyCreation::ExistingOnly).unwrap();
    assert_eq!(first.key_id(), again.key_id());
    verify_key_file_permissions(&location.path, KeyFileScope::User).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn journal_signed_by_another_key_is_refused_and_active_slot_is_kept() {
    let root = make_dir("foreign");
    let owner = JournalSigner::from(SigningKeypair::generate().unwrap());
    init_slots(&root, &owner).unwrap();
    let mgr = SlotActivationManager::open_existing(
        root.clone(),
        UpdateAuthority::SelfManaged,
        owner.clone(),
    )
    .unwrap();
    let active_before = mgr.active_slot().clone();
    drop(mgr);
    let journal_path = root.join(SLOT_JOURNAL);
    let journal_before = std::fs::read(&journal_path).unwrap();

    let intruder = JournalSigner::from(SigningKeypair::generate().unwrap());
    assert_code(
        SlotActivationManager::open_existing(root.clone(), UpdateAuthority::SelfManaged, intruder),
        "GRDR-UPDATER-0015",
    );
    assert_eq!(std::fs::read(&journal_path).unwrap(), journal_before);

    let reopened =
        SlotActivationManager::open_existing(root.clone(), UpdateAuthority::SelfManaged, owner)
            .unwrap();
    assert_eq!(reopened.active_slot(), &active_before);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_key_alone_is_deleted_and_never_reused() {
    let root = make_dir("legacy-alone");
    let legacy = write_legacy_key(&root).unwrap();
    drop(UpdaterWorkerState::open(root.clone()).unwrap());
    assert!(
        !root.join(LEGACY_KEY).exists(),
        "legacy key is deleted, not migrated"
    );
    assert_ne!(current_signer(&root).unwrap().key_id(), legacy.key_id());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_signed_state_is_retired_and_the_updater_starts_over() {
    let root = make_dir("legacy-reset");
    let legacy = write_legacy_key(&root).unwrap();
    init_slots(&root, &legacy).unwrap();
    commit_agent_config_generation(&root, &legacy, 1, b"{}").unwrap();

    let worker = UpdaterWorkerState::open(root.clone()).unwrap();
    assert_eq!(worker.security_floor(), 1);
    drop(worker);
    assert!(!root.join(LEGACY_KEY).exists());
    assert!(!root.join("agent-config.journal.json").exists());
    let current = current_signer(&root).unwrap();
    assert_ne!(current.key_id(), legacy.key_id());
    SlotActivationManager::open_existing(root.clone(), UpdateAuthority::SelfManaged, current)
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_key_beside_journals_sealed_by_the_current_key_leaves_them_alone() {
    let root = make_dir("legacy-stale");
    drop(UpdaterWorkerState::open(root.clone()).unwrap());
    let journal_before = std::fs::read(root.join(SLOT_JOURNAL)).unwrap();
    write_legacy_key(&root).unwrap();
    drop(UpdaterWorkerState::open(root.clone()).unwrap());
    assert!(!root.join(LEGACY_KEY).exists());
    assert_eq!(
        std::fs::read(root.join(SLOT_JOURNAL)).unwrap(),
        journal_before
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_key_beside_journals_nobody_can_verify_is_refused_and_nothing_is_deleted() {
    let root = make_dir("legacy-unknown");
    write_legacy_key(&root).unwrap();
    let stranger = JournalSigner::from(SigningKeypair::generate().unwrap());
    init_slots(&root, &stranger).unwrap();
    let before: Vec<_> = files_under(&root).unwrap();
    assert_code(UpdaterWorkerState::open(root.clone()), "GRDR-UPDATER-0016");
    let err = UpdaterWorkerState::open(root.clone()).err().unwrap();
    assert!(err.to_string().contains("delete"), "{err}");
    let after: Vec<_> = files_under(&root)
        .unwrap()
        .into_iter()
        .filter(|path| !path.ends_with("updater.lock"))
        .collect();
    assert_eq!(after, before, "only the state lock is new");
    let _ = std::fs::remove_dir_all(&root);
}
