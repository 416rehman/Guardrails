// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use grdr_crypto::{KeyFileScope, SigningKeypair, verify_key_file_permissions};
use grdr_identity::IdentityError;
use grdr_identity::secret_store::{BoxFuture, SecretBytes, SecretStore, SecretStoreKind};
use grdr_model::InstallProfile;
use grdr_updater::error::UpdaterError;
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyLocation, load_file_signer, load_journal_signer,
    load_store_signer, resolve_journal_key_location,
};
use grdr_updater::slots::{SlotActivationManager, UpdateAuthority};

/// In-memory key store double standing in for Keychain / DPAPI / Secret Service.
#[derive(Default)]
struct MemoryKeyStore {
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryKeyStore {
    fn entries(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>>, IdentityError> {
        self.entries
            .lock()
            .map_err(|_| IdentityError::SecretStore("memory key store poisoned".to_owned()))
    }
}

impl SecretStore for MemoryKeyStore {
    fn store_kind(&self) -> SecretStoreKind {
        SecretStoreKind::MacOsKeychain
    }

    fn store_secret(&self, key: &str, value: &[u8]) -> BoxFuture<'_, Result<(), IdentityError>> {
        let key = key.to_owned();
        let value = value.to_vec();
        Box::pin(async move {
            self.entries()?.insert(key, value);
            Ok(())
        })
    }

    fn load_secret(&self, key: &str) -> BoxFuture<'_, Result<Option<SecretBytes>, IdentityError>> {
        let key = key.to_owned();
        Box::pin(async move { Ok(self.entries()?.get(&key).cloned().map(SecretBytes::new)) })
    }

    fn delete_secret(&self, key: &str) -> BoxFuture<'_, Result<(), IdentityError>> {
        let key = key.to_owned();
        Box::pin(async move {
            self.entries()?.remove(&key);
            Ok(())
        })
    }
}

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

fn test_dir(label: &str) -> PathBuf {
    private_test_base_dir().join(format!(
        "grdr-updater-journal-key-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ))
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

fn make_dir(label: &str) -> PathBuf {
    let dir = test_dir(label);
    assert!(std::fs::create_dir_all(&dir).is_ok(), "create test dir");
    dir
}

fn assert_code<T>(res: Result<T, UpdaterError>, code: &str) {
    let actual = res.err().map(|err| err.code());
    assert_eq!(actual, Some(code), "expected {code}");
}

#[test]
fn resolver_keeps_key_out_of_journal_folder_for_every_profile() {
    let root = Path::new("/var/lib/grdr/updater-slots");
    let protected = resolve_journal_key_location(InstallProfile::Protected, root);
    match protected {
        JournalKeyLocation::OwnerOnlyFile { path, scope } => {
            assert_eq!(scope, KeyFileScope::Protected);
            assert_ne!(path.parent(), Some(root));
            assert!(path.starts_with(root));
        }
        JournalKeyLocation::OsKeystore { .. } => panic!("protected installs use a service file"),
    }
    let user = resolve_journal_key_location(InstallProfile::User, root);
    if cfg!(any(windows, target_os = "macos")) {
        assert!(matches!(user, JournalKeyLocation::OsKeystore { .. }));
    } else {
        assert!(matches!(
            user,
            JournalKeyLocation::OwnerOnlyFile {
                scope: KeyFileScope::User,
                ..
            }
        ));
    }
}

#[test]
fn per_user_key_store_holds_the_key_and_no_key_file_is_written() {
    let root = make_dir("store");
    let store = MemoryKeyStore::default();
    let first =
        load_store_signer(&store, "slot-journal-test", JournalKeyCreation::Allowed).unwrap();
    let again = load_store_signer(
        &store,
        "slot-journal-test",
        JournalKeyCreation::ExistingJournal,
    )
    .unwrap();
    assert_eq!(first.key_id(), again.key_id());
    SlotActivationManager::init_new(
        root.clone(),
        UpdateAuthority::SelfManaged,
        first,
        "0.1.0",
        1,
        b"slot-a",
    )
    .unwrap();
    let key_files: Vec<_> = files_under(&root)
        .unwrap()
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "key"))
        .collect();
    assert!(key_files.is_empty(), "key file written: {key_files:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_key_with_existing_journal_is_refused_not_recreated() {
    let store = MemoryKeyStore::default();
    assert_code(
        load_store_signer(
            &store,
            "slot-journal-absent",
            JournalKeyCreation::ExistingJournal,
        ),
        "GRDR-UPDATER-0014",
    );
    assert!(store.entries().unwrap().is_empty());

    let root = make_dir("file-absent");
    let path = root.join("keys").join("slot-journal.key");
    assert_code(
        load_file_signer(
            &path,
            KeyFileScope::User,
            JournalKeyCreation::ExistingJournal,
        ),
        "GRDR-UPDATER-0014",
    );
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn malformed_key_store_entry_is_refused() {
    let store = MemoryKeyStore::default();
    store
        .entries()
        .unwrap()
        .insert("slot-journal-bad".to_owned(), vec![7u8; 5]);
    assert_code(
        load_store_signer(&store, "slot-journal-bad", JournalKeyCreation::Allowed),
        "GRDR-UPDATER-0014",
    );
}

#[cfg(unix)]
#[test]
fn service_key_file_is_owner_only_and_wider_modes_are_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = make_dir("unix-perms");
    let path = root.join("keys").join("slot-journal.key");
    let signer =
        load_file_signer(&path, KeyFileScope::Protected, JournalKeyCreation::Allowed).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = std::fs::metadata(path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let reread = load_file_signer(
        &path,
        KeyFileScope::Protected,
        JournalKeyCreation::ExistingJournal,
    )
    .unwrap();
    assert_eq!(signer.key_id(), reread.key_id());

    for wide in [0o640u32, 0o644, 0o604] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(wide)).unwrap();
        assert_code(
            load_file_signer(&path, KeyFileScope::Protected, JournalKeyCreation::Allowed),
            "GRDR-UPDATER-0014",
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn key_file_gets_owner_only_acl_and_wider_acl_is_refused() {
    let root = make_dir("win-acl");
    let path = root.join("keys").join("slot-journal.key");
    let signer = load_file_signer(&path, KeyFileScope::User, JournalKeyCreation::Allowed).unwrap();
    verify_key_file_permissions(&path, KeyFileScope::User).unwrap();
    let reread = load_file_signer(
        &path,
        KeyFileScope::User,
        JournalKeyCreation::ExistingJournal,
    )
    .unwrap();
    assert_eq!(signer.key_id(), reread.key_id());

    let status = std::process::Command::new("icacls")
        .arg(&path)
        .args(["/grant", "*S-1-1-0:(R)"])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert_code(
        load_file_signer(&path, KeyFileScope::User, JournalKeyCreation::Allowed),
        "GRDR-UPDATER-0014",
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn unix_key_file_permissions_helper_agrees() {
    let root = make_dir("unix-helper");
    let path = root.join("keys").join("slot-journal.key");
    load_file_signer(&path, KeyFileScope::User, JournalKeyCreation::Allowed).unwrap();
    verify_key_file_permissions(&path, KeyFileScope::User).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn journal_signed_by_another_key_is_refused_and_active_slot_is_kept() {
    let root = make_dir("foreign");
    let owner = SigningKeypair::generate().unwrap();
    let mgr = SlotActivationManager::init_new(
        root.clone(),
        UpdateAuthority::SelfManaged,
        owner.clone(),
        "0.1.0",
        1,
        b"slot-a",
    )
    .unwrap();
    let active_before = mgr.active_slot().clone();
    drop(mgr);
    let journal_path = root.join("slots.journal.json");
    let journal_before = std::fs::read(&journal_path).unwrap();

    let intruder = SigningKeypair::generate().unwrap();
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

#[cfg(not(target_os = "macos"))]
#[test]
fn legacy_key_beside_the_journal_is_deleted_and_never_reused() {
    let root = make_dir("legacy");
    let legacy = root.join("slot-journal.key");
    let old = grdr_crypto::load_or_create_keypair(&legacy).unwrap();
    assert!(legacy.exists());
    assert_code(
        load_journal_signer(
            InstallProfile::User,
            &root,
            JournalKeyCreation::ExistingJournal,
        ),
        "GRDR-UPDATER-0014",
    );
    assert!(!legacy.exists(), "legacy key must be deleted, not migrated");
    let fresh =
        load_journal_signer(InstallProfile::User, &root, JournalKeyCreation::Allowed).unwrap();
    assert_ne!(old.key_id(), fresh.key_id());
    assert!(!legacy.exists());
    let _ = std::fs::remove_dir_all(&root);
}
