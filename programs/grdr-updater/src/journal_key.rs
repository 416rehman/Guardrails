// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Slot journal signer custody: one resolver maps the install profile to where the key lives
//! (`docs/design/22`, `docs/design/24`).

use std::future::Future;
use std::path::{Path, PathBuf};

use grdr_crypto::{
    KeyFileScope, SigningKeypair, Zeroizing, constant_time_eq, delete_private_key_file,
    fill_random, read_existing_keypair_with_scope, sha256_hex, write_private_key_bytes_no_clobber,
};
use grdr_identity::keystore::OsKeystore;
use grdr_identity::secret_store::SecretStore;
use grdr_model::InstallProfile;

use crate::error::UpdaterError;

const KEY_DIR: &str = "keys";
const KEY_FILE: &str = "slot-journal.key";
const KEYSTORE_DIR: &str = "journal-keystore";
const KEYSTORE_NAMESPACE: &str = "grdr-updater";
const KEYSTORE_ENTROPY: &[u8] = b"grdr-updater-slot-journal-v1";
const KEY_ID_PREFIX: &str = "slot-journal-";
const KEY_ID_DIGEST_CHARS: usize = 32;
const SEED_LEN: usize = 32;

/// Per-user installs hold the key in the OS key store where the platform has a persistent one.
const USER_PROFILE_USES_OS_KEYSTORE: bool = cfg!(any(windows, target_os = "macos"));

/// Where the slot journal signer is held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalKeyLocation {
    /// Owner-only key file in the updater's private key directory.
    OwnerOnlyFile { path: PathBuf, scope: KeyFileScope },
    /// OS key store entry under the updater's identity.
    OsKeystore { vault_dir: PathBuf, key_id: String },
}

/// Whether a missing key may be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalKeyCreation {
    /// No signed journal exists yet, so a new key can be created.
    Allowed,
    /// A signed journal exists; a missing key is a custody failure, never a fresh start.
    ExistingJournal,
}

/// Map the install profile to the one place the slot journal key lives.
#[must_use]
pub fn resolve_journal_key_location(
    profile: InstallProfile,
    state_root: &Path,
) -> JournalKeyLocation {
    match profile {
        InstallProfile::User if USER_PROFILE_USES_OS_KEYSTORE => JournalKeyLocation::OsKeystore {
            vault_dir: state_root.join(KEYSTORE_DIR),
            key_id: keystore_key_id(state_root),
        },
        InstallProfile::User => JournalKeyLocation::OwnerOnlyFile {
            path: state_root.join(KEY_DIR).join(KEY_FILE),
            scope: KeyFileScope::User,
        },
        InstallProfile::Protected => JournalKeyLocation::OwnerOnlyFile {
            path: state_root.join(KEY_DIR).join(KEY_FILE),
            scope: KeyFileScope::Protected,
        },
    }
}

/// Load the slot journal signer for this install, creating it only when allowed.
pub fn load_journal_signer(
    profile: InstallProfile,
    state_root: &Path,
    creation: JournalKeyCreation,
) -> Result<SigningKeypair, UpdaterError> {
    remove_legacy_key_file(state_root)?;
    let canonical_root = std::fs::canonicalize(state_root)
        .map_err(|e| custody_error(format!("resolve updater state root: {e}")))?;
    match resolve_journal_key_location(profile, &canonical_root) {
        JournalKeyLocation::OwnerOnlyFile { path, scope } => {
            load_file_signer(&path, scope, creation)
        }
        JournalKeyLocation::OsKeystore { vault_dir, key_id } => {
            let store = OsKeystore::open_platform(
                Some(vault_dir),
                KEYSTORE_ENTROPY.to_vec(),
                KEYSTORE_NAMESPACE,
            )
            .map_err(|e| custody_error(format!("open OS key store: {e}")))?;
            load_store_signer(&store, &key_id, creation)
        }
    }
}

/// Load or create the signer in an owner-only key file, refusing wider permissions.
pub fn load_file_signer(
    path: &Path,
    scope: KeyFileScope,
    creation: JournalKeyCreation,
) -> Result<SigningKeypair, UpdaterError> {
    if let Some(signer) = read_file_signer(path, scope)? {
        return Ok(signer);
    }
    require_creation_allowed(creation)?;
    let signer = SigningKeypair::generate()
        .map_err(|e| custody_error(format!("generate journal key: {e}")))?;
    let seed_b64 = Zeroizing::new(signer.seed_b64());
    let written = write_private_key_bytes_no_clobber(path, seed_b64.as_bytes(), scope)
        .map_err(|e| custody_error(format!("write journal key: {e}")))?;
    if written {
        return Ok(signer);
    }
    read_file_signer(path, scope)?
        .ok_or_else(|| custody_error("journal key vanished after concurrent create".to_string()))
}

/// Load or create the signer in an OS key store entry.
pub fn load_store_signer<S: SecretStore + ?Sized>(
    store: &S,
    key_id: &str,
    creation: JournalKeyCreation,
) -> Result<SigningKeypair, UpdaterError> {
    if let Some(seed) = block_on(store.load_secret(key_id))?
        .map_err(|e| custody_error(format!("read OS key store: {e}")))?
    {
        return signer_from_seed(&seed);
    }
    require_creation_allowed(creation)?;
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    fill_random(&mut *seed).map_err(|e| custody_error(format!("generate journal key: {e}")))?;
    block_on(async {
        store.store_secret(key_id, &*seed).await?;
        store.load_secret(key_id).await
    })?
    .map_err(|e| custody_error(format!("write OS key store: {e}")))?
    .filter(|readback| constant_time_eq(readback.as_slice(), &*seed))
    .ok_or_else(|| custody_error("OS key store readback mismatch after write".to_string()))?;
    Ok(SigningKeypair::from_seed(*seed))
}

fn read_file_signer(
    path: &Path,
    scope: KeyFileScope,
) -> Result<Option<SigningKeypair>, UpdaterError> {
    read_existing_keypair_with_scope(path, scope)
        .map_err(|e| custody_error(format!("verify journal key file: {e}")))
}

fn signer_from_seed(seed: &[u8]) -> Result<SigningKeypair, UpdaterError> {
    let raw: [u8; SEED_LEN] = seed
        .try_into()
        .map_err(|_| custody_error("OS key store entry is not a journal key".to_string()))?;
    let raw = Zeroizing::new(raw);
    Ok(SigningKeypair::from_seed(*raw))
}

fn require_creation_allowed(creation: JournalKeyCreation) -> Result<(), UpdaterError> {
    match creation {
        JournalKeyCreation::Allowed => Ok(()),
        JournalKeyCreation::ExistingJournal => Err(custody_error(
            "journal key missing while a signed journal exists; refusing to start over".to_string(),
        )),
    }
}

/// Pre-GA installs kept the key beside the journal; it is deleted, never migrated.
fn remove_legacy_key_file(state_root: &Path) -> Result<(), UpdaterError> {
    delete_private_key_file(&state_root.join(KEY_FILE))
        .map_err(|e| custody_error(format!("remove legacy journal key: {e}")))
}

fn keystore_key_id(state_root: &Path) -> String {
    let digest = sha256_hex(state_root.to_string_lossy().as_bytes());
    let short = digest.get(..KEY_ID_DIGEST_CHARS).unwrap_or(&digest);
    format!("{KEY_ID_PREFIX}{short}")
}

fn custody_error(detail: String) -> UpdaterError {
    UpdaterError::JournalKeyCustody { detail }
}

fn block_on<F: Future>(fut: F) -> Result<F::Output, UpdaterError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(custody_error(
            "journal key store must be opened outside an async runtime".to_string(),
        ));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| custody_error(format!("start key store runtime: {e}")))?;
    Ok(runtime.block_on(fut))
}
