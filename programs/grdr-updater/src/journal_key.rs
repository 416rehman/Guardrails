// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Slot journal signer custody: one resolver finds the journal key in the host's hardware store
//! when it offers one, else in the owner-only key file in the updater's private `keys` folder
//! (`docs/design/22` section 7.4, `D-22`, `D-48`). Custody only ever moves from the file to the
//! store: a key file beside a store key is refused once journals exist.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_crypto::{
    KeyFileScope, SigningKeypair, Zeroizing, delete_private_key_file,
    read_existing_keypair_with_scope, sha256_hex, write_private_key_bytes_no_clobber,
};
use grdr_model::InstallProfile;
use grdr_os_keystore::device_keystore::{
    DeviceKeyBackendKind, DeviceKeyDescriptor, DeviceKeyError, DeviceKeyStore,
    sanitize_device_key_detail, usable_hardware_store,
};

use crate::error::UpdaterError;
use crate::fs_safe::{ensure_not_symlink, path_exists_nofollow};
use crate::journal_signer::JournalSigner;
use crate::signed_state::{present_journals, remove_signed_state};
use crate::state_lock::StateLock;
use crate::state_path::{plain_path, resolved_path};

const KEY_DIR: &str = "keys";
const KEY_FILE: &str = "slot-journal.key";
/// Store names are this prefix plus a digest of the install's `keys` folder, so each install
/// has its own store key, distinct from the device key's.
const STORE_LABEL_PREFIX: &str = "grdr-updater-journal-";
const STORE_LABEL_DIGEST_CHARS: usize = 16;
/// The precondition a Windows store reports when the host has no TPM.
const TPM_DEVICE_PRECONDITION: &str = "tpm_2_0_device";
/// Behind the `test-journal-key-store` feature: `none` makes the platform probe report no
/// hardware store, so tests that run the real binary never touch the host's TPM. A build without
/// the feature does not read it.
#[cfg(feature = "test-journal-key-store")]
pub const TEST_JOURNAL_KEY_STORE_ENV: &str = "GRDR_TEST_JOURNAL_KEY_STORE";

/// Where the slot journal key lives for one install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalKeyLocation {
    /// Owner-only key file, never beside the journals it signs.
    pub path: PathBuf,
    /// Who may own and read the file and the store key: the signed-in user, or SYSTEM/root.
    pub scope: KeyFileScope,
    /// The key's name in a hardware store, bound to this install's `keys` folder.
    pub store_label: String,
}

/// A hardware store that holds the journal key where it cannot be copied off the host.
#[derive(Clone)]
pub struct JournalKeyStore(Arc<dyn DeviceKeyStore>);

/// What the host's hardware store answered when the updater looked for it. Reasons are free of
/// local paths.
#[derive(Clone, Debug)]
pub enum JournalKeyStoreProbe {
    /// The store answered and keeps keys non-exportable.
    Ready(JournalKeyStore),
    /// This operating system has no hardware key store.
    NotOnThisHost,
    /// The host lacks what its store needs (a TPM device, an entitlement, a privilege), or the
    /// store answers with a fault, so a new journal key lives in the key file.
    /// `key_may_remain` is false when no store key can outlive the `keys` folder: the key is
    /// the sealed blob inside it, or the store never offered keys on this host.
    Unusable {
        reason: String,
        key_may_remain: bool,
    },
    /// The store is there but did not answer this time. It may hold the journal key, so the key
    /// file is never used in its place. `key_may_remain` is as for `Unusable`.
    NotAnswering {
        reason: String,
        key_may_remain: bool,
    },
}

/// How the resolver may use the store after the probe.
enum StoreUse<'s> {
    Ready(&'s JournalKeyStore),
    NotOnThisHost,
    /// Passed over for the key file; it may still hold the key that sealed existing journals.
    Unusable {
        reason: String,
    },
}

/// When a missing journal key may be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalKeyCreation {
    /// Create the key on first start, while no signed journal exists yet.
    FirstStart,
    /// The key must already exist; a missing key is a custody failure.
    ExistingOnly,
}

/// What uninstall removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalKeyRemoval {
    /// The state, the key file and any store key are gone.
    Complete,
    /// The state and the key file are gone, but the hardware store did not answer, so a
    /// journal key it holds is left behind.
    StoreNotChecked { reason: String },
}

/// Map the install profile to the key file location and the scope of the journal key.
#[must_use]
pub fn resolve_journal_key_location(
    profile: InstallProfile,
    state_root: &Path,
) -> JournalKeyLocation {
    let scope = match profile {
        InstallProfile::User => KeyFileScope::User,
        InstallProfile::Protected => KeyFileScope::Protected,
    };
    let keys_dir = keys_dir(state_root);
    JournalKeyLocation {
        path: keys_dir.join(KEY_FILE),
        scope,
        store_label: store_label(state_root),
    }
}

impl JournalKeyStore {
    #[must_use]
    pub fn new(store: Arc<dyn DeviceKeyStore>) -> Self {
        Self(store)
    }
}

impl std::fmt::Debug for JournalKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("JournalKeyStore")
            .field(&self.0.backend_kind())
            .finish()
    }
}

impl JournalKeyStoreProbe {
    /// Sort a failed probe into a host that cannot use its store and a store that did not answer.
    /// A store that answers with a fault is unusable, not retried: it would fail every start.
    #[must_use]
    pub fn from_store_error(error: &DeviceKeyError) -> Self {
        let reason = store_reason(error);
        let key_may_remain = key_may_remain_in_store(error);
        match error {
            DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::SoftwareFile,
                ..
            } => Self::NotOnThisHost,
            DeviceKeyError::PreconditionUnmet { .. } | DeviceKeyError::StoreFailed { .. } => {
                Self::Unusable {
                    reason,
                    key_may_remain,
                }
            }
            DeviceKeyError::Unavailable { .. } => Self::NotAnswering {
                reason,
                key_may_remain,
            },
        }
    }

    /// How the store may be used, or `GRDR-UPDATER-0021` when it did not answer.
    fn store_use(&self) -> Result<StoreUse<'_>, UpdaterError> {
        match self {
            Self::Ready(store) => Ok(StoreUse::Ready(store)),
            Self::NotOnThisHost => Ok(StoreUse::NotOnThisHost),
            Self::Unusable { reason, .. } => Ok(StoreUse::Unusable {
                reason: reason.clone(),
            }),
            Self::NotAnswering { reason, .. } => Err(UpdaterError::JournalKeyStoreUnavailable {
                detail: format!("open the journal key store: {reason}"),
            }),
        }
    }
}

/// Look for the host's hardware store for the journal key.
#[must_use]
pub fn platform_journal_key_store(state_root: &Path) -> JournalKeyStoreProbe {
    #[cfg(feature = "test-journal-key-store")]
    if std::env::var_os(TEST_JOURNAL_KEY_STORE_ENV).is_some_and(|value| value == "none") {
        return JournalKeyStoreProbe::NotOnThisHost;
    }
    match usable_hardware_store(&keys_dir(state_root)) {
        Ok(store) => JournalKeyStoreProbe::Ready(JournalKeyStore(Arc::from(store))),
        Err(error) => JournalKeyStoreProbe::from_store_error(&error),
    }
}

/// Load the slot journal signer for this install, creating it only on a first start.
///
/// A store key wins over a key file, and a key file beside it is refused once journals exist.
/// Without a store key an existing key file keeps signing once journals exist; before any journal
/// a usable store gets the key and a stray file is removed. A new key goes into the key file only
/// when the host cannot use its store. A store that did not answer is retried, never replaced by
/// the key file.
pub fn load_journal_signer(
    profile: InstallProfile,
    state_root: &Path,
    creation: JournalKeyCreation,
    probe: &JournalKeyStoreProbe,
) -> Result<JournalSigner, UpdaterError> {
    let store = probe.store_use()?;
    let location = resolve_journal_key_location(profile, state_root);
    let first_start =
        creation == JournalKeyCreation::FirstStart && present_journals(state_root)?.is_empty();
    let (existing, store) = find_journal_signer(&location, store, first_start)?;
    crate::legacy_key::retire_legacy_key(&plain_path(state_root), existing.as_ref())?;
    if let Some(signer) = existing {
        return Ok(signer);
    }
    if creation == JournalKeyCreation::ExistingOnly {
        return Err(custody_error(
            "journal key missing; only the updater's first start creates one".to_string(),
        ));
    }
    if !present_journals(state_root)?.is_empty() {
        return Err(custody_error(match store {
            StoreUse::Unusable { reason } => format!(
                "the hardware store that may hold the journal key is unusable here ({reason}); \
                 the signed journals are kept for that key"
            ),
            StoreUse::Ready(_) | StoreUse::NotOnThisHost => {
                "journal key missing while a signed journal exists; refusing to start over"
                    .to_string()
            }
        }));
    }
    create_journal_signer(&location, store)
}

/// Remove the journal key and the state it sealed, for uninstall.
///
/// Refuses while an updater holds the state. Journals and slot binaries go first and the key
/// last, so an interrupted removal never leaves journals behind without the key that sealed them.
/// The whole `keys` folder goes with the key, so a Linux TPM sealed blob is destroyed even when
/// the TPM did not answer, and the lock file goes last.
pub fn remove_journal_key(
    profile: InstallProfile,
    state_root: &Path,
    probe: &JournalKeyStoreProbe,
) -> Result<JournalKeyRemoval, UpdaterError> {
    let root = plain_path(state_root);
    let keys_dir = root.join(KEY_DIR);
    let location = resolve_journal_key_location(profile, state_root);
    let lock = if path_exists_nofollow(&root)? {
        ensure_not_symlink(&root)?;
        if path_exists_nofollow(&keys_dir)? {
            path_exists_nofollow(&location.path)?;
        }
        let lock = StateLock::acquire(&root)?;
        remove_signed_state(&root, &present_journals(&root)?)?;
        Some(lock)
    } else {
        None
    };
    let store_res = match probe {
        JournalKeyStoreProbe::Ready(store) => {
            match store.0.delete_key(&location.store_label, location.scope) {
                Ok(()) => Ok(JournalKeyRemoval::Complete),
                Err(ref error)
                    if not_answering(error)
                        && store.0.backend_kind() == DeviceKeyBackendKind::LinuxTpm2 =>
                {
                    Ok(JournalKeyRemoval::Complete)
                }
                Err(ref error) if not_answering(error) => Ok(JournalKeyRemoval::StoreNotChecked {
                    reason: store_reason(error),
                }),
                Err(ref error) => Err(store_error("remove journal key from the store", error)),
            }
        }
        JournalKeyStoreProbe::NotOnThisHost => Ok(JournalKeyRemoval::Complete),
        JournalKeyStoreProbe::Unusable {
            key_may_remain: false,
            ..
        }
        | JournalKeyStoreProbe::NotAnswering {
            key_may_remain: false,
            ..
        } => Ok(JournalKeyRemoval::Complete),
        JournalKeyStoreProbe::Unusable { reason, .. }
        | JournalKeyStoreProbe::NotAnswering { reason, .. } => {
            Ok(JournalKeyRemoval::StoreNotChecked {
                reason: reason.clone(),
            })
        }
    };
    let cleanup_res = match lock {
        Some(lock) => remove_key_artifacts(lock, &location.path, &keys_dir),
        None => Ok(()),
    };
    match (store_res, cleanup_res) {
        (Ok(removal), Ok(())) => Ok(removal),
        (Err(err), _) | (Ok(_), Err(err)) => Err(err),
    }
}

fn remove_key_artifacts(
    lock: StateLock,
    key_path: &Path,
    keys_dir: &Path,
) -> Result<(), UpdaterError> {
    delete_private_key_file(key_path)
        .map_err(|e| custody_error(format!("remove journal key file: {e}")))?;
    remove_keys_dir(keys_dir)?;
    lock.remove()
}

/// Load or create the signer in an owner-only key file, refusing wider permissions.
pub fn load_file_signer(
    location: &JournalKeyLocation,
    creation: JournalKeyCreation,
) -> Result<SigningKeypair, UpdaterError> {
    if let Some(signer) = read_key_file(location)? {
        return Ok(signer);
    }
    if creation == JournalKeyCreation::ExistingOnly {
        return Err(custody_error(
            "journal key file missing; only the updater's first start creates one".to_string(),
        ));
    }
    let signer = SigningKeypair::generate()
        .map_err(|e| custody_error(format!("generate journal key: {e}")))?;
    let seed_b64 = Zeroizing::new(signer.seed_b64());
    let written =
        write_private_key_bytes_no_clobber(&location.path, seed_b64.as_bytes(), location.scope)
            .map_err(|e| custody_error(format!("write journal key: {e}")))?;
    if written {
        return Ok(signer);
    }
    read_key_file(location)?
        .ok_or_else(|| custody_error("journal key vanished after concurrent create".to_string()))
}

/// The journal key that already exists, and how a new key may use the store; never creates one.
///
/// A store the host cannot use is passed over for the key file. A store that does not answer is
/// a retryable failure even on a first start, since an earlier start may have left a key in it.
fn find_journal_signer<'s>(
    location: &JournalKeyLocation,
    store: StoreUse<'s>,
    first_start: bool,
) -> Result<(Option<JournalSigner>, StoreUse<'s>), UpdaterError> {
    let StoreUse::Ready(store) = store else {
        return Ok((read_key_file(location)?.map(Into::into), store));
    };
    match store
        .0
        .load_existing_key(&location.store_label, location.scope)
    {
        Ok(Some(descriptor)) => {
            refuse_file_beside_store_key(location, first_start)?;
            let signer = store_signer(store, location, descriptor)?;
            Ok((Some(signer), StoreUse::Ready(store)))
        }
        Ok(None) if first_start => {
            remove_stray_key_file(location)?;
            Ok((None, StoreUse::Ready(store)))
        }
        Ok(None) => Ok((
            read_key_file(location)?.map(Into::into),
            StoreUse::Ready(store),
        )),
        Err(error @ DeviceKeyError::PreconditionUnmet { .. }) => Ok((
            read_key_file(location)?.map(Into::into),
            StoreUse::Unusable {
                reason: store_reason(&error),
            },
        )),
        Err(error) => Err(store_error("open journal key in the store", &error)),
    }
}

/// A store key is never paired with a key file: once journals exist the file is refused, since
/// anyone able to write the `keys` folder could have planted it to downgrade custody.
fn refuse_file_beside_store_key(
    location: &JournalKeyLocation,
    first_start: bool,
) -> Result<(), UpdaterError> {
    if !first_start && path_exists_nofollow(&location.path)? {
        return Err(custody_error(
            "a journal key file sits beside the journal key in the hardware store; custody only \
             moves from the file to hardware, so the file is refused"
                .to_string(),
        ));
    }
    remove_stray_key_file(location)
}

/// Before any journal a key file has sealed nothing, so it gives way to the store key.
fn remove_stray_key_file(location: &JournalKeyLocation) -> Result<(), UpdaterError> {
    if !path_exists_nofollow(&location.path)? {
        return Ok(());
    }
    tracing::warn!("removing a journal key file left before any journal; the store keeps the key");
    delete_private_key_file(&location.path)
        .map_err(|e| custody_error(format!("remove stray journal key file: {e}")))
}

/// Create the key in the store, or in the key file when the host cannot use the store.
///
/// A store can keep the key and then fail (a TPM that stops answering between sealing and
/// loading), so a failed create looks again before anything falls back to the file.
fn create_journal_signer(
    location: &JournalKeyLocation,
    store: StoreUse<'_>,
) -> Result<JournalSigner, UpdaterError> {
    let StoreUse::Ready(store) = store else {
        if let StoreUse::Unusable { reason } = store {
            tracing::info!(%reason, "the hardware store is unusable here; using the key file");
        }
        return load_file_signer(location, JournalKeyCreation::FirstStart).map(Into::into);
    };
    let error = match store
        .0
        .load_or_create_key(&location.store_label, location.scope)
    {
        Ok(descriptor) => return store_signer(store, location, descriptor),
        Err(error) => error,
    };
    let host_cannot_use = matches!(error, DeviceKeyError::PreconditionUnmet { .. });
    match store
        .0
        .load_existing_key(&location.store_label, location.scope)
    {
        Ok(Some(descriptor)) => store_signer(store, location, descriptor),
        Ok(None) | Err(DeviceKeyError::PreconditionUnmet { .. }) if host_cannot_use => {
            tracing::info!(
                reason = %store_reason(&error),
                "the hardware store cannot create the journal key here; using the key file"
            );
            load_file_signer(location, JournalKeyCreation::FirstStart).map(Into::into)
        }
        Ok(None) | Err(DeviceKeyError::PreconditionUnmet { .. }) => {
            Err(store_error("create journal key in the store", &error))
        }
        Err(recheck) => Err(store_error("open journal key in the store", &recheck)),
    }
}

fn store_signer(
    store: &JournalKeyStore,
    location: &JournalKeyLocation,
    descriptor: DeviceKeyDescriptor,
) -> Result<JournalSigner, UpdaterError> {
    JournalSigner::in_store(
        Arc::clone(&store.0),
        location.store_label.clone(),
        location.scope,
        descriptor,
    )
}

/// Read the key file if it exists, refusing one anyone else can read or replace.
pub(crate) fn read_key_file(
    location: &JournalKeyLocation,
) -> Result<Option<SigningKeypair>, UpdaterError> {
    read_existing_keypair_with_scope(&location.path, location.scope)
        .map_err(|e| custody_error(format!("verify journal key file: {e}")))
}

fn remove_keys_dir(dir: &Path) -> Result<(), UpdaterError> {
    match std::fs::remove_dir_all(dir) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(custody_error(format!("remove journal key folder: {error}")))
        }
        _ => Ok(()),
    }
}

/// Whether a store key could outlive the `keys` folder after this probe failure. A Linux TPM key
/// is the sealed blob in that folder, and a missing TPM or keychain entitlement means the store
/// never held a key on this host.
fn key_may_remain_in_store(error: &DeviceKeyError) -> bool {
    match error {
        DeviceKeyError::Unavailable { backend, .. } => *backend != DeviceKeyBackendKind::LinuxTpm2,
        DeviceKeyError::PreconditionUnmet {
            backend,
            precondition,
            ..
        } => match backend {
            DeviceKeyBackendKind::LinuxTpm2 | DeviceKeyBackendKind::MacOsSecureEnclave => false,
            DeviceKeyBackendKind::WindowsCngTpm => precondition != TPM_DEVICE_PRECONDITION,
            DeviceKeyBackendKind::SoftwareFile => true,
        },
        DeviceKeyError::StoreFailed { .. } => true,
    }
}

/// Whether the store failed to answer rather than reporting a broken key.
pub(crate) const fn not_answering(error: &DeviceKeyError) -> bool {
    matches!(
        error,
        DeviceKeyError::Unavailable { .. } | DeviceKeyError::PreconditionUnmet { .. }
    )
}

/// A store that did not answer is retried; any other store failure is a custody failure.
pub(crate) fn store_error(action: &str, error: &DeviceKeyError) -> UpdaterError {
    let detail = format!("{action}: {}", store_reason(error));
    if not_answering(error) {
        UpdaterError::JournalKeyStoreUnavailable { detail }
    } else {
        custody_error(detail)
    }
}

fn store_reason(error: &DeviceKeyError) -> String {
    sanitize_device_key_detail(&error.to_string())
}

/// The resolved path names the install the same way on every start, whichever spelling of the
/// path the caller passed.
fn store_label(state_root: &Path) -> String {
    let canonical = resolved_path(&plain_path(state_root));
    let digest = sha256_hex(canonical.join(KEY_DIR).to_string_lossy().as_bytes());
    let short: String = digest.chars().take(STORE_LABEL_DIGEST_CHARS).collect();
    format!("{STORE_LABEL_PREFIX}{short}")
}

fn keys_dir(state_root: &Path) -> PathBuf {
    plain_path(state_root).join(KEY_DIR)
}

pub(crate) fn custody_error(detail: String) -> UpdaterError {
    UpdaterError::JournalKeyCustody { detail }
}
