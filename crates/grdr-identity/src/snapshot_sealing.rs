// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Local sealing key resolution for persisted daemon state snapshots.

use std::future::Future;
use std::io::ErrorKind;
use std::path::Path;

use grdr_crypto::{
    AeadKey, KeyFileScope, constant_time_eq, fill_random, read_verified_key_bytes,
    write_private_key_bytes_no_clobber,
};
use zeroize::Zeroizing;

use crate::IdentityError;
use crate::keystore::OsKeystore;
#[cfg(windows)]
use crate::secret_store::DpapiSecretStore;
use crate::secret_store::{SecretStore, SecretStoreKind};

const SEALING_KEY_LEN: usize = 32;
const SNAPSHOT_KEYSTORE_ENTROPY: &[u8] = b"grdr-daemon-snapshot-seal-v1";
const SNAPSHOT_KEYSTORE_NAMESPACE: &str = "grdr-daemon-snapshot";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealingKeyCustody {
    OsKeystore(SecretStoreKind),
    SealedKeyFile,
}

#[derive(Clone)]
pub struct SnapshotSealingKey {
    pub key: AeadKey,
    pub custody: SealingKeyCustody,
}

#[derive(Debug, Clone, Copy)]
pub struct SnapshotSealingRequest<'a> {
    pub vault_dir: &'a Path,
    pub fallback_key_path: &'a Path,
    pub key_id: &'a str,
    pub key_scope: KeyFileScope,
    pub create_if_missing: bool,
}

impl std::fmt::Debug for SnapshotSealingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotSealingKey")
            .field("custody", &self.custody)
            .finish_non_exhaustive()
    }
}

pub fn resolve_snapshot_sealing_key(
    req: SnapshotSealingRequest<'_>,
) -> Result<Option<SnapshotSealingKey>, IdentityError> {
    if req.key_id.trim().is_empty() {
        return Err(IdentityError::SecretStore(
            "snapshot sealing key identifier cannot be empty".to_owned(),
        ));
    }

    let fallback_exists = fallback_key_exists(req.fallback_key_path)?;
    if platform_uses_persistent_os_keystore()
        && let Some(os_key) = load_existing_persistent_os_key(req, fallback_exists)?
    {
        if fallback_exists {
            return Err(IdentityError::SecretStore(
                "conflicting OS keystore and fallback snapshot sealing key present".to_owned(),
            ));
        }
        return Ok(Some(os_key));
    }

    if fallback_exists {
        let file_key = read_fallback_key(req.fallback_key_path, req.key_scope)?;
        return Ok(Some(SnapshotSealingKey {
            key: file_key,
            custody: SealingKeyCustody::SealedKeyFile,
        }));
    }

    if !req.create_if_missing {
        return Ok(None);
    }

    if platform_uses_persistent_os_keystore()
        && let Some(os_key) = create_persistent_os_key(req)?
    {
        return Ok(Some(os_key));
    }

    let fallback_key = create_or_read_fallback_key(req.fallback_key_path, req.key_scope)?;
    Ok(Some(SnapshotSealingKey {
        key: fallback_key,
        custody: SealingKeyCustody::SealedKeyFile,
    }))
}

/// Deletes the sealing key from the OS keystore and the fallback key file. A key that is already
/// gone is not an error.
#[cfg(any(test, feature = "test-support"))]
pub fn delete_snapshot_sealing_key(req: SnapshotSealingRequest<'_>) -> Result<(), IdentityError> {
    if platform_uses_persistent_os_keystore() {
        let store = OsKeystore::open_platform(
            Some(req.vault_dir.to_path_buf()),
            SNAPSHOT_KEYSTORE_ENTROPY.to_vec(),
            SNAPSHOT_KEYSTORE_NAMESPACE,
        )?;
        block_on_identity(store.delete_secret(req.key_id))??;
    }
    match std::fs::remove_file(req.fallback_key_path) {
        Err(err) if err.kind() != ErrorKind::NotFound => Err(IdentityError::SecretStore(format!(
            "delete fallback snapshot sealing key: {err}"
        ))),
        _ => Ok(()),
    }
}

fn fallback_key_exists(path: &Path) -> Result<bool, IdentityError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(IdentityError::SecretStore(format!(
            "inspect fallback snapshot sealing key: {err}"
        ))),
    }
}

fn read_fallback_key(path: &Path, scope: KeyFileScope) -> Result<AeadKey, IdentityError> {
    let raw = read_verified_key_bytes(path, SEALING_KEY_LEN, scope)
        .map_err(|e| IdentityError::SecretStore(format!("verify snapshot sealing key: {e}")))?
        .ok_or_else(|| {
            IdentityError::SecretStore("snapshot sealing key missing on disk".to_owned())
        })?;
    aead_from_slice(&raw)
}

fn create_or_read_fallback_key(path: &Path, scope: KeyFileScope) -> Result<AeadKey, IdentityError> {
    let raw = generate_key_bytes()?;
    let created = write_private_key_bytes_no_clobber(path, &*raw, scope)
        .map_err(|e| IdentityError::SecretStore(format!("persist snapshot sealing key: {e}")))?;
    if created {
        return aead_from_slice(&*raw);
    }
    read_fallback_key(path, scope)
}

fn load_existing_persistent_os_key(
    req: SnapshotSealingRequest<'_>,
    fallback_exists: bool,
) -> Result<Option<SnapshotSealingKey>, IdentityError> {
    #[cfg(not(target_os = "macos"))]
    let _ = fallback_exists;
    #[cfg(windows)]
    {
        let store = DpapiSecretStore::open_readonly(
            req.vault_dir.to_path_buf(),
            SNAPSHOT_KEYSTORE_ENTROPY.to_vec(),
        );
        match store.load_secret_readonly(req.key_id)? {
            Some(secret) => Ok(Some(SnapshotSealingKey {
                key: aead_from_slice(&secret)?,
                custody: SealingKeyCustody::OsKeystore(SecretStoreKind::Win32Dpapi),
            })),
            None => Ok(None),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let store = OsKeystore::open_platform(
            Some(req.vault_dir.to_path_buf()),
            SNAPSHOT_KEYSTORE_ENTROPY.to_vec(),
            SNAPSHOT_KEYSTORE_NAMESPACE,
        )?;
        match block_on_identity(store.load_secret(req.key_id))? {
            Ok(Some(secret)) => Ok(Some(SnapshotSealingKey {
                key: aead_from_slice(&secret)?,
                custody: SealingKeyCustody::OsKeystore(SecretStoreKind::MacOsKeychain),
            })),
            Ok(None) => Ok(None),
            // An unreadable Keychain (a root daemon may have no default keychain) is harmless
            // when the key file is in use or no sealed state is kept; otherwise it may hold the key.
            Err(_) if fallback_exists || req.create_if_missing => Ok(None),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = req;
        Ok(None)
    }
}

fn create_persistent_os_key(
    req: SnapshotSealingRequest<'_>,
) -> Result<Option<SnapshotSealingKey>, IdentityError> {
    let store = OsKeystore::open_platform(
        Some(req.vault_dir.to_path_buf()),
        SNAPSHOT_KEYSTORE_ENTROPY.to_vec(),
        SNAPSHOT_KEYSTORE_NAMESPACE,
    )?;
    let kind = store.store_kind();
    let strict_os_store = matches!(store, OsKeystore::Win32Dpapi(_));
    let raw = generate_key_bytes()?;
    let stored = block_on_identity(async {
        store.store_secret(req.key_id, &*raw).await?;
        let readback = store.load_secret(req.key_id).await?;
        let matches = readback
            .as_ref()
            .is_some_and(|bytes| constant_time_eq(bytes.as_slice(), &*raw));
        if !matches {
            let _ = store.delete_secret(req.key_id).await;
            return Err(IdentityError::SecretStore(
                "OS keystore secret verification mismatch after write".to_owned(),
            ));
        }
        Ok(())
    })?;
    match stored {
        Ok(()) => Ok(Some(SnapshotSealingKey {
            key: aead_from_slice(&*raw)?,
            custody: SealingKeyCustody::OsKeystore(kind),
        })),
        Err(err) => {
            if strict_os_store {
                Err(err)
            } else {
                Ok(None)
            }
        }
    }
}

const fn platform_uses_persistent_os_keystore() -> bool {
    cfg!(windows) || cfg!(target_os = "macos")
}

fn generate_key_bytes() -> Result<Zeroizing<[u8; SEALING_KEY_LEN]>, IdentityError> {
    let mut raw = Zeroizing::new([0u8; SEALING_KEY_LEN]);
    fill_random(&mut *raw)
        .map_err(|e| IdentityError::SecretStore(format!("generate snapshot sealing key: {e}")))?;
    Ok(raw)
}

fn aead_from_slice(bytes: &[u8]) -> Result<AeadKey, IdentityError> {
    AeadKey::try_from_slice(bytes)
        .map_err(|e| IdentityError::SecretStore(format!("invalid snapshot sealing key: {e}")))
}

fn block_on_identity<F>(fut: F) -> Result<F::Output, IdentityError>
where
    F: Future,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
            return Err(IdentityError::SecretStore(
                "cannot resolve snapshot keystore on single-threaded Tokio runtime".to_owned(),
            ));
        }
        return Ok(tokio::task::block_in_place(|| handle.block_on(fut)));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| IdentityError::SecretStore(format!("build keystore runtime: {e}")))?;
    Ok(runtime.block_on(fut))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_and_reloads_persistent_snapshot_sealing_key_without_recreation() {
        let root = std::env::temp_dir().join(format!(
            "grdr-snapshot-seal-key-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let vault_dir = root.join("snapshot-keystore");
        let fallback = root.join("snapshot-sealing.key");
        let key_id = format!("snapshot-seal-{}", uuid::Uuid::now_v7().simple());

        let readonly_missing = resolve_snapshot_sealing_key(SnapshotSealingRequest {
            vault_dir: &vault_dir,
            fallback_key_path: &fallback,
            key_id: &key_id,
            key_scope: KeyFileScope::User,
            create_if_missing: false,
        })
        .unwrap();
        assert!(readonly_missing.is_none());
        assert!(!vault_dir.exists());
        assert!(!fallback.exists());

        let created = resolve_snapshot_sealing_key(SnapshotSealingRequest {
            vault_dir: &vault_dir,
            fallback_key_path: &fallback,
            key_id: &key_id,
            key_scope: KeyFileScope::User,
            create_if_missing: true,
        })
        .unwrap()
        .expect("sealing key created");
        #[cfg(windows)]
        assert_eq!(
            created.custody,
            SealingKeyCustody::OsKeystore(SecretStoreKind::Win32Dpapi)
        );
        #[cfg(target_os = "linux")]
        assert_eq!(created.custody, SealingKeyCustody::SealedKeyFile);

        let reloaded = resolve_snapshot_sealing_key(SnapshotSealingRequest {
            vault_dir: &vault_dir,
            fallback_key_path: &fallback,
            key_id: &key_id,
            key_scope: KeyFileScope::User,
            create_if_missing: false,
        })
        .unwrap()
        .expect("sealing key reloaded");
        assert_eq!(reloaded.custody, created.custody);

        let tok = grdr_crypto::seal_token(&created.key, "test.seal.v1", b"aad", b"hello").unwrap();
        let plain = grdr_crypto::open_token(&reloaded.key, "test.seal.v1", b"aad", &tok).unwrap();
        assert_eq!(plain, b"hello");

        #[cfg(windows)]
        {
            // A planted fallback key file must not override or coexist silently with Win32 DPAPI custody.
            grdr_crypto::write_private_key_bytes_no_clobber(
                &fallback,
                &[7u8; 32],
                KeyFileScope::User,
            )
            .unwrap();
            let err = resolve_snapshot_sealing_key(SnapshotSealingRequest {
                vault_dir: &vault_dir,
                fallback_key_path: &fallback,
                key_id: &key_id,
                key_scope: KeyFileScope::User,
                create_if_missing: false,
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("conflicting OS keystore"),
                "expected conflicting OS keystore error"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deleted_snapshot_sealing_key_no_longer_resolves() {
        let root = std::env::temp_dir().join(format!(
            "grdr-snapshot-seal-delete-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let vault_dir = root.join("snapshot-keystore");
        let fallback = root.join("snapshot-sealing.key");
        let key_id = format!("snapshot-seal-{}", uuid::Uuid::now_v7().simple());
        let request = |create_if_missing| SnapshotSealingRequest {
            vault_dir: &vault_dir,
            fallback_key_path: &fallback,
            key_id: &key_id,
            key_scope: KeyFileScope::User,
            create_if_missing,
        };
        assert!(
            resolve_snapshot_sealing_key(request(true))
                .unwrap()
                .is_some()
        );

        delete_snapshot_sealing_key(request(false)).unwrap();
        assert!(
            resolve_snapshot_sealing_key(request(false))
                .unwrap()
                .is_none()
        );
        delete_snapshot_sealing_key(request(false)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prefers_existing_fallback_key_file_and_checks_length() {
        let root = std::env::temp_dir().join(format!(
            "grdr-snapshot-fallback-key-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let vault_dir = root.join("snapshot-keystore");
        let fallback = root.join("snapshot-sealing.key");
        grdr_crypto::write_private_key_bytes_no_clobber(
            &fallback,
            b"short-key",
            KeyFileScope::User,
        )
        .unwrap();

        let err = resolve_snapshot_sealing_key(SnapshotSealingRequest {
            vault_dir: &vault_dir,
            fallback_key_path: &fallback,
            key_id: "snapshot-seal-bad-len",
            key_scope: KeyFileScope::User,
            create_if_missing: true,
        })
        .unwrap_err();
        assert!(
            matches!(err, IdentityError::SecretStore(_)),
            "expected SecretStore error"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn single_thread_tokio_runtime_returns_error_without_panicking() {
        let err = block_on_identity(async { 1u8 }).unwrap_err();
        assert!(
            err.to_string().contains("single-threaded Tokio runtime"),
            "expected single-threaded Tokio runtime error"
        );
    }

    #[cfg(windows)]
    #[test]
    fn readonly_dpapi_load_rejects_weakened_vault_dacl() {
        let root = std::env::temp_dir().join(format!(
            "grdr-snapshot-dacl-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let vault_dir = root.join("snapshot-keystore");
        let fallback = root.join("snapshot-sealing.key");
        let key_id = format!("snapshot-seal-dacl-{}", uuid::Uuid::now_v7().simple());

        let created = resolve_snapshot_sealing_key(SnapshotSealingRequest {
            vault_dir: &vault_dir,
            fallback_key_path: &fallback,
            key_id: &key_id,
            key_scope: KeyFileScope::User,
            create_if_missing: true,
        })
        .unwrap();
        assert!(created.is_some());

        let status = std::process::Command::new("icacls")
            .arg(&vault_dir)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)R")
            .status()
            .expect("run icacls");
        assert!(status.success(), "icacls /grant failed: {status}");

        let err = resolve_snapshot_sealing_key(SnapshotSealingRequest {
            vault_dir: &vault_dir,
            fallback_key_path: &fallback,
            key_id: &key_id,
            key_scope: KeyFileScope::User,
            create_if_missing: false,
        })
        .unwrap_err();
        assert!(
            matches!(err, IdentityError::SecretStore(_))
                && err.to_string().contains("broad or non-owner SID"),
            "expected broad or non-owner SID error"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
