// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Software file-backed device key store with owner-only file permissions.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{
    KeyFileScope, SigningKeypair, delete_private_key_file, load_or_create_keypair_with_scope,
    read_existing_keypair_with_scope,
};

use crate::device_keystore::{
    DeviceKeyAlgorithm, DeviceKeyBackendKind, DeviceKeyDescriptor, DeviceKeyError, DeviceKeyStore,
    KeyCustodyTier, KeyExportPolicy, compute_device_key_id, domain_separated_device_message,
    validate_key_label, verify_device_signature,
};

pub struct SoftwareDeviceKeyStore {
    state_dir: PathBuf,
}

impl SoftwareDeviceKeyStore {
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
        }
    }

    fn key_path(&self, label: &str) -> Result<PathBuf, DeviceKeyError> {
        let safe_label = validate_key_label(label)?;
        Ok(self.state_dir.join(format!("{safe_label}.key")))
    }
}

impl DeviceKeyStore for SoftwareDeviceKeyStore {
    fn backend_kind(&self) -> DeviceKeyBackendKind {
        DeviceKeyBackendKind::SoftwareFile
    }

    fn custody_tier(&self) -> KeyCustodyTier {
        KeyCustodyTier::SoftwareFallback
    }

    fn export_policy(&self) -> KeyExportPolicy {
        KeyExportPolicy::OwnerOnlyFileBacked
    }

    fn probe_availability(&self) -> Result<(), DeviceKeyError> {
        Ok(())
    }

    fn load_or_create_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
        let path = self.key_path(label)?;
        let kp = load_or_create_keypair_with_scope(&path, scope)?;
        Ok(describe_file_key(&kp))
    }

    fn load_existing_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<Option<DeviceKeyDescriptor>, DeviceKeyError> {
        let path = self.key_path(label)?;
        Ok(read_existing_keypair_with_scope(&path, scope)?.map(|kp| describe_file_key(&kp)))
    }

    fn sign(
        &self,
        label: &str,
        scope: KeyFileScope,
        domain: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, DeviceKeyError> {
        let path = self.key_path(label)?;
        let kp = read_existing_keypair_with_scope(&path, scope)?.ok_or_else(|| {
            DeviceKeyError::StoreFailed {
                detail: "software device key file missing during sign".into(),
            }
        })?;
        let payload = domain_separated_device_message(domain, message);
        Ok(kp.sign_ed25519_raw(&payload).to_vec())
    }

    fn verify(
        &self,
        public_key: &[u8],
        algorithm: DeviceKeyAlgorithm,
        domain: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, DeviceKeyError> {
        verify_device_signature(public_key, algorithm, domain, message, signature)
    }

    fn delete_key(&self, label: &str, _scope: KeyFileScope) -> Result<(), DeviceKeyError> {
        let path = self.key_path(label)?;
        delete_private_key_file(&path).map_err(Into::into)
    }
}

fn describe_file_key(kp: &SigningKeypair) -> DeviceKeyDescriptor {
    let pub_bytes = kp.public_key_bytes();
    DeviceKeyDescriptor {
        key_id: compute_device_key_id(&pub_bytes),
        custody_tier: KeyCustodyTier::SoftwareFallback,
        backend: DeviceKeyBackendKind::SoftwareFile,
        algorithm: DeviceKeyAlgorithm::Ed25519,
        key_protection: KeyCustodyTier::SoftwareFallback
            .status_protection_label()
            .to_string(),
        public_key_b64: B64.encode(pub_bytes),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn software_store_roundtrips_and_fails_on_wide_permissions() {
        let nonce = grdr_crypto::random_bytes_16().unwrap_or([5u8; 16]);
        let dir = std::env::temp_dir().join(format!(
            "grdr-sw-keystore-{}",
            grdr_crypto::encode_lower_hex(&nonce)
        ));
        fs::create_dir_all(&dir).unwrap();

        let store = SoftwareDeviceKeyStore::new(&dir);
        let d1 = store
            .load_or_create_key("device-id", KeyFileScope::User)
            .unwrap();
        let d2 = store
            .load_or_create_key("device-id", KeyFileScope::User)
            .unwrap();
        assert_eq!(d1.key_id, d2.key_id);
        assert_eq!(d1.custody_tier, KeyCustodyTier::SoftwareFallback);

        let sig = store
            .sign("device-id", KeyFileScope::User, "test.v1", b"hello")
            .unwrap();
        let pk = B64.decode(&d1.public_key_b64).unwrap();
        assert!(
            store
                .verify(&pk, DeviceKeyAlgorithm::Ed25519, "test.v1", b"hello", &sig)
                .unwrap()
        );
        assert!(
            !store
                .verify(&pk, DeviceKeyAlgorithm::Ed25519, "test.v1", b"tamper", &sig)
                .unwrap()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(dir.join("device-id.key"), fs::Permissions::from_mode(0o644))
                .unwrap();
            let err = store
                .load_or_create_key("device-id", KeyFileScope::User)
                .unwrap_err();
            assert!(matches!(err, DeviceKeyError::StoreFailed { .. }));
        }

        #[cfg(windows)]
        {
            let key_path = dir.join("device-id.key");
            let status = std::process::Command::new("icacls")
                .arg(&key_path)
                .arg("/grant")
                .arg("*S-1-1-0:(R)")
                .status()
                .expect("run icacls");
            assert!(status.success(), "icacls /grant failed");
            let err = store
                .load_or_create_key("device-id", KeyFileScope::User)
                .unwrap_err();
            assert!(matches!(err, DeviceKeyError::StoreFailed { .. }));
        }

        let _ = fs::remove_file(dir.join("device-id.key"));
        assert!(matches!(
            store.sign("device-id", KeyFileScope::User, "test.v1", b"hello"),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
