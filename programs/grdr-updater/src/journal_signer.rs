// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The slot journal signer, held in an owner-only file or in a non-exportable hardware store
//! (`docs/design/22` section 7.4, `D-48`).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{KeyFileScope, SignatureKind, SigningKeypair, verify_bytes};
use grdr_os_keystore::device_keystore::{
    DeviceKeyAlgorithm, DeviceKeyDescriptor, DeviceKeyStore, KeyCustodyTier, KeyExportPolicy,
    verify_descriptor_key_id, verify_device_signature,
};

use crate::error::UpdaterError;

/// Signs and checks the updater's journals with the one journal key.
#[derive(Clone)]
pub struct JournalSigner {
    key: SignerKey,
}

#[derive(Clone)]
enum SignerKey {
    File(Box<SigningKeypair>),
    Store(StoreKey),
}

#[derive(Clone)]
struct StoreKey {
    store: Arc<dyn DeviceKeyStore>,
    label: String,
    scope: KeyFileScope,
    descriptor: DeviceKeyDescriptor,
    public_key: Vec<u8>,
}

impl From<SigningKeypair> for JournalSigner {
    fn from(keypair: SigningKeypair) -> Self {
        Self {
            key: SignerKey::File(Box::new(keypair)),
        }
    }
}

impl JournalSigner {
    pub(crate) fn in_store(
        store: Arc<dyn DeviceKeyStore>,
        label: String,
        scope: KeyFileScope,
        descriptor: DeviceKeyDescriptor,
    ) -> Result<Self, UpdaterError> {
        if store.export_policy() != KeyExportPolicy::NonExportableHardware {
            return Err(crate::journal_key::custody_error(
                "the key store does not keep keys non-exportable in hardware".to_string(),
            ));
        }
        if descriptor.custody_tier == KeyCustodyTier::SoftwareFallback {
            return Err(crate::journal_key::custody_error(
                "the key store returned a software fallback key instead of a hardware key"
                    .to_string(),
            ));
        }
        if descriptor.key_protection != "hardware" {
            return Err(crate::journal_key::custody_error(format!(
                "the key store returned unexpected key protection '{}'",
                descriptor.key_protection
            )));
        }
        let public_key = verify_descriptor_key_id(&descriptor)
            .map_err(|e| crate::journal_key::custody_error(e.to_string()))?;
        Ok(Self {
            key: SignerKey::Store(StoreKey {
                store,
                label,
                scope,
                descriptor,
                public_key,
            }),
        })
    }

    /// The id written into every journal this key seals.
    #[must_use]
    pub fn key_id(&self) -> &str {
        match &self.key {
            SignerKey::File(keypair) => keypair.key_id(),
            SignerKey::Store(key) => &key.descriptor.key_id,
        }
    }

    /// How this key's signatures are framed, so a reader verifies them the way they were made.
    #[must_use]
    pub fn signature_kind(&self) -> SignatureKind {
        match &self.key {
            SignerKey::File(_) => SignatureKind::FileEd25519,
            SignerKey::Store(key) => match key.descriptor.algorithm {
                DeviceKeyAlgorithm::EcdsaP256 => SignatureKind::DeviceEcdsaP256,
                DeviceKeyAlgorithm::Ed25519 => SignatureKind::DeviceEd25519,
            },
        }
    }

    /// Base64-encoded public key matching `key_id` (Ed25519, or SEC1 P-256 in a store).
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        match &self.key {
            SignerKey::File(keypair) => keypair.public_key_b64(),
            SignerKey::Store(key) => key.descriptor.public_key_b64.clone(),
        }
    }

    /// How the journal key is held, in the device key's custody vocabulary.
    #[must_use]
    pub fn custody_tier(&self) -> KeyCustodyTier {
        match &self.key {
            SignerKey::File(_) => KeyCustodyTier::SoftwareFallback,
            SignerKey::Store(key) => key.descriptor.custody_tier,
        }
    }

    /// Sign `payload` under `domain`, returning the base64 signature.
    ///
    /// A store signature is checked against the key loaded at start, so a key swapped in the
    /// store or a faulty signature is refused before any journal is written with it.
    pub fn sign_bytes(&self, domain: &str, payload: &[u8]) -> Result<String, UpdaterError> {
        match &self.key {
            SignerKey::File(keypair) => Ok(keypair.sign_bytes(domain, payload)),
            SignerKey::Store(key) => {
                let signature = key
                    .store
                    .sign(&key.label, key.scope, domain, payload)
                    .map_err(|e| crate::journal_key::store_error("sign with journal key", &e))?;
                if !key.verifies(domain, payload, &signature) {
                    return Err(crate::journal_key::custody_error(
                        "the hardware store signed with a key other than the journal key"
                            .to_string(),
                    ));
                }
                Ok(B64.encode(signature))
            }
        }
    }

    /// Whether `signature_b64` is this key's signature over `payload` under `domain`.
    #[must_use]
    pub fn verifies(&self, domain: &str, payload: &[u8], signature_b64: &str) -> bool {
        match &self.key {
            SignerKey::File(keypair) => {
                verify_bytes(&keypair.public_key_b64(), domain, payload, signature_b64).is_ok()
            }
            SignerKey::Store(key) => B64
                .decode(signature_b64.trim())
                .is_ok_and(|signature| key.verifies(domain, payload, &signature)),
        }
    }
}

impl StoreKey {
    fn verifies(&self, domain: &str, payload: &[u8], signature: &[u8]) -> bool {
        verify_device_signature(
            &self.public_key,
            self.descriptor.algorithm,
            domain,
            payload,
            signature,
        )
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use grdr_os_keystore::device_keystore::{
        DeviceKeyAlgorithm, DeviceKeyBackendKind, DeviceKeyError, KeyExportPolicy,
        compute_device_key_id,
    };

    use super::*;

    struct DummyStore(KeyExportPolicy);

    impl DeviceKeyStore for DummyStore {
        fn backend_kind(&self) -> DeviceKeyBackendKind {
            DeviceKeyBackendKind::WindowsCngTpm
        }

        fn custody_tier(&self) -> KeyCustodyTier {
            KeyCustodyTier::HardwareTpm
        }

        fn export_policy(&self) -> KeyExportPolicy {
            self.0
        }

        fn probe_availability(&self) -> Result<(), DeviceKeyError> {
            Ok(())
        }

        fn load_or_create_key(
            &self,
            _label: &str,
            _scope: KeyFileScope,
        ) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
            Err(DeviceKeyError::StoreFailed {
                detail: "unused".into(),
            })
        }

        fn load_existing_key(
            &self,
            _label: &str,
            _scope: KeyFileScope,
        ) -> Result<Option<DeviceKeyDescriptor>, DeviceKeyError> {
            Ok(None)
        }

        fn sign(
            &self,
            _label: &str,
            _scope: KeyFileScope,
            _domain: &str,
            _message: &[u8],
        ) -> Result<Vec<u8>, DeviceKeyError> {
            Ok(Vec::new())
        }

        fn verify(
            &self,
            _public_key: &[u8],
            _algorithm: DeviceKeyAlgorithm,
            _domain: &str,
            _message: &[u8],
            _signature: &[u8],
        ) -> Result<bool, DeviceKeyError> {
            Ok(false)
        }

        fn delete_key(&self, _label: &str, _scope: KeyFileScope) -> Result<(), DeviceKeyError> {
            Ok(())
        }
    }

    #[test]
    fn in_store_rejects_mismatched_descriptor_key_id() {
        let kp = SigningKeypair::from_seed([7u8; 32]);
        let pk = kp.public_key_bytes();
        let valid_id = compute_device_key_id(&pk);
        let desc = DeviceKeyDescriptor {
            key_id: "kid_deadbeefdeadbeef".into(),
            custody_tier: KeyCustodyTier::HardwareTpm,
            backend: DeviceKeyBackendKind::WindowsCngTpm,
            algorithm: DeviceKeyAlgorithm::Ed25519,
            key_protection: "hardware".into(),
            public_key_b64: B64.encode(pk),
        };
        assert_ne!(desc.key_id, valid_id);
        let err = JournalSigner::in_store(
            Arc::new(DummyStore(KeyExportPolicy::NonExportableHardware)),
            "label".into(),
            KeyFileScope::User,
            desc,
        )
        .err()
        .expect("mismatched key_id must fail");
        assert_eq!(err.code(), "GRDR-UPDATER-0014");
    }

    #[test]
    fn in_store_rejects_exportable_store_or_non_hardware_descriptor() {
        let kp = SigningKeypair::from_seed([9u8; 32]);
        let pk = kp.public_key_bytes();
        let valid_desc = DeviceKeyDescriptor {
            key_id: compute_device_key_id(&pk),
            custody_tier: KeyCustodyTier::HardwareTpm,
            backend: DeviceKeyBackendKind::WindowsCngTpm,
            algorithm: DeviceKeyAlgorithm::Ed25519,
            key_protection: "hardware".into(),
            public_key_b64: B64.encode(pk),
        };

        let exportable = JournalSigner::in_store(
            Arc::new(DummyStore(KeyExportPolicy::OwnerOnlyFileBacked)),
            "label".into(),
            KeyFileScope::User,
            valid_desc.clone(),
        )
        .err()
        .expect("exportable store must fail");
        assert_eq!(exportable.code(), "GRDR-UPDATER-0014");

        let mut software_tier = valid_desc.clone();
        software_tier.custody_tier = KeyCustodyTier::SoftwareFallback;
        let tier_err = JournalSigner::in_store(
            Arc::new(DummyStore(KeyExportPolicy::NonExportableHardware)),
            "label".into(),
            KeyFileScope::User,
            software_tier,
        )
        .err()
        .expect("software fallback tier must fail");
        assert_eq!(tier_err.code(), "GRDR-UPDATER-0014");

        let mut bad_protection = valid_desc;
        bad_protection.key_protection = "software_file".into();
        let prot_err = JournalSigner::in_store(
            Arc::new(DummyStore(KeyExportPolicy::NonExportableHardware)),
            "label".into(),
            KeyFileScope::User,
            bad_protection,
        )
        .err()
        .expect("non-hardware protection label must fail");
        assert_eq!(prot_err.code(), "GRDR-UPDATER-0014");
    }
}
