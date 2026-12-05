// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The slot journal signer, held in an owner-only file or in a non-exportable hardware store
//! (`docs/design/22` section 7.4, `D-48`).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{KeyFileScope, SigningKeypair, verify_bytes};
use grdr_os_keystore::device_keystore::{
    DeviceKeyDescriptor, DeviceKeyStore, KeyCustodyTier, verify_device_signature,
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
        let public_key = B64
            .decode(descriptor.public_key_b64.as_bytes())
            .map_err(|e| crate::journal_key::custody_error(format!("store public key: {e}")))?;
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
