// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A hardware store test double: keys are created once per name and never handed out, and each
//! operation can be made to fail the way a TPM or Secure Enclave fails.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::approver_test_keys::TestApproverKey;
use grdr_crypto::{KeyFileScope, SigningKeypair, der_ecdsa_sig_to_fixed_rs};
use grdr_os_keystore::device_keystore::{
    DeviceKeyAlgorithm, DeviceKeyBackendKind, DeviceKeyDescriptor, DeviceKeyError, DeviceKeyStore,
    KeyCustodyTier, KeyExportPolicy, compute_device_key_id, domain_separated_device_message,
    verify_device_signature,
};

/// The key type the double creates: Ed25519, or P-256 as every real backend uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Curve {
    #[default]
    Ed25519,
    P256,
}

/// Which store operation fails next, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Op {
    Load,
    Create,
    Sign,
    Delete,
}

#[derive(Clone)]
enum MemoryKey {
    Ed25519(Box<SigningKeypair>),
    P256(Arc<TestApproverKey>),
}

#[derive(Default)]
pub struct MemoryStore {
    curve: Curve,
    keys: Mutex<BTreeMap<String, MemoryKey>>,
    faults: Mutex<BTreeMap<Op, DeviceKeyError>>,
    /// Fail a create after the new key is kept, as a TPM that stops answering between sealing
    /// and loading does.
    fault_after_create: Mutex<Option<DeviceKeyError>>,
    /// Sign with a fresh key instead of the stored one, as a swapped store key would.
    sign_with_stranger: Mutex<bool>,
    /// Signatures left before every later sign fails with the error held here.
    sign_budget: Mutex<Option<(usize, DeviceKeyError)>>,
}

/// The error a store gives when it does not answer.
#[must_use]
pub fn not_answering() -> DeviceKeyError {
    DeviceKeyError::Unavailable {
        backend: DeviceKeyBackendKind::WindowsCngTpm,
        detail: "TPM busy at C:\\Users\\someone\\AppData\\tpm.log".into(),
    }
}

/// The error a store gives on a host that lacks what it needs, such as a TPM device.
#[must_use]
pub fn precondition_unmet() -> DeviceKeyError {
    DeviceKeyError::PreconditionUnmet {
        backend: DeviceKeyBackendKind::WindowsCngTpm,
        precondition: "tpm_2_0_device".into(),
        detail: "no TPM".into(),
    }
}

/// The error a store gives for a broken key.
#[must_use]
pub fn broken() -> DeviceKeyError {
    DeviceKeyError::StoreFailed {
        detail: "key handle invalid".into(),
    }
}

impl MemoryKey {
    fn generate(curve: Curve) -> Result<Self, DeviceKeyError> {
        Ok(match curve {
            Curve::Ed25519 => Self::Ed25519(Box::new(SigningKeypair::generate()?)),
            Curve::P256 => Self::P256(Arc::new(TestApproverKey::generate_ecdsa()?)),
        })
    }

    fn describe(&self) -> DeviceKeyDescriptor {
        let (public_key, algorithm) = match self {
            Self::Ed25519(keypair) => (
                keypair.public_key_bytes().to_vec(),
                DeviceKeyAlgorithm::Ed25519,
            ),
            Self::P256(key) => (key.public_key(), DeviceKeyAlgorithm::EcdsaP256),
        };
        DeviceKeyDescriptor {
            key_id: compute_device_key_id(&public_key),
            custody_tier: KeyCustodyTier::HardwareTpm,
            backend: DeviceKeyBackendKind::WindowsCngTpm,
            algorithm,
            key_protection: KeyCustodyTier::HardwareTpm
                .status_protection_label()
                .to_string(),
            public_key_b64: B64.encode(public_key),
        }
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
        match self {
            Self::Ed25519(keypair) => Ok(keypair.sign_ed25519_raw(payload).to_vec()),
            Self::P256(key) => Ok(der_ecdsa_sig_to_fixed_rs(&key.sign(payload)?)?.to_vec()),
        }
    }
}

impl MemoryStore {
    #[must_use]
    pub fn with_curve(curve: Curve) -> Self {
        Self {
            curve,
            ..Self::default()
        }
    }

    pub fn len(&self) -> usize {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn clear(&self) {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Replace every key under its own name with a new one.
    pub fn replace_keys(&self) -> Result<(), DeviceKeyError> {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        for key in keys.values_mut() {
            *key = MemoryKey::generate(self.curve)?;
        }
        Ok(())
    }

    /// Make every later `op` fail with `error`, or succeed again with `None`.
    pub fn fail(&self, op: Op, error: Option<DeviceKeyError>) {
        let mut faults = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        match error {
            Some(error) => faults.insert(op, error),
            None => faults.remove(&op),
        };
    }

    /// Make every later create keep the key and then fail with `error`, or succeed with `None`.
    pub fn fail_after_keeping_key(&self, error: Option<DeviceKeyError>) {
        *self
            .fault_after_create
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = error;
    }

    /// Let `signatures` more signs succeed, then fail every later one with `error`.
    pub fn fail_signing_after(&self, signatures: usize, error: DeviceKeyError) {
        *self
            .sign_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((signatures, error));
    }

    /// Sign again without limit.
    pub fn restore_signing(&self) {
        *self
            .sign_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub fn sign_with_stranger(&self, on: bool) {
        *self
            .sign_with_stranger
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = on;
    }

    fn fault(&self, op: Op) -> Result<(), DeviceKeyError> {
        match self
            .faults
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&op)
        {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
}

fn store_name(label: &str, scope: KeyFileScope) -> String {
    format!("{label}/{scope:?}")
}

impl DeviceKeyStore for MemoryStore {
    fn backend_kind(&self) -> DeviceKeyBackendKind {
        DeviceKeyBackendKind::WindowsCngTpm
    }

    fn custody_tier(&self) -> KeyCustodyTier {
        KeyCustodyTier::HardwareTpm
    }

    fn export_policy(&self) -> KeyExportPolicy {
        KeyExportPolicy::NonExportableHardware
    }

    fn probe_availability(&self) -> Result<(), DeviceKeyError> {
        Ok(())
    }

    fn load_or_create_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
        self.fault(Op::Create)?;
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = keys.get(&store_name(label, scope)) {
            return Ok(existing.describe());
        }
        let created = MemoryKey::generate(self.curve)?;
        let descriptor = created.describe();
        keys.insert(store_name(label, scope), created);
        if let Some(error) = self
            .fault_after_create
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Err(error);
        }
        Ok(descriptor)
    }

    fn load_existing_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<Option<DeviceKeyDescriptor>, DeviceKeyError> {
        self.fault(Op::Load)?;
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(keys.get(&store_name(label, scope)).map(MemoryKey::describe))
    }

    fn sign(
        &self,
        label: &str,
        scope: KeyFileScope,
        domain: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, DeviceKeyError> {
        self.fault(Op::Sign)?;
        if let Some((left, error)) = self
            .sign_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            if *left == 0 {
                return Err(error.clone());
            }
            *left = left.saturating_sub(1);
        }
        let payload = domain_separated_device_message(domain, message);
        if *self
            .sign_with_stranger
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return MemoryKey::generate(self.curve)?.sign(&payload);
        }
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.get(&store_name(label, scope))
            .ok_or_else(|| DeviceKeyError::StoreFailed {
                detail: "no key to sign with".into(),
            })?
            .sign(&payload)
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

    fn delete_key(&self, label: &str, scope: KeyFileScope) -> Result<(), DeviceKeyError> {
        self.fault(Op::Delete)?;
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&store_name(label, scope));
        Ok(())
    }
}
