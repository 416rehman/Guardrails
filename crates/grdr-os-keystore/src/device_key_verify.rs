// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Device key identifier derivation, descriptor verification, and signature verification.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{SignatureKind, encode_lower_hex, sha256_digest};

use crate::device_keystore::{DeviceKeyAlgorithm, DeviceKeyDescriptor, DeviceKeyError};

pub use grdr_crypto::{DEVICE_KEY_SIG_DOMAIN_PREFIX, domain_separated_device_message};

/// Decodes the store's public key and verifies its `key_id` matches (`P8`/`D-48`).
pub fn verify_descriptor_key_id(
    descriptor: &DeviceKeyDescriptor,
) -> Result<Vec<u8>, DeviceKeyError> {
    let public_key = B64
        .decode(descriptor.public_key_b64.as_bytes())
        .map_err(|e| DeviceKeyError::StoreFailed {
            detail: format!("decode store public key: {e}"),
        })?;
    let expected = compute_device_key_id(&public_key);
    if descriptor.key_id != expected {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!(
                "store key id {} disagrees with public key id {expected}",
                descriptor.key_id
            ),
        });
    }
    Ok(public_key)
}

#[must_use]
pub fn compute_device_key_id(public_key_bytes: &[u8]) -> String {
    let digest = sha256_digest(public_key_bytes);
    let prefix = digest.get(..8).unwrap_or(&digest);
    format!("kid_{}", encode_lower_hex(prefix))
}

pub fn verify_device_signature(
    public_key: &[u8],
    algorithm: DeviceKeyAlgorithm,
    domain: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, DeviceKeyError> {
    let kind = match algorithm {
        DeviceKeyAlgorithm::EcdsaP256 => SignatureKind::DeviceEcdsaP256,
        DeviceKeyAlgorithm::Ed25519 => SignatureKind::DeviceEd25519,
    };
    Ok(kind
        .verify_device_raw(public_key, domain, message, signature)
        .is_ok())
}
