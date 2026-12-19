// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Device key identifier derivation, descriptor verification, and signature verification.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{
    EcdsaCurve, encode_lower_hex, sha256_digest, verify_ecdsa_jws, verify_ed25519_raw,
};

use crate::device_keystore::{DeviceKeyAlgorithm, DeviceKeyDescriptor, DeviceKeyError};

pub const DEVICE_KEY_SIG_DOMAIN_PREFIX: &[u8] = b"grdr.device-key.v1\0";

#[must_use]
pub fn domain_separated_device_message(domain: &str, message: &[u8]) -> Vec<u8> {
    let domain_len = u64::try_from(domain.len())
        .unwrap_or(u64::MAX)
        .to_le_bytes();
    let cap = DEVICE_KEY_SIG_DOMAIN_PREFIX
        .len()
        .saturating_add(domain_len.len())
        .saturating_add(domain.len())
        .saturating_add(1)
        .saturating_add(message.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(DEVICE_KEY_SIG_DOMAIN_PREFIX);
    out.extend_from_slice(&domain_len);
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(message);
    out
}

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
    let payload = domain_separated_device_message(domain, message);
    let res = match algorithm {
        DeviceKeyAlgorithm::EcdsaP256 => {
            verify_ecdsa_jws(EcdsaCurve::P256, public_key, &payload, signature)
        }
        DeviceKeyAlgorithm::Ed25519 => {
            let Ok(pk): Result<&[u8; 32], _> = public_key.try_into() else {
                return Ok(false);
            };
            let Ok(sig): Result<&[u8; 64], _> = signature.try_into() else {
                return Ok(false);
            };
            verify_ed25519_raw(pk, &payload, sig)
        }
    };
    Ok(res.is_ok())
}
