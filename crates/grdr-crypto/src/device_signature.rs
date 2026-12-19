// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Signatures made by a device key store, and the one verifier for them.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use crate::{CryptoError, EcdsaCurve, verify_bytes, verify_ecdsa_jws, verify_ed25519_raw};

/// Framing prepended to every message a device key store signs.
pub const DEVICE_KEY_SIG_DOMAIN_PREFIX: &[u8] = b"grdr.device-key.v1\0";

/// Which key signed a message and how its signature is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    /// A key file: Ed25519 over the `grdr-crypto` domain framing.
    FileEd25519,
    /// A device store key: Ed25519 over [`domain_separated_device_message`].
    DeviceEd25519,
    /// A device store key: ECDSA P-256 over [`domain_separated_device_message`].
    DeviceEcdsaP256,
}

impl SignatureKind {
    /// The name written next to a public key so a reader knows how to verify with it.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::FileEd25519 => "ed25519",
            Self::DeviceEd25519 => "device-ed25519",
            Self::DeviceEcdsaP256 => "device-ecdsa-p256",
        }
    }

    /// The kind a [`tag`](Self::tag) names.
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        [
            Self::FileEd25519,
            Self::DeviceEd25519,
            Self::DeviceEcdsaP256,
        ]
        .into_iter()
        .find(|kind| kind.tag() == tag)
    }

    /// Verify `signature_b64` over `payload` under `domain` with the base64 `public_key_b64`.
    pub fn verify(
        self,
        public_key_b64: &str,
        domain: &str,
        payload: &[u8],
        signature_b64: &str,
    ) -> Result<(), CryptoError> {
        if self == Self::FileEd25519 {
            return verify_bytes(public_key_b64, domain, payload, signature_b64);
        }
        let public_key = B64
            .decode(public_key_b64.trim())
            .map_err(|e| CryptoError::InvalidKey(format!("public key base64: {e}")))?;
        let signature = B64
            .decode(signature_b64.trim())
            .map_err(|e| CryptoError::InvalidSignature(format!("base64 decode failed: {e}")))?;
        self.verify_device_raw(&public_key, domain, payload, &signature)
    }

    /// Verify raw signature bytes made by a device key over `payload` under `domain`.
    pub fn verify_device_raw(
        self,
        public_key: &[u8],
        domain: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let message = domain_separated_device_message(domain, payload);
        match self {
            Self::DeviceEcdsaP256 => {
                verify_ecdsa_jws(EcdsaCurve::P256, public_key, &message, signature)
            }
            Self::DeviceEd25519 => {
                let pk: &[u8; 32] = public_key
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey("Ed25519 key must be 32 bytes".into()))?;
                let sig: &[u8; 64] = signature.try_into().map_err(|_| {
                    CryptoError::InvalidSignature("signature must be 64 bytes".into())
                })?;
                verify_ed25519_raw(pk, &message, sig)
            }
            Self::FileEd25519 => Err(CryptoError::InvalidKey(
                "a key file does not sign device messages".into(),
            )),
        }
    }
}

/// The bytes a device key store signs for `message` under `domain`.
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
