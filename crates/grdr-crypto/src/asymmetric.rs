// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};

use crate::CryptoError;

const MIN_RSA_MODULUS_BYTES: usize = 256;
const MAX_RSA_MODULUS_BYTES: usize = 1024;
const MAX_RSA_EXPONENT_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaCurve {
    P256,
    P384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaPadding {
    Pkcs1,
    Pss,
}

pub fn validate_ecdsa_public_key(curve: EcdsaCurve, public_key: &[u8]) -> Result<(), CryptoError> {
    let algorithm = match curve {
        EcdsaCurve::P256 => &ECDSA_P256_SHA256_FIXED,
        EcdsaCurve::P384 => &ECDSA_P384_SHA384_FIXED,
    };
    UnparsedPublicKey::new(algorithm, public_key)
        .parse()
        .map(|_| ())
        .map_err(|_| CryptoError::InvalidKey("invalid ECDSA public key".into()))
}

pub fn validate_rsa_public_key(n: &[u8], e: &[u8]) -> Result<(), CryptoError> {
    if !(MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&n.len()) {
        return Err(CryptoError::InvalidKey(
            "RSA modulus length out of range".into(),
        ));
    }
    let Some(&msb) = n.first() else {
        return Err(CryptoError::InvalidKey("RSA modulus is empty".into()));
    };
    if msb == 0 || (n.len() == MIN_RSA_MODULUS_BYTES && msb < 0x80) {
        return Err(CryptoError::InvalidKey(
            "RSA modulus must have non-zero MSB and >= 2048 bits".into(),
        ));
    }
    if n.last().is_none_or(|b| (b & 1) == 0) {
        return Err(CryptoError::InvalidKey("RSA modulus must be odd".into()));
    }
    if !(1..=MAX_RSA_EXPONENT_BYTES).contains(&e.len()) {
        return Err(CryptoError::InvalidKey(
            "RSA public exponent length out of range".into(),
        ));
    }
    if e.first().copied().unwrap_or(0) == 0 || e.last().is_none_or(|b| (b & 1) == 0) {
        return Err(CryptoError::InvalidKey(
            "RSA public exponent must be canonical and odd".into(),
        ));
    }
    if e.len() == 1 && e.first().is_none_or(|b| *b < 3) {
        return Err(CryptoError::InvalidKey(
            "RSA public exponent must be at least 3".into(),
        ));
    }
    Ok(())
}

pub fn verify_ecdsa_jws(
    curve: EcdsaCurve,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let algorithm = match curve {
        EcdsaCurve::P256 => &ECDSA_P256_SHA256_FIXED,
        EcdsaCurve::P384 => &ECDSA_P384_SHA384_FIXED,
    };
    UnparsedPublicKey::new(algorithm, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub fn verify_rsa_sha256(
    padding: RsaPadding,
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let algorithm = match padding {
        RsaPadding::Pkcs1 => &RSA_PKCS1_2048_8192_SHA256,
        RsaPadding::Pss => &RSA_PSS_2048_8192_SHA256,
    };
    RsaPublicKeyComponents { n, e }
        .verify(algorithm, message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}
