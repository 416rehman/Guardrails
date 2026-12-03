// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};

use crate::CryptoError;

pub enum EcdsaCurve {
    P256,
    P384,
}

pub enum RsaPadding {
    Pkcs1,
    Pss,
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
