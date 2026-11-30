// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Verifies a platform approver's signature (a TPM-backed RSA key or an ECDSA P-256 key) over a
//! digest. Only this crate links cryptography (ARCH-006), so approval proofs are checked here.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey, VerificationAlgorithm,
};

use crate::CryptoError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApproverKeyAlgorithm {
    RsaPkcs1Sha256,
    EcdsaP256Sha256,
}

/// Checks `signature` over `message` with the approver's public key.
pub fn verify_approver_signature(
    algorithm: ApproverKeyAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let algorithm: &dyn VerificationAlgorithm = match algorithm {
        ApproverKeyAlgorithm::RsaPkcs1Sha256 => &RSA_PKCS1_2048_8192_SHA256,
        ApproverKeyAlgorithm::EcdsaP256Sha256 => &ECDSA_P256_SHA256_ASN1,
    };
    UnparsedPublicKey::new(algorithm, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}
