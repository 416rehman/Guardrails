// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Throwaway approver keys that sign like a platform approver, so other crates can test
//! approval proofs without linking cryptography themselves (ARCH-006). Behind the `test-keys`
//! feature; never part of a release build.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::CryptoError;

pub enum TestApproverKey {
    Rsa(RsaKeyPair),
    Ecdsa(EcdsaKeyPair),
}

impl TestApproverKey {
    pub fn generate_rsa() -> Result<Self, CryptoError> {
        RsaKeyPair::generate(KeySize::Rsa2048)
            .map(Self::Rsa)
            .map_err(|_| CryptoError::InvalidKey("test RSA key".to_owned()))
    }

    pub fn generate_ecdsa() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| CryptoError::InvalidKey("test P-256 key".to_owned()))?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .map(Self::Ecdsa)
            .map_err(|_| CryptoError::InvalidKey("test P-256 key".to_owned()))
    }

    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Rsa(pair) => pair.public_key().as_ref().to_vec(),
            Self::Ecdsa(pair) => pair.public_key().as_ref().to_vec(),
        }
    }

    pub fn sign_b64(&self, message: &[u8]) -> Result<String, CryptoError> {
        self.sign(message)
            .map(|signature| STANDARD.encode(signature))
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let rng = SystemRandom::new();
        match self {
            Self::Rsa(pair) => {
                let mut signature = vec![0u8; pair.public_modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)
                    .map_err(|_| CryptoError::InvalidSignature("test RSA signature".to_owned()))?;
                Ok(signature)
            }
            Self::Ecdsa(pair) => pair
                .sign(&rng, message)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| CryptoError::InvalidSignature("test P-256 signature".to_owned())),
        }
    }
}
