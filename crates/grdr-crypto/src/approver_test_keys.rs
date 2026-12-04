// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Throwaway approver keys that sign like a platform approver, so other crates can test
//! approval proofs without linking cryptography themselves (ARCH-006). Behind the `test-keys`
//! feature; never part of a release build.

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::CryptoError;

const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_SHA256_WITH_RSA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
];
const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
const DER_NULL: &[u8] = &[0x05, 0x00];

pub enum TestApproverKey {
    Rsa(RsaKeyPair),
    Ecdsa(EcdsaKeyPair),
}

fn der_tlv(tag: u8, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(4));
    out.push(tag);
    if payload.len() < 128 {
        let len = u8::try_from(payload.len())
            .map_err(|_| CryptoError::InvalidKey("DER length".to_owned()))?;
        out.push(len);
    } else if payload.len() <= usize::from(u8::MAX) {
        let len = u8::try_from(payload.len())
            .map_err(|_| CryptoError::InvalidKey("DER length".to_owned()))?;
        out.push(0x81);
        out.push(len);
    } else {
        let len = u16::try_from(payload.len())
            .map_err(|_| CryptoError::InvalidKey("DER length".to_owned()))?;
        out.push(0x82);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(payload);
    Ok(out)
}

fn der_seq(items: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    let mut inner = Vec::new();
    for item in items {
        inner.extend_from_slice(item);
    }
    der_tlv(0x30, &inner)
}

fn format_pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        if let Ok(chunk) = std::str::from_utf8(line) {
            out.push_str(chunk);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Generates an ephemeral RSA-2048 PKCS#8 private key PEM and self-signed X.509v3 certificate PEM
/// for protocol conformance tests (such as SAML SP/IdP fixtures) without checking PEMs into git.
pub fn generate_rsa_test_x509_pem(common_name: &str) -> Result<(String, String), CryptoError> {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048)
        .map_err(|_| CryptoError::InvalidKey("test RSA key".to_owned()))?;
    let pkcs8_der = AsDer::<Pkcs8V1Der<'static>>::as_der(&pair)
        .map_err(|_| CryptoError::InvalidKey("test RSA pkcs8".to_owned()))?;
    let spki_der = AsDer::<PublicKeyX509Der<'static>>::as_der(pair.public_key())
        .map_err(|_| CryptoError::InvalidKey("test RSA spki".to_owned()))?;

    let version = der_tlv(0xa0, &[0x02, 0x01, 0x02])?;
    let serial = der_tlv(0x02, &[0x01])?;
    let sig_alg = der_seq(&[OID_SHA256_WITH_RSA, DER_NULL])?;
    let cn_utf8 = der_tlv(0x0c, common_name.as_bytes())?;
    let rdn = der_tlv(0x31, &der_seq(&[OID_CN, &cn_utf8])?)?;
    let name = der_seq(&[&rdn])?;
    let nb = der_tlv(0x17, b"200101000000Z")?;
    let na = der_tlv(0x17, b"400101000000Z")?;
    let validity = der_seq(&[&nb, &na])?;
    let ku_ext = der_seq(&[
        OID_KEY_USAGE,
        &[0x01, 0x01, 0xff],
        &der_tlv(0x04, &[0x03, 0x02, 0x07, 0x80])?,
    ])?;
    let exts_wrapper = der_tlv(0xa3, &der_seq(&[&ku_ext])?)?;

    let tbs = der_seq(&[
        &version,
        &serial,
        &sig_alg,
        &name,
        &validity,
        &name,
        spki_der.as_ref(),
        &exts_wrapper,
    ])?;

    let rng = SystemRandom::new();
    let mut sig = vec![0_u8; pair.public_modulus_len()];
    pair.sign(&RSA_PKCS1_SHA256, &rng, &tbs, &mut sig)
        .map_err(|_| CryptoError::InvalidSignature("test X.509 RSA signature".to_owned()))?;
    let mut sig_bit_inner = Vec::with_capacity(sig.len().saturating_add(1));
    sig_bit_inner.push(0x00);
    sig_bit_inner.extend_from_slice(&sig);
    let sig_bit = der_tlv(0x03, &sig_bit_inner)?;
    let cert_der = der_seq(&[&tbs, &sig_alg, &sig_bit])?;

    Ok((
        format_pem("PRIVATE KEY", pkcs8_der.as_ref()),
        format_pem("CERTIFICATE", &cert_der),
    ))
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
