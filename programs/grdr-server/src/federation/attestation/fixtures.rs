// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Test evidence laid out byte for byte as TPM 2.0 quotes (TCG TPM 2.0 Part 2) and Apple
//! Managed Device Attestation chains are, signed by throwaway CAs and attestation keys.

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256, RsaKeySize,
    SigningKey,
};

use super::HardwareTrustRoot;

const TPM_GENERATED: u32 = 0xff54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_SHA256: u16 = 0x000b;
const SAN_OID: &[u64] = &[2, 5, 29, 17];
const TPM_MODEL_OID_DER: &[u8] = &[0x67, 0x81, 0x05, 0x02, 0x02];
const APPLE_FRESHNESS_OID: &[u64] = &[1, 2, 840, 113_635, 100, 8, 11, 1];

pub(crate) struct Ca {
    pub(crate) issuer: CertifiedIssuer<'static, KeyPair>,
}

#[derive(Clone, Copy)]
pub(crate) enum AkKey {
    Ecdsa,
    Rsa,
}

pub(crate) struct Ak {
    pub(crate) key: KeyPair,
    pub(crate) chain_der: Vec<Vec<u8>>,
}

impl Ca {
    pub(crate) fn new(name: &str) -> Self {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().expect("ca key"))
            .expect("ca cert");
        Self { issuer }
    }

    pub(crate) fn pinned(&self) -> HardwareTrustRoot {
        HardwareTrustRoot::from_pem(&self.issuer.pem(), now()).expect("pin root")
    }

    pub(crate) fn tpm_ak(&self, kind: AkKey, model: Option<&str>) -> Ak {
        let key = match kind {
            AkKey::Ecdsa => KeyPair::generate().expect("ak key"),
            AkKey::Rsa => {
                KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).expect("rsa ak key")
            }
        };
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "test attestation key");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![2, 23, 133, 8, 3])];
        if let Some(model) = model {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    SAN_OID,
                    tpm_model_san(model),
                ));
        }
        let cert = params.signed_by(&key, &self.issuer).expect("ak cert");
        Ak {
            key,
            chain_der: vec![cert.der().to_vec()],
        }
    }

    /// An Apple-style leaf whose freshness code is `freshness`, when it has one.
    pub(crate) fn apple_leaf_chain(&self, freshness: Option<&[u8]>) -> Vec<Vec<u8>> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "test device attestation");
        if let Some(code) = freshness {
            let mut octets = vec![0x04, u8::try_from(code.len()).expect("short code")];
            octets.extend_from_slice(code);
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    APPLE_FRESHNESS_OID,
                    octets,
                ));
        }
        let key = KeyPair::generate().expect("leaf key");
        let cert = params.signed_by(&key, &self.issuer).expect("leaf cert");
        vec![cert.der().to_vec()]
    }
}

pub(crate) fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// A subject alternative name holding a directory name with the TCG TPM model attribute.
fn tpm_model_san(model: &str) -> Vec<u8> {
    let value = der(0x0c, model.as_bytes());
    let attribute = der(0x30, &[der(0x06, TPM_MODEL_OID_DER), value].concat());
    let name = der(0x30, &der(0x31, &attribute));
    der(0x30, &der(0xa4, &name))
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u8::try_from(body.len()) {
        Ok(len) if len < 0x80 => out.push(len),
        _ => {
            out.push(0x81);
            out.push(u8::try_from(body.len()).expect("fixture body fits one length byte"));
        }
    }
    out.extend_from_slice(body);
    out
}

fn sized(bytes: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(bytes.len())
        .expect("sized field")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

/// A `TPMS_ATTEST` quote of one PCR bank whose `extraData` is `extra_data`.
pub(crate) fn quote(extra_data: &[u8]) -> Vec<u8> {
    let mut out = TPM_GENERATED.to_be_bytes().to_vec();
    out.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
    out.extend(sized(&[0x00, 0x0b, 0xaa, 0xbb]));
    out.extend(sized(extra_data));
    out.extend_from_slice(&[0_u8; 17]);
    out.extend_from_slice(&[0_u8; 8]);
    out.extend_from_slice(&1_u32.to_be_bytes());
    out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    out.extend_from_slice(&[3, 0xff, 0xff, 0xff]);
    out.extend(sized(&[0x42; 32]));
    out
}

/// A `TPMT_SIGNATURE` over `quote` by the attestation key.
pub(crate) fn sign_quote(kind: &AkKey, key: &KeyPair, quote: &[u8]) -> Vec<u8> {
    let signature = key.sign(quote).expect("quote signature");
    let mut out = Vec::new();
    match kind {
        AkKey::Rsa => {
            out.extend_from_slice(&TPM_ALG_RSASSA.to_be_bytes());
            out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            out.extend(sized(&signature));
        }
        AkKey::Ecdsa => {
            let (r, s) = split_ecdsa_der(&signature);
            out.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
            out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            out.extend(sized(&r));
            out.extend(sized(&s));
        }
    }
    out
}

fn split_ecdsa_der(signature: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let body = &signature[2..];
    let r_len = usize::from(body[1]);
    let r = body[2..2 + r_len].to_vec();
    let rest = &body[2 + r_len..];
    let s_len = usize::from(rest[1]);
    (r, rest[2..2 + s_len].to_vec())
}
