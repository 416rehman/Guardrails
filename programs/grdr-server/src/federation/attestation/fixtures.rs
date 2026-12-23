// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Test evidence laid out byte for byte as TPM 2.0 quotes/certifications (TCG TPM 2.0 Part 2)
//! and Apple Managed Device Attestation chains are, signed by throwaway CAs and keys.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{SigningKeypair, sha256_digest};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_RSA_SHA256, RsaKeySize, SigningKey,
};
use serde_json::json;

use super::{DEVICE_POP_DOMAIN, HardwareTrustRoot};

const TPM_GENERATED: u32 = 0xff54_4347;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_SHA256: u16 = 0x000b;
pub(crate) const TPM_ALG_ECC: u16 = 0x0023;
pub(crate) const TPM_ALG_NULL: u16 = 0x0010;
pub(crate) const TPM_ECC_NIST_P256: u16 = 0x0003;
pub(crate) const REQUIRED_CERTIFIED_ATTRS: u32 =
    (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 18);
const SAN_OID: &[u64] = &[2, 5, 29, 17];
const TPM_MODEL_OID_DER: &[u8] = &[0x67, 0x81, 0x05, 0x02, 0x02];
pub(crate) const APPLE_SERIAL_OID: &[u64] = &[1, 2, 840, 113_635, 100, 8, 9, 1];
pub(crate) const APPLE_UDID_OID: &[u64] = &[1, 2, 840, 113_635, 100, 8, 9, 2];
pub(crate) const APPLE_FRESHNESS_OID: &[u64] = &[1, 2, 840, 113_635, 100, 8, 11, 1];
pub(crate) const DEFAULT_QUALIFIED_SIGNER: &[u8] = &[
    0x00, 0x0b, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
    0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x20,
];
const PARENT_QUALIFIED_NAME: &[u8] = &[
    0x00, 0x0b, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0a, 0x0b,
];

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
        let issuer = CertifiedIssuer::self_signed(params, p256_key()).expect("ca cert");
        Self { issuer }
    }

    pub(crate) fn pinned(&self) -> HardwareTrustRoot {
        HardwareTrustRoot::from_pem(&self.issuer.pem(), now()).expect("pin root")
    }

    pub(crate) fn tpm_ak(&self, kind: AkKey, model: Option<&str>) -> Ak {
        let key = match kind {
            AkKey::Ecdsa => p256_key(),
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

    pub(crate) fn apple_leaf_chain_with_props(
        &self,
        freshness: Option<&[u8]>,
        serial: Option<&str>,
        udid: Option<&str>,
    ) -> (KeyPair, Vec<Vec<u8>>) {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "test device attestation");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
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
        if let Some(serial) = serial {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    APPLE_SERIAL_OID,
                    der(0x0c, serial.as_bytes()),
                ));
        }
        if let Some(udid) = udid {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    APPLE_UDID_OID,
                    der(0x13, udid.as_bytes()),
                ));
        }
        let key = p256_key();
        let cert = params.signed_by(&key, &self.issuer).expect("leaf cert");
        (key, vec![cert.der().to_vec()])
    }
}

pub(crate) fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

pub(crate) fn sign_device_pop(key: &SigningKeypair, binding: &[u8; 32]) -> String {
    key.sign_bytes(DEVICE_POP_DOMAIN, binding)
}

pub(crate) fn sign_apple_leaf_pop(leaf_key: &KeyPair, binding: &[u8; 32]) -> String {
    let msg = super::apple::leaf_pop_message(binding);
    let sig = leaf_key.sign(&msg).expect("apple leaf pop");
    B64.encode(sig)
}

pub(crate) fn sign_tpm_key_pop(certified_key: &KeyPair, binding: &[u8; 32]) -> String {
    let msg = super::tpm_certify::tpm_key_pop_message(binding);
    let sig = certified_key.sign(&msg).expect("tpm key pop");
    B64.encode(sig)
}

/// `KeyPair::generate` defaults to P-384 from rcgen 0.14.12; TPM and Apple evidence is P-256.
pub(crate) fn p256_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("p256 key")
}

pub(crate) fn der(tag: u8, body: &[u8]) -> Vec<u8> {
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

fn tpm_model_san(model: &str) -> Vec<u8> {
    let value = der(0x0c, model.as_bytes());
    let attribute = der(0x30, &[der(0x06, TPM_MODEL_OID_DER), value].concat());
    let name = der(0x30, &der(0x31, &attribute));
    der(0x30, &der(0xa4, &name))
}

fn sized(bytes: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(bytes.len())
        .expect("sized field")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

pub(crate) fn quote(extra_data: &[u8]) -> Vec<u8> {
    quote_with_signer(DEFAULT_QUALIFIED_SIGNER, extra_data)
}

pub(crate) fn quote_with_signer(qualified_signer: &[u8], extra_data: &[u8]) -> Vec<u8> {
    let mut out = TPM_GENERATED.to_be_bytes().to_vec();
    out.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
    out.extend(sized(qualified_signer));
    out.extend(sized(extra_data));
    out.extend_from_slice(&[0_u8; 17]);
    out.extend_from_slice(&[0_u8; 8]);
    out.extend_from_slice(&1_u32.to_be_bytes());
    out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    out.extend_from_slice(&[3, 0xff, 0xff, 0xff]);
    out.extend(sized(&[0x42; 32]));
    out
}

pub(crate) fn tpmt_public_ecc(curve_id: u16, attrs: u32, key: &KeyPair) -> Vec<u8> {
    let raw = key.public_key_raw();
    let x = &raw[1..33];
    let y = &raw[33..65];
    tpmt_public_ecc_with_policy(
        TPM_ALG_ECC,
        TPM_ALG_SHA256,
        attrs,
        &[],
        TPM_ALG_NULL,
        TPM_ALG_ECDSA,
        TPM_ALG_SHA256,
        curve_id,
        TPM_ALG_NULL,
        x,
        y,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn tpmt_public_ecc_with_policy(
    key_type: u16,
    name_alg: u16,
    attrs: u32,
    auth_policy: &[u8],
    symmetric: u16,
    scheme: u16,
    hash_alg: u16,
    curve_id: u16,
    kdf: u16,
    x: &[u8],
    y: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&key_type.to_be_bytes());
    out.extend_from_slice(&name_alg.to_be_bytes());
    out.extend_from_slice(&attrs.to_be_bytes());
    out.extend(sized(auth_policy));
    out.extend_from_slice(&symmetric.to_be_bytes());
    out.extend_from_slice(&scheme.to_be_bytes());
    out.extend_from_slice(&hash_alg.to_be_bytes());
    out.extend_from_slice(&curve_id.to_be_bytes());
    out.extend_from_slice(&kdf.to_be_bytes());
    out.extend(sized(x));
    out.extend(sized(y));
    out
}

pub(crate) fn tpm_name_sha256(public_area: &[u8]) -> Vec<u8> {
    let mut name = TPM_ALG_SHA256.to_be_bytes().to_vec();
    name.extend_from_slice(&sha256_digest(public_area));
    name
}

pub(crate) fn parent_chained_qualified_name(name: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(PARENT_QUALIFIED_NAME.len().saturating_add(name.len()));
    buf.extend_from_slice(PARENT_QUALIFIED_NAME);
    buf.extend_from_slice(name);
    let mut qn = TPM_ALG_SHA256.to_be_bytes().to_vec();
    qn.extend_from_slice(&sha256_digest(&buf));
    qn
}

pub(crate) fn certify_info(
    qualified_signer: &[u8],
    extra_data: &[u8],
    certified_public: &[u8],
) -> Vec<u8> {
    let name = tpm_name_sha256(certified_public);
    let qn = parent_chained_qualified_name(&name);
    certify_info_with_names(qualified_signer, extra_data, &name, &qn)
}

pub(crate) fn certify_info_with_names(
    qualified_signer: &[u8],
    extra_data: &[u8],
    certified_name: &[u8],
    qualified_name: &[u8],
) -> Vec<u8> {
    let mut out = TPM_GENERATED.to_be_bytes().to_vec();
    out.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
    out.extend(sized(qualified_signer));
    out.extend(sized(extra_data));
    out.extend_from_slice(&[0_u8; 17]);
    out.extend_from_slice(&[0_u8; 8]);
    out.extend(sized(certified_name));
    out.extend(sized(qualified_name));
    out
}

pub(crate) fn tpm_evidence_json(kind: &AkKey, ak: &Ak, binding: &[u8; 32]) -> String {
    let certified_key = p256_key();
    let certified_pub =
        tpmt_public_ecc(TPM_ECC_NIST_P256, REQUIRED_CERTIFIED_ATTRS, &certified_key);
    let quote_bytes = quote(binding);
    let certify_bytes = certify_info(DEFAULT_QUALIFIED_SIGNER, binding, &certified_pub);
    json!({
        "ak_chain_b64": ak.chain_der.iter().map(|der| B64.encode(der)).collect::<Vec<_>>(),
        "quote_b64": B64.encode(&quote_bytes),
        "signature_b64": B64.encode(sign_quote(kind, &ak.key, &quote_bytes)),
        "certify_info_b64": B64.encode(&certify_bytes),
        "certify_signature_b64": B64.encode(sign_quote(kind, &ak.key, &certify_bytes)),
        "certified_public_b64": B64.encode(&certified_pub),
        "certified_pop_signature_b64": sign_tpm_key_pop(&certified_key, binding),
    })
    .to_string()
}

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
