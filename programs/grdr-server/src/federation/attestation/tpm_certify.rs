// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{EcdsaCurve, SHA256_DIGEST_LEN, constant_time_eq, sha256_digest};
use rustls_pki_types::alg_id;

use super::tpm::{
    CLOCK_INFO_BYTES, FIRMWARE_VERSION_BYTES, Reader, TPM_ALG_ECDSA, TPM_ALG_SHA256, TPM_GENERATED,
};
use super::{AttestationError, HardwareKeyCurve, KeyResidencyProof};

const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_SHA384: u16 = 0x000c;
const TPM_ALG_SHA512: u16 = 0x000d;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_KEY_POP_DOMAIN: &[u8] = b"grdr.enrol.tpm_key_pop.v1\0";
const TPMA_OBJECT_FIXED_TPM: u32 = 1 << 1;
const TPMA_OBJECT_FIXED_PARENT: u32 = 1 << 4;
const TPMA_OBJECT_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const TPMA_OBJECT_USER_WITH_AUTH: u32 = 1 << 6;
const TPMA_OBJECT_ADMIN_WITH_POLICY: u32 = 1 << 7;
const TPMA_OBJECT_ENCRYPTED_DUPLICATION: u32 = 1 << 11;
const TPMA_OBJECT_RESTRICTED: u32 = 1 << 16;
const TPMA_OBJECT_DECRYPT: u32 = 1 << 17;
const TPMA_OBJECT_SIGN_ENCRYPT: u32 = 1 << 18;
const RESERVED_OBJECT_ATTRS: u32 =
    (1 << 0) | (1 << 3) | (0b11 << 8) | (0b1111 << 12) | (0xfff << 20);
const REQUIRED_OBJECT_ATTRS: u32 = TPMA_OBJECT_FIXED_TPM
    | TPMA_OBJECT_FIXED_PARENT
    | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
    | TPMA_OBJECT_SIGN_ENCRYPT;
const AUTH_OBJECT_ATTRS: u32 = TPMA_OBJECT_USER_WITH_AUTH | TPMA_OBJECT_ADMIN_WITH_POLICY;
const FORBIDDEN_OBJECT_ATTRS: u32 = TPMA_OBJECT_ENCRYPTED_DUPLICATION
    | TPMA_OBJECT_RESTRICTED
    | TPMA_OBJECT_DECRYPT
    | RESERVED_OBJECT_ATTRS;
const P256_COORD_BYTES: usize = 32;
const SHA384_DIGEST_LEN: usize = 48;
const SHA512_DIGEST_LEN: usize = 64;
const SEC1_UNCOMPRESSED_PREFIX: u8 = 0x04;

pub(super) struct CertifiedKeyInput<'a> {
    pub(super) certify_info: &'a [u8],
    pub(super) certified_public: &'a [u8],
    pub(super) certified_pop_sig_der: &'a [u8],
    pub(super) binding: &'a [u8; 32],
    pub(super) quote_signer: &'a [u8],
    pub(super) ak_spki_alg: &'a [u8],
    pub(super) ak_spki_key: &'a [u8],
}

pub(super) fn verify_certified_key(
    input: CertifiedKeyInput<'_>,
) -> Result<KeyResidencyProof, AttestationError> {
    const SHAPE: AttestationError =
        AttestationError::Malformed("the certify info is not a TPM 2.0 certify attestation");
    let mut reader = Reader {
        rest: input.certify_info,
    };
    if reader.u32() != Some(TPM_GENERATED) || reader.u16() != Some(TPM_ST_ATTEST_CERTIFY) {
        return Err(SHAPE);
    }
    let certify_signer = reader.sized().ok_or(SHAPE)?;
    validate_signer_name(certify_signer)?;
    let extra_data = reader.sized().ok_or(SHAPE)?;
    reader
        .take(CLOCK_INFO_BYTES.saturating_add(FIRMWARE_VERSION_BYTES))
        .ok_or(SHAPE)?;
    let certified_name = reader.sized().ok_or(SHAPE)?;
    let qualified_name = reader.sized().ok_or(SHAPE)?;
    if !reader.rest.is_empty() {
        return Err(SHAPE);
    }
    if !constant_time_eq(certify_signer, input.quote_signer) {
        return Err(AttestationError::Untrusted(
            "the certify attestation and quote do not share the same signer",
        ));
    }
    if !constant_time_eq(extra_data, input.binding) {
        return Err(AttestationError::Untrusted(
            "the certify attestation does not cover this enrolment's challenge and device key",
        ));
    }
    validate_sha256_name(qualified_name)?;

    let mut expected_name = Vec::with_capacity(2usize.saturating_add(SHA256_DIGEST_LEN));
    expected_name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    expected_name.extend_from_slice(&sha256_digest(input.certified_public));
    if !constant_time_eq(certified_name, &expected_name) {
        return Err(AttestationError::Untrusted(
            "the certified public area does not match TPMS_CERTIFY_INFO.name",
        ));
    }
    if constant_time_eq(certified_name, certify_signer)
        || constant_time_eq(qualified_name, certify_signer)
    {
        return Err(AttestationError::Untrusted(
            "the certified TPM key cannot be the attestation key itself",
        ));
    }
    if constant_time_eq(qualified_name, certified_name) {
        return Err(AttestationError::Untrusted(
            "the certified TPM key qualifiedName must reflect a parent hierarchy",
        ));
    }

    let sec1_key = parse_and_validate_tpmt_public(input.certified_public)?;
    if input.ak_spki_alg == alg_id::ECDSA_P256.as_ref()
        && constant_time_eq(&sec1_key, input.ak_spki_key)
    {
        return Err(AttestationError::Untrusted(
            "the certified TPM key cannot match the attestation key public key",
        ));
    }
    let fixed_sig =
        grdr_crypto::der_ecdsa_sig_to_fixed_rs(input.certified_pop_sig_der).map_err(|_| {
            AttestationError::Malformed("the certified TPM key PoP is not canonical DER ECDSA")
        })?;
    let pop_message = tpm_key_pop_message(input.binding);
    grdr_crypto::verify_ecdsa_jws(EcdsaCurve::P256, &sec1_key, &pop_message, &fixed_sig).map_err(
        |_| AttestationError::Untrusted("the certified TPM key proof of possession did not verify"),
    )?;

    Ok(KeyResidencyProof::HardwareBound {
        curve: HardwareKeyCurve::P256,
        public_key_b64: B64.encode(sec1_key),
    })
}

pub(super) fn tpm_key_pop_message(binding: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(TPM_KEY_POP_DOMAIN.len().saturating_add(binding.len()));
    message.extend_from_slice(TPM_KEY_POP_DOMAIN);
    message.extend_from_slice(binding);
    message
}

fn parse_and_validate_tpmt_public(raw: &[u8]) -> Result<[u8; 65], AttestationError> {
    const SHAPE: AttestationError =
        AttestationError::Malformed("the certified key is not a valid TPMT_PUBLIC");
    let mut reader = Reader { rest: raw };
    if reader.u16() != Some(TPM_ALG_ECC) {
        return Err(AttestationError::Untrusted(
            "the certified TPM key must use ECDSA P-256",
        ));
    }
    if reader.u16() != Some(TPM_ALG_SHA256) {
        return Err(AttestationError::Untrusted(
            "the certified TPM key name algorithm must be SHA-256",
        ));
    }
    let attrs = reader.u32().ok_or(SHAPE)?;
    if (attrs & REQUIRED_OBJECT_ATTRS) != REQUIRED_OBJECT_ATTRS
        || (attrs & AUTH_OBJECT_ATTRS) == 0
        || (attrs & FORBIDDEN_OBJECT_ATTRS) != 0
    {
        return Err(AttestationError::Untrusted(
            "the certified TPM key lacks required hardware-residency attributes",
        ));
    }
    let auth_policy = reader.sized().ok_or(SHAPE)?;
    if !auth_policy.is_empty() && auth_policy.len() != SHA256_DIGEST_LEN {
        return Err(SHAPE);
    }
    if reader.u16() != Some(TPM_ALG_NULL) {
        return Err(AttestationError::Untrusted(
            "the certified TPM key must not expose symmetric decryption parameters",
        ));
    }
    if reader.u16() != Some(TPM_ALG_ECDSA) || reader.u16() != Some(TPM_ALG_SHA256) {
        return Err(AttestationError::Untrusted(
            "the certified TPM key scheme must be ECDSA with SHA-256",
        ));
    }
    if reader.u16() != Some(TPM_ECC_NIST_P256) {
        return Err(AttestationError::Untrusted(
            "the certified TPM key curve must be NIST P-256",
        ));
    }
    if reader.u16() != Some(TPM_ALG_NULL) {
        return Err(AttestationError::Untrusted(
            "the certified TPM key must not specify a KDF scheme",
        ));
    }
    let x = reader.sized().ok_or(SHAPE)?;
    let y = reader.sized().ok_or(SHAPE)?;
    if !reader.rest.is_empty() || x.len() != P256_COORD_BYTES || y.len() != P256_COORD_BYTES {
        return Err(SHAPE);
    }
    let mut sec1 = [0u8; 65];
    let Some((prefix, coords)) = sec1.split_first_mut() else {
        return Err(SHAPE);
    };
    *prefix = SEC1_UNCOMPRESSED_PREFIX;
    let (x_dst, y_dst) = coords.split_at_mut(P256_COORD_BYTES);
    x_dst.copy_from_slice(x);
    y_dst.copy_from_slice(y);
    grdr_crypto::validate_ecdsa_public_key(EcdsaCurve::P256, &sec1).map_err(|_| {
        AttestationError::Untrusted("the certified TPM public point is not on NIST P-256")
    })?;
    Ok(sec1)
}

fn validate_signer_name(name: &[u8]) -> Result<(), AttestationError> {
    let Some((alg_bytes, digest)) = name.split_at_checked(2) else {
        return Err(AttestationError::Malformed(
            "the TPM qualifiedSigner name is malformed",
        ));
    };
    let alg =
        u16::from_be_bytes(alg_bytes.try_into().map_err(|_| {
            AttestationError::Malformed("the TPM qualifiedSigner name is malformed")
        })?);
    let expected_len = match alg {
        TPM_ALG_SHA256 => SHA256_DIGEST_LEN,
        TPM_ALG_SHA384 => SHA384_DIGEST_LEN,
        TPM_ALG_SHA512 => SHA512_DIGEST_LEN,
        _ => {
            return Err(AttestationError::Untrusted(
                "the TPM qualifiedSigner hash algorithm is not permitted",
            ));
        }
    };
    if digest.len() != expected_len {
        return Err(AttestationError::Malformed(
            "the TPM qualifiedSigner digest length is invalid",
        ));
    }
    Ok(())
}

fn validate_sha256_name(name: &[u8]) -> Result<(), AttestationError> {
    let Some((alg_bytes, digest)) = name.split_at_checked(2) else {
        return Err(AttestationError::Malformed(
            "the TPM certified qualifiedName is malformed",
        ));
    };
    let alg = u16::from_be_bytes(alg_bytes.try_into().map_err(|_| {
        AttestationError::Malformed("the TPM certified qualifiedName is malformed")
    })?);
    if alg != TPM_ALG_SHA256 || digest.len() != SHA256_DIGEST_LEN {
        return Err(AttestationError::Malformed(
            "the TPM certified qualifiedName must be a SHA-256 name",
        ));
    }
    Ok(())
}
