// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::EcdsaCurve;
use grdr_wire::x509_ca::parse_x509_sig_parts;
use rustls_pki_types::alg_id;
use serde::Deserialize;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use super::chain::verify_chain;
use super::{
    AttestationError, HardwareKeyCurve, KeyResidencyProof, VerifiedHardware, VerifyInput,
    decode_b64,
};

pub(super) const SERIAL_NUMBER_OID: &str = "1.2.840.113635.100.8.9.1";
pub(super) const UDID_OID: &str = "1.2.840.113635.100.8.9.2";
pub(super) const FRESHNESS_CODE_OID: &str = "1.2.840.113635.100.8.11.1";
const APPLE_LEAF_POP_DOMAIN: &[u8] = b"grdr.enrol.apple_leaf_pop.v1\0";
const DER_OCTET_STRING: u8 = 0x04;
const DER_UTF8_STRING: u8 = 0x0c;
const DER_PRINTABLE_STRING: u8 = 0x13;
const DER_IA5_STRING: u8 = 0x16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleEvidence {
    chain_b64: Vec<String>,
    leaf_pop_signature_b64: String,
}

pub(super) fn verify(input: &VerifyInput<'_>) -> Result<VerifiedHardware, AttestationError> {
    let evidence: AppleEvidence = serde_json::from_str(input.evidence).map_err(|_| {
        AttestationError::Malformed("the attestation is not Apple chain and PoP evidence")
    })?;
    let chain = evidence
        .chain_b64
        .iter()
        .map(|cert| decode_b64(cert, "a chain certificate is not base64"))
        .collect::<Result<Vec<_>, _>>()?;
    let Some(spec) = super::vendor("apple_mda") else {
        return Err(AttestationError::Malformed(
            "unsupported attestation vendor",
        ));
    };
    let verified = verify_chain(&chain, input.roots, input.now_secs, input.max_chain, spec)?;
    let (remaining, leaf) = X509Certificate::from_der(&verified.leaf_der)
        .map_err(|_| AttestationError::Malformed("the leaf certificate is not valid X.509"))?;
    if !remaining.is_empty() {
        return Err(AttestationError::Malformed(
            "the leaf certificate has trailing bytes",
        ));
    }

    let freshness = single_extension(&leaf, FRESHNESS_CODE_OID, "freshness code")?;
    let freshness_bytes = unwrap_der_octet_string(freshness)?;
    let expected = grdr_crypto::sha256_digest(&input.binding);
    if !grdr_crypto::constant_time_eq(freshness_bytes, &expected) {
        return Err(AttestationError::Untrusted(
            "the freshness code does not match this enrolment",
        ));
    }

    let serial = single_extension(&leaf, SERIAL_NUMBER_OID, "device serial number")?;
    validate_device_property(serial, "device serial number", input.max_property_len)?;
    let udid = single_extension(&leaf, UDID_OID, "device UDID")?;
    validate_device_property(udid, "device UDID", input.max_property_len)?;

    let key_bytes = verify_leaf_pop(
        &verified.leaf_der,
        &input.binding,
        &evidence.leaf_pop_signature_b64,
    )?;
    Ok(VerifiedHardware {
        root_id: verified.root_id,
        model: None,
        residency: KeyResidencyProof::HardwareBound {
            curve: HardwareKeyCurve::P256,
            public_key_b64: B64.encode(key_bytes),
        },
    })
}

fn single_extension<'a>(
    leaf: &'a X509Certificate<'_>,
    oid: &str,
    label: &str,
) -> Result<&'a [u8], AttestationError> {
    let matches: Vec<_> = leaf
        .extensions()
        .iter()
        .filter(|extension| extension.oid.to_id_string() == oid)
        .collect();
    match matches.as_slice() {
        [ext] => Ok(ext.value),
        [] => Err(match label {
            "freshness code" => {
                AttestationError::Untrusted("the attestation carries no freshness code")
            }
            "device serial number" => {
                AttestationError::Untrusted("the attestation carries no device serial number")
            }
            _ => AttestationError::Untrusted("the attestation carries no device UDID"),
        }),
        _ => Err(match label {
            "freshness code" => {
                AttestationError::Malformed("the attestation carries duplicate freshness codes")
            }
            "device serial number" => {
                AttestationError::Malformed("the attestation carries duplicate serial numbers")
            }
            _ => AttestationError::Malformed("the attestation carries duplicate device UDIDs"),
        }),
    }
}

fn verify_leaf_pop<'a>(
    leaf_der: &'a [u8],
    binding: &[u8; 32],
    signature_b64: &str,
) -> Result<&'a [u8], AttestationError> {
    if signature_b64.is_empty() || signature_b64.trim() != signature_b64 {
        return Err(AttestationError::Malformed(
            "the Apple leaf proof of possession is malformed",
        ));
    }
    let sig_der = decode_b64(
        signature_b64,
        "the Apple leaf proof of possession is not base64",
    )?;
    let fixed_sig = grdr_crypto::der_ecdsa_sig_to_fixed_rs(&sig_der).map_err(|_| {
        AttestationError::Malformed("the Apple leaf proof of possession is not canonical DER ECDSA")
    })?;
    let parts = parse_x509_sig_parts(leaf_der)
        .map_err(|_| AttestationError::Malformed("the leaf certificate is not valid X.509"))?;
    if parts.spki_alg_val != alg_id::ECDSA_P256.as_ref() {
        return Err(AttestationError::Untrusted(
            "the Apple attestation leaf key must be ECDSA P-256",
        ));
    }
    grdr_crypto::validate_ecdsa_public_key(EcdsaCurve::P256, parts.spki_key_bytes).map_err(
        |_| AttestationError::Untrusted("the Apple attestation leaf key is not valid P-256"),
    )?;
    let pop_message = apple_leaf_pop_message(binding);
    grdr_crypto::verify_ecdsa_jws(
        EcdsaCurve::P256,
        parts.spki_key_bytes,
        &pop_message,
        &fixed_sig,
    )
    .map_err(|_| {
        AttestationError::Untrusted("the Apple leaf proof of possession did not verify")
    })?;
    Ok(parts.spki_key_bytes)
}

fn apple_leaf_pop_message(binding: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(APPLE_LEAF_POP_DOMAIN.len().saturating_add(binding.len()));
    message.extend_from_slice(APPLE_LEAF_POP_DOMAIN);
    message.extend_from_slice(binding);
    message
}

fn unwrap_der_octet_string(value: &[u8]) -> Result<&[u8], AttestationError> {
    let malformed =
        || AttestationError::Malformed("the freshness code is not a valid DER octet string");
    let (tag, body) = parse_canonical_der_tlv(value).ok_or_else(malformed)?;
    if tag != DER_OCTET_STRING {
        return Err(malformed());
    }
    Ok(body)
}

fn validate_device_property(
    value: &[u8],
    label: &str,
    max_len: usize,
) -> Result<(), AttestationError> {
    let malformed = || match label {
        "device serial number" => {
            AttestationError::Malformed("the device serial number extension is malformed")
        }
        _ => AttestationError::Malformed("the device UDID extension is malformed"),
    };
    let (tag, body) = parse_canonical_der_tlv(value).ok_or_else(malformed)?;
    if !matches!(tag, DER_UTF8_STRING | DER_PRINTABLE_STRING | DER_IA5_STRING) {
        return Err(malformed());
    }
    let text = std::str::from_utf8(body).map_err(|_| malformed())?;
    if text.trim().is_empty()
        || text.trim() != text
        || text.len() > max_len
        || !text.is_ascii()
        || text.chars().any(char::is_control)
    {
        return Err(malformed());
    }
    Ok(())
}

fn parse_canonical_der_tlv(bytes: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first_len, after_len) = rest.split_first()?;
    let (len, body) = if first_len < 0x80 {
        (usize::from(first_len), after_len)
    } else if first_len == 0x81 {
        let (&long_len, tail) = after_len.split_first()?;
        if long_len < 0x80 {
            return None;
        }
        (usize::from(long_len), tail)
    } else if first_len == 0x82 {
        let (len_bytes, tail) = after_len.split_at_checked(2)?;
        let len = usize::from(u16::from_be_bytes(len_bytes.try_into().ok()?));
        if len < 0x100 {
            return None;
        }
        (len, tail)
    } else {
        return None;
    };
    if body.len() != len {
        return None;
    }
    Some((tag, body))
}

#[cfg(test)]
pub(super) fn leaf_pop_message(binding: &[u8; 32]) -> Vec<u8> {
    apple_leaf_pop_message(binding)
}
