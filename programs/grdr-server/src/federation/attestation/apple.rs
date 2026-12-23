// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::EcdsaCurve;
use grdr_wire::x509_ca::parse_der_tlv;
use serde::Deserialize;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use super::chain::verify_chain;
use super::{
    AppleDeviceProperties, AttestationError, HardwareKeyCurve, KeyResidencyProof, VerifiedHardware,
    VerifyInput, decode_b64,
};

pub(super) const SERIAL_NUMBER_OID: &str = "1.2.840.113635.100.8.9.1";
pub(super) const UDID_OID: &str = "1.2.840.113635.100.8.9.2";
pub(super) const FRESHNESS_CODE_OID: &str = "1.2.840.113635.100.8.11.1";
const APPLE_LEAF_POP_DOMAIN: &[u8] = b"grdr.enrol.apple_leaf_pop.v1\0";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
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

#[derive(Clone, Copy)]
enum AppleProperty {
    FreshnessCode,
    SerialNumber,
    Udid,
}

impl AppleProperty {
    fn oid(self) -> &'static str {
        match self {
            Self::FreshnessCode => FRESHNESS_CODE_OID,
            Self::SerialNumber => SERIAL_NUMBER_OID,
            Self::Udid => UDID_OID,
        }
    }

    fn missing_error(self) -> AttestationError {
        match self {
            Self::FreshnessCode => {
                AttestationError::Untrusted("the attestation carries no freshness code")
            }
            Self::SerialNumber => {
                AttestationError::Untrusted("the attestation carries no device serial number")
            }
            Self::Udid => AttestationError::Untrusted("the attestation carries no device UDID"),
        }
    }

    fn duplicate_error(self) -> AttestationError {
        match self {
            Self::FreshnessCode => {
                AttestationError::Malformed("the attestation carries duplicate freshness codes")
            }
            Self::SerialNumber => {
                AttestationError::Malformed("the attestation carries duplicate serial numbers")
            }
            Self::Udid => {
                AttestationError::Malformed("the attestation carries duplicate device UDIDs")
            }
        }
    }

    fn malformed_error(self) -> AttestationError {
        match self {
            Self::FreshnessCode => {
                AttestationError::Malformed("the freshness code is not a valid DER octet string")
            }
            Self::SerialNumber => {
                AttestationError::Malformed("the device serial number extension is malformed")
            }
            Self::Udid => AttestationError::Malformed("the device UDID extension is malformed"),
        }
    }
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

    let freshness = single_extension(&leaf, AppleProperty::FreshnessCode)?;
    let freshness_bytes = unwrap_der_octet_string(freshness)?;
    let expected = grdr_crypto::sha256_digest(&input.binding);
    if !grdr_crypto::constant_time_eq(freshness_bytes, &expected) {
        return Err(AttestationError::Untrusted(
            "the freshness code does not match this enrolment",
        ));
    }

    let serial_raw = single_extension(&leaf, AppleProperty::SerialNumber)?;
    let serial = parse_device_property(
        serial_raw,
        AppleProperty::SerialNumber,
        input.max_property_len,
    )?;
    let udid_raw = single_extension(&leaf, AppleProperty::Udid)?;
    let udid = parse_device_property(udid_raw, AppleProperty::Udid, input.max_property_len)?;

    let key_bytes = verify_leaf_pop(&leaf, &input.binding, &evidence.leaf_pop_signature_b64)?;
    Ok(VerifiedHardware {
        root_id: verified.root_id,
        model: None,
        residency: KeyResidencyProof::HardwareBound {
            curve: HardwareKeyCurve::P256,
            public_key_b64: B64.encode(key_bytes),
        },
        apple_properties: Some(AppleDeviceProperties { serial, udid }),
    })
}

fn single_extension<'a>(
    leaf: &'a X509Certificate<'_>,
    property: AppleProperty,
) -> Result<&'a [u8], AttestationError> {
    let matches: Vec<_> = leaf
        .extensions()
        .iter()
        .filter(|extension| extension.oid.to_id_string() == property.oid())
        .collect();
    match matches.as_slice() {
        [ext] => Ok(ext.value),
        [] => Err(property.missing_error()),
        _ => Err(property.duplicate_error()),
    }
}

fn verify_leaf_pop<'a>(
    leaf: &'a X509Certificate<'_>,
    binding: &[u8; 32],
    signature_b64: &str,
) -> Result<&'a [u8], AttestationError> {
    let sig_der = decode_b64(
        signature_b64,
        "the Apple leaf proof of possession is not base64",
    )?;
    let fixed_sig = grdr_crypto::der_ecdsa_sig_to_fixed_rs(&sig_der).map_err(|_| {
        AttestationError::Malformed("the Apple leaf proof of possession is not canonical DER ECDSA")
    })?;
    let spki = leaf.public_key();
    let is_p256 = spki.algorithm.oid().to_id_string() == OID_EC_PUBLIC_KEY
        && spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|params| params.as_oid().ok())
            .is_some_and(|oid| oid.to_id_string() == OID_PRIME256V1);
    if !is_p256 || spki.subject_public_key.unused_bits != 0 {
        return Err(AttestationError::Untrusted(
            "the Apple attestation leaf key must be ECDSA P-256",
        ));
    }
    let key_bytes = spki.subject_public_key.data.as_ref();
    grdr_crypto::validate_ecdsa_public_key(EcdsaCurve::P256, key_bytes).map_err(|_| {
        AttestationError::Untrusted("the Apple attestation leaf key is not valid P-256")
    })?;
    let pop_message = apple_leaf_pop_message(binding);
    grdr_crypto::verify_ecdsa_jws(EcdsaCurve::P256, key_bytes, &pop_message, &fixed_sig).map_err(
        |_| AttestationError::Untrusted("the Apple leaf proof of possession did not verify"),
    )?;
    Ok(key_bytes)
}

fn apple_leaf_pop_message(binding: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(APPLE_LEAF_POP_DOMAIN.len().saturating_add(binding.len()));
    message.extend_from_slice(APPLE_LEAF_POP_DOMAIN);
    message.extend_from_slice(binding);
    message
}

fn unwrap_der_octet_string(value: &[u8]) -> Result<&[u8], AttestationError> {
    let tlv = parse_der_tlv(value).map_err(|_| AppleProperty::FreshnessCode.malformed_error())?;
    if !tlv.rest.is_empty() || tlv.tag != DER_OCTET_STRING {
        return Err(AppleProperty::FreshnessCode.malformed_error());
    }
    Ok(tlv.value)
}

fn parse_device_property(
    value: &[u8],
    property: AppleProperty,
    max_len: usize,
) -> Result<String, AttestationError> {
    let tlv = parse_der_tlv(value).map_err(|_| property.malformed_error())?;
    if !tlv.rest.is_empty()
        || !matches!(
            tlv.tag,
            DER_UTF8_STRING | DER_PRINTABLE_STRING | DER_IA5_STRING
        )
    {
        return Err(property.malformed_error());
    }
    let text = std::str::from_utf8(tlv.value).map_err(|_| property.malformed_error())?;
    if text.trim().is_empty()
        || text.trim() != text
        || text.len() > max_len
        || !text.is_ascii()
        || text.chars().any(char::is_control)
    {
        return Err(property.malformed_error());
    }
    Ok(text.to_owned())
}

#[cfg(test)]
pub(super) fn leaf_pop_message(binding: &[u8; 32]) -> Vec<u8> {
    apple_leaf_pop_message(binding)
}
