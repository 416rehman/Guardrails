// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use super::types::KeyProtectionGrade;

mod apple;
mod chain;
mod tpm;
mod tpm_certify;

const BINDING_DOMAIN: &[u8] = b"grdr.enrol.attestation.v1";
const DEVICE_POP_DOMAIN: &str = "grdr.enrol.device_pop.v1";
const WORKLOAD_POP_KIND: &str = "workload_oidc";
const ED25519_SIG_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HardwareKeyCurve {
    P256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum KeyResidencyProof {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "fail-closed variant preventing implicit hardware key metadata"
        )
    )]
    Unverified,
    HardwareBound {
        curve: HardwareKeyCurve,
        public_key_b64: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AppleDeviceProperties {
    pub(super) serial: String,
    pub(super) udid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedHardware {
    pub(super) root_id: String,
    pub(super) model: Option<String>,
    pub(super) residency: KeyResidencyProof,
    pub(super) apple_properties: Option<AppleDeviceProperties>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AttestationError {
    Malformed(&'static str),
    Untrusted(&'static str),
}

pub(super) struct VerifyInput<'a> {
    pub(super) evidence: &'a str,
    pub(super) binding: [u8; 32],
    pub(super) roots: &'a [HardwareTrustRoot],
    pub(super) now_secs: i64,
    pub(super) max_chain: usize,
    pub(super) max_property_len: usize,
}

pub(super) struct VendorSpec {
    pub(super) id: &'static str,
    pub(super) reports_model: bool,
    pub(super) allowed_leaf_critical_oids: &'static [&'static str],
    pub(super) require_leaf_digital_signature: bool,
    pub(super) required_leaf_eku: Option<&'static str>,
    verify: fn(&VerifyInput<'_>) -> Result<VerifiedHardware, AttestationError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareTrustRoot {
    pub id: String,
    pub subject: String,
    der_b64: String,
}

pub(super) static VENDORS: &[VendorSpec] = &[
    VendorSpec {
        id: "tpm2",
        reports_model: true,
        allowed_leaf_critical_oids: &["2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.37"],
        require_leaf_digital_signature: true,
        required_leaf_eku: Some("2.23.133.8.3"),
        verify: tpm::verify,
    },
    VendorSpec {
        id: "apple_mda",
        reports_model: false,
        allowed_leaf_critical_oids: &[
            "2.5.29.15",
            "2.5.29.19",
            "2.5.29.37",
            apple::FRESHNESS_CODE_OID,
            apple::SERIAL_NUMBER_OID,
            apple::UDID_OID,
        ],
        require_leaf_digital_signature: true,
        required_leaf_eku: None,
        verify: apple::verify,
    },
];

impl AttestationError {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Malformed(reason) | Self::Untrusted(reason) => reason,
        }
    }
}

impl VendorSpec {
    pub(super) fn verify(
        &self,
        input: &VerifyInput<'_>,
    ) -> Result<VerifiedHardware, AttestationError> {
        (self.verify)(input)
    }
}

impl HardwareTrustRoot {
    pub(super) fn from_pem(pem: &str, now_secs: i64) -> Result<Self, AttestationError> {
        let (remaining, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .map_err(|_| AttestationError::Malformed("the root is not a PEM certificate"))?;
        if block.label != "CERTIFICATE" || !remaining.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(AttestationError::Malformed(
                "the root must be a single PEM certificate",
            ));
        }
        chain::check_root(&block.contents, now_secs)?;
        let (der_rest, cert) = x509_parser::parse_x509_certificate(&block.contents)
            .map_err(|_| AttestationError::Malformed("the root is not a certificate"))?;
        if !der_rest.is_empty() {
            return Err(AttestationError::Malformed("the root is not a certificate"));
        }
        Ok(Self {
            id: grdr_crypto::sha256_hex(&block.contents),
            subject: cert.subject().to_string(),
            der_b64: B64.encode(&block.contents),
        })
    }

    fn der(&self) -> Option<Vec<u8>> {
        B64.decode(&self.der_b64).ok()
    }
}

pub(super) fn vendor(id: &str) -> Option<&'static VendorSpec> {
    VENDORS.iter().find(|spec| spec.id == id)
}

pub(super) fn attestation_binding(
    challenge_nonce: &[u8],
    trust_domain: &str,
    hardware_vendor: &str,
    device_public_key_b64: &str,
) -> [u8; 32] {
    let domain = trust_domain.trim().to_ascii_lowercase();
    let vendor = hardware_vendor.trim();
    let mut input = Vec::with_capacity(
        BINDING_DOMAIN
            .len()
            .saturating_add(challenge_nonce.len())
            .saturating_add(domain.len())
            .saturating_add(vendor.len())
            .saturating_add(device_public_key_b64.len())
            .saturating_add(16),
    );
    input.extend_from_slice(BINDING_DOMAIN);
    push_lp(&mut input, challenge_nonce);
    push_lp(&mut input, domain.as_bytes());
    push_lp(&mut input, vendor.as_bytes());
    push_lp(&mut input, device_public_key_b64.as_bytes());
    grdr_crypto::sha256_digest(&input)
}

pub(super) fn workload_pop_binding(
    id_token_jwt: &str,
    trust_domain: &str,
    device_public_key_b64: &str,
) -> [u8; 32] {
    let token_digest = grdr_crypto::sha256_digest(id_token_jwt.trim().as_bytes());
    attestation_binding(
        &token_digest,
        trust_domain,
        WORKLOAD_POP_KIND,
        device_public_key_b64,
    )
}

pub(super) fn verify_device_pop(
    device_public_key_b64: &str,
    binding: &[u8; 32],
    signature_b64: Option<&str>,
) -> Result<(), AttestationError> {
    let sig = signature_b64.ok_or(AttestationError::Untrusted(
        "device key proof of possession is required",
    ))?;
    let decoded = decode_b64(sig, "device key proof of possession is not base64")?;
    if decoded.len() != ED25519_SIG_BYTES {
        return Err(AttestationError::Malformed(
            "device key proof of possession has an invalid length",
        ));
    }
    grdr_crypto::verify_bytes(device_public_key_b64, DEVICE_POP_DOMAIN, binding, sig)
        .map_err(|_| AttestationError::Untrusted("device key proof of possession did not verify"))
}

/// Records the attested P-256 hardware key while keeping `key_protection` at `File` until
/// RFC 9421 device authentication verifies directly against that hardware key.
pub(super) fn key_protection_for_residency(
    residency: &KeyResidencyProof,
    pop_verified: bool,
) -> (KeyProtectionGrade, Option<String>) {
    if !pop_verified {
        return (KeyProtectionGrade::File, None);
    }
    match residency {
        KeyResidencyProof::HardwareBound {
            curve: HardwareKeyCurve::P256,
            public_key_b64,
        } => (KeyProtectionGrade::File, Some(public_key_b64.clone())),
        KeyResidencyProof::Unverified => (KeyProtectionGrade::File, None),
    }
}

pub(super) fn decode_b64(value: &str, what: &'static str) -> Result<Vec<u8>, AttestationError> {
    if value.is_empty() || value.trim() != value {
        return Err(AttestationError::Malformed(what));
    }
    B64.decode(value)
        .map_err(|_| AttestationError::Malformed(what))
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
pub(super) mod fixtures;
#[cfg(test)]
mod tests;
