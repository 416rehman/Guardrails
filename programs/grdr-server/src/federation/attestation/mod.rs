// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Hardware attestation evidence: what a machine presents to join, and how each vendor's
//! evidence is checked against the roots an organisation pinned. One row of [`VENDORS`] adds a
//! vendor.

mod apple;
mod chain;
mod tpm;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

const BINDING_DOMAIN: &[u8] = b"grdr.enrol.attestation.v1";

/// The facts a verified attestation gives the enrolment rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedHardware {
    pub(super) root_id: String,
    pub(super) model: Option<String>,
}

/// Why evidence was refused; the reason is safe to return to the caller and to audit.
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
}

pub(super) struct VendorSpec {
    pub(super) id: &'static str,
    pub(super) reports_model: bool,
    verify: fn(&VerifyInput<'_>) -> Result<VerifiedHardware, AttestationError>,
}

/// A certificate an organisation pinned as the root of one vendor's attestation chains.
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
        verify: tpm::verify,
    },
    VendorSpec {
        id: "apple_mda",
        reports_model: false,
        verify: apple::verify,
    },
];

pub(super) fn vendor(id: &str) -> Option<&'static VendorSpec> {
    VENDORS.iter().find(|spec| spec.id == id)
}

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
        let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .map_err(|_| AttestationError::Malformed("the root is not a PEM certificate"))?;
        if block.label != "CERTIFICATE" {
            return Err(AttestationError::Malformed("the root is not a certificate"));
        }
        chain::check_root(&block.contents, now_secs)?;
        let (_, cert) = x509_parser::parse_x509_certificate(&block.contents)
            .map_err(|_| AttestationError::Malformed("the root is not a certificate"))?;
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

/// What the machine's attestation must vouch for: the server challenge it was given and the
/// device key it asks to enrol with.
pub(super) fn attestation_binding(challenge_nonce: &[u8], device_public_key_b64: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(
        BINDING_DOMAIN
            .len()
            .saturating_add(challenge_nonce.len())
            .saturating_add(device_public_key_b64.len()),
    );
    input.extend_from_slice(BINDING_DOMAIN);
    input.extend_from_slice(challenge_nonce);
    input.extend_from_slice(device_public_key_b64.as_bytes());
    grdr_crypto::sha256_digest(&input)
}

pub(super) fn decode_b64(value: &str, what: &'static str) -> Result<Vec<u8>, AttestationError> {
    B64.decode(value.trim())
        .map_err(|_| AttestationError::Malformed(what))
}

#[cfg(test)]
pub(super) mod fixtures;
#[cfg(test)]
mod tests;
