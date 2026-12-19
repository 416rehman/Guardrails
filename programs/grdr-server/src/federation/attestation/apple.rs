// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Apple Managed Device Attestation: the leaf certificate Apple issues carries the freshness
//! code, the SHA-256 of the nonce the relying party supplied.

use serde::Deserialize;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use super::chain::verify_chain;
use super::{AttestationError, VerifiedHardware, VerifyInput, decode_b64};

const FRESHNESS_CODE_OID: &str = "1.2.840.113635.100.8.11.1";
const DER_OCTET_STRING: u8 = 0x04;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleEvidence {
    chain_b64: Vec<String>,
}

pub(super) fn verify(input: &VerifyInput<'_>) -> Result<VerifiedHardware, AttestationError> {
    let evidence: AppleEvidence = serde_json::from_str(input.evidence)
        .map_err(|_| AttestationError::Malformed("the attestation is not Apple chain evidence"))?;
    let chain = evidence
        .chain_b64
        .iter()
        .map(|cert| decode_b64(cert, "a chain certificate is not base64"))
        .collect::<Result<Vec<_>, _>>()?;
    let verified = verify_chain(&chain, input.roots, input.now_secs, input.max_chain)?;
    let (_, leaf) = X509Certificate::from_der(&verified.leaf_der)
        .map_err(|_| AttestationError::Malformed("the leaf certificate is not valid X.509"))?;
    let freshness = leaf
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == FRESHNESS_CODE_OID)
        .map(|extension| extension.value)
        .ok_or(AttestationError::Untrusted(
            "the attestation carries no freshness code",
        ))?;
    let expected = grdr_crypto::sha256_digest(&input.binding);
    if !grdr_crypto::constant_time_eq(unwrap_octet_string(freshness), &expected) {
        return Err(AttestationError::Untrusted(
            "the freshness code does not match this enrolment",
        ));
    }
    Ok(VerifiedHardware {
        root_id: verified.root_id,
        model: None,
    })
}

fn unwrap_octet_string(value: &[u8]) -> &[u8] {
    match value {
        [DER_OCTET_STRING, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
        raw => raw,
    }
}
