// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_wire::x509_ca::validate_x509_ca_der_at;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls_pki_types::CertificateDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use crate::tls_verify::verify_signature_by_issuer;

use super::{AttestationError, HardwareTrustRoot};

pub(super) struct VerifiedChain {
    pub(super) leaf_der: Vec<u8>,
    pub(super) root_id: String,
}

pub(super) fn check_root(der: &[u8], now_secs: i64) -> Result<(), AttestationError> {
    validate_x509_ca_der_at(der, now_secs)
        .map_err(|_| AttestationError::Malformed("the root is not a valid CA certificate"))?;
    let provider = default_provider();
    let cert = CertificateDer::from(der);
    verify_signature_by_issuer(&cert, &cert, &provider)
        .map_err(|_| AttestationError::Malformed("the root is not self-signed"))
}

/// Walks `chain` (leaf first) to one of the pinned roots: every certificate is current, every
/// issuer is a CA, every signature checks, and the last certificate is a pinned root or is signed
/// by one.
pub(super) fn verify_chain(
    chain: &[Vec<u8>],
    roots: &[HardwareTrustRoot],
    now_secs: i64,
    max_chain: usize,
) -> Result<VerifiedChain, AttestationError> {
    let (Some(leaf), Some(last)) = (chain.first(), chain.last()) else {
        return Err(AttestationError::Malformed(
            "the certificate chain is empty",
        ));
    };
    if chain.len() > max_chain {
        return Err(AttestationError::Malformed(
            "the certificate chain is too long",
        ));
    }
    for (index, der) in chain.iter().enumerate() {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|_| AttestationError::Malformed("a chain certificate is not valid X.509"))?;
        let validity = cert.validity();
        if now_secs < validity.not_before.timestamp() || now_secs > validity.not_after.timestamp() {
            return Err(AttestationError::Untrusted(
                "a chain certificate is not current",
            ));
        }
        if index > 0 && !cert.is_ca() {
            return Err(AttestationError::Untrusted("a chain issuer is not a CA"));
        }
    }
    let provider = default_provider();
    for pair in chain.windows(2) {
        let [child, issuer] = pair else {
            continue;
        };
        verify_signature_by_issuer(
            &CertificateDer::from(child.as_slice()),
            &CertificateDer::from(issuer.as_slice()),
            &provider,
        )
        .map_err(|_| AttestationError::Untrusted("a chain signature did not verify"))?;
    }
    let root_id = pinned_root_of(last, roots, now_secs)?;
    Ok(VerifiedChain {
        leaf_der: leaf.clone(),
        root_id,
    })
}

fn pinned_root_of(
    last: &[u8],
    roots: &[HardwareTrustRoot],
    now_secs: i64,
) -> Result<String, AttestationError> {
    let provider = default_provider();
    for root in roots {
        let Some(root_der) = root.der() else {
            continue;
        };
        if validate_x509_ca_der_at(&root_der, now_secs).is_err() {
            continue;
        }
        let issues_last = root_der == last
            || verify_signature_by_issuer(
                &CertificateDer::from(last),
                &CertificateDer::from(root_der.as_slice()),
                &provider,
            )
            .is_ok();
        if issues_last {
            return Ok(root.id.clone());
        }
    }
    Err(AttestationError::Untrusted(
        "the chain does not end at a root this organisation pinned",
    ))
}
