// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_wire::x509_ca::validate_x509_ca_der_at;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls_pki_types::CertificateDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use crate::tls_verify::{
    reject_unknown_critical_extensions, validate_ca_extensions, verify_signature_by_issuer,
};

use super::{AttestationError, HardwareTrustRoot, VendorSpec};

const CA_ALLOWED_CRITICAL_OIDS: &[&str] = &["2.5.29.15", "2.5.29.19"];

pub(super) struct VerifiedChain {
    pub(super) leaf_der: Vec<u8>,
    pub(super) root_id: String,
}

pub(super) fn check_root(der: &[u8], now_secs: i64) -> Result<(), AttestationError> {
    let (remaining, cert) = X509Certificate::from_der(der)
        .map_err(|_| AttestationError::Malformed("the root is not a valid CA certificate"))?;
    if !remaining.is_empty() {
        return Err(AttestationError::Malformed(
            "the root is not a valid CA certificate",
        ));
    }
    validate_x509_ca_der_at(der, now_secs)
        .map_err(|_| AttestationError::Malformed("the root is not a valid CA certificate"))?;
    validate_ca_extensions(&cert, None, "the root")
        .map_err(|_| AttestationError::Malformed("the root is not a valid CA certificate"))?;
    reject_unknown_critical_extensions(&cert, CA_ALLOWED_CRITICAL_OIDS, "the root").map_err(
        |_| AttestationError::Malformed("the root carries an unsupported critical extension"),
    )?;
    let provider = default_provider();
    let cert_der = CertificateDer::from(der);
    verify_signature_by_issuer(&cert_der, &cert_der, &provider)
        .map_err(|_| AttestationError::Malformed("the root is not self-signed"))
}

/// Walks `chain` (leaf first) to one of the pinned roots: every certificate is strictly DER,
/// current, carries no unknown critical extension, every issuer is a CA with `keyCertSign` and
/// valid `pathLenConstraint`, the leaf is not a CA and satisfies the vendor policy, and every
/// signature checks to a pinned root.
pub(super) fn verify_chain(
    chain: &[Vec<u8>],
    roots: &[HardwareTrustRoot],
    now_secs: i64,
    max_chain: usize,
    vendor: &VendorSpec,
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
        let (remaining, cert) = X509Certificate::from_der(der)
            .map_err(|_| AttestationError::Malformed("a chain certificate is not valid X.509"))?;
        if !remaining.is_empty() {
            return Err(AttestationError::Malformed(
                "a chain certificate has trailing bytes",
            ));
        }
        let validity = cert.validity();
        if now_secs < validity.not_before.timestamp() || now_secs > validity.not_after.timestamp() {
            return Err(AttestationError::Untrusted(
                "a chain certificate is not current",
            ));
        }
        if index == 0 {
            check_leaf(&cert, vendor)?;
        } else {
            let subordinate_cas = u32::try_from(index.saturating_sub(1)).unwrap_or(u32::MAX);
            validate_ca_extensions(&cert, Some(subordinate_cas), "a chain issuer")
                .map_err(|_| AttestationError::Untrusted("a chain issuer is not a valid CA"))?;
            reject_unknown_critical_extensions(&cert, CA_ALLOWED_CRITICAL_OIDS, "a chain issuer")
                .map_err(|_| {
                AttestationError::Untrusted(
                    "a chain issuer carries an unsupported critical extension",
                )
            })?;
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
    let root_id = pinned_root_of(chain.len(), last, roots, now_secs)?;
    Ok(VerifiedChain {
        leaf_der: leaf.clone(),
        root_id,
    })
}

fn check_leaf(cert: &X509Certificate<'_>, vendor: &VendorSpec) -> Result<(), AttestationError> {
    if cert.is_ca() {
        return Err(AttestationError::Untrusted(
            "the attestation leaf certificate cannot be a CA",
        ));
    }
    reject_unknown_critical_extensions(cert, vendor.allowed_leaf_critical_oids, "the leaf")
        .map_err(|_| {
            AttestationError::Untrusted("the leaf carries an unsupported critical extension")
        })?;
    if vendor.require_leaf_digital_signature {
        let ku = cert
            .key_usage()
            .map_err(|_| AttestationError::Malformed("the leaf KeyUsage is invalid"))?
            .ok_or(AttestationError::Untrusted(
                "the leaf certificate must include KeyUsage digitalSignature",
            ))?;
        if !ku.value.digital_signature() {
            return Err(AttestationError::Untrusted(
                "the leaf certificate must permit digitalSignature",
            ));
        }
    }
    if let Some(required_eku) = vendor.required_leaf_eku {
        let eku = cert
            .extended_key_usage()
            .map_err(|_| AttestationError::Malformed("the leaf ExtendedKeyUsage is invalid"))?
            .ok_or(AttestationError::Untrusted(
                "the leaf certificate lacks the required ExtendedKeyUsage",
            ))?;
        if !eku
            .value
            .other
            .iter()
            .any(|oid| oid.to_id_string() == required_eku)
        {
            return Err(AttestationError::Untrusted(
                "the leaf certificate lacks the required ExtendedKeyUsage",
            ));
        }
    }
    Ok(())
}

fn pinned_root_of(
    chain_len: usize,
    last: &[u8],
    roots: &[HardwareTrustRoot],
    now_secs: i64,
) -> Result<String, AttestationError> {
    let provider = default_provider();
    let intermediate_count = u32::try_from(chain_len.saturating_sub(1)).unwrap_or(u32::MAX);
    for root in roots {
        let Some(root_der) = root.der() else {
            continue;
        };
        let Ok((remaining, parsed_root)) = X509Certificate::from_der(&root_der) else {
            continue;
        };
        if !remaining.is_empty() || validate_x509_ca_der_at(&root_der, now_secs).is_err() {
            continue;
        }
        let subordinate_cas = if chain_len > 1 && root_der == last {
            u32::try_from(chain_len.saturating_sub(2)).unwrap_or(u32::MAX)
        } else {
            intermediate_count
        };
        if validate_ca_extensions(&parsed_root, Some(subordinate_cas), "pinned root").is_err()
            || reject_unknown_critical_extensions(
                &parsed_root,
                CA_ALLOWED_CRITICAL_OIDS,
                "pinned root",
            )
            .is_err()
        {
            continue;
        }
        let issues_last = (chain_len > 1 && root_der == last)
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
