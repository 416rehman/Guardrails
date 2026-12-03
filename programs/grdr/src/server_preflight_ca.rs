// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor};
use webpki::{EndEntityCert, anchor_from_trusted_cert};

use crate::server_preflight::der_parse::{ParsedCertSummary, parse_x509_der_strict};
use crate::server_preflight::ssl_env::{load_pem_cert_entries, resolve_ssl_cert_file};

#[derive(Clone, Copy)]
pub(super) struct CaChain<'a> {
    pub(super) ca_pool: &'a [CertificateDer<'static>],
    pub(super) builtin_roots: &'a [CertificateDer<'static>],
    pub(super) sig_algs: &'a [&'a dyn SignatureVerificationAlgorithm],
    pub(super) now_unix_s: i64,
    pub(super) max_depth: usize,
}

pub(super) enum CaRole {
    Root(TrustAnchor<'static>),
    Intermediate,
}

pub(super) struct SslCaEntry {
    pub(super) der: CertificateDer<'static>,
    pub(super) role: CaRole,
    pub(super) not_after_s: i64,
}

pub(super) struct SslCaBundle {
    pub(super) label: String,
    pub(super) entries: Vec<Result<SslCaEntry, String>>,
}

impl SslCaBundle {
    pub(super) fn require_root(&self) -> Result<(), String> {
        if self.entries.iter().any(|entry| {
            matches!(
                entry,
                Ok(SslCaEntry {
                    role: CaRole::Root(_),
                    ..
                })
            )
        }) {
            Ok(())
        } else {
            Err(format!(
                "{} contained no usable root CA certificates.",
                self.label
            ))
        }
    }
}

pub(super) fn inspect_ca(
    der: &CertificateDer<'_>,
    summary: &ParsedCertSummary<'_>,
    sig_algs: &[&dyn SignatureVerificationAlgorithm],
    now_unix_s: i64,
) -> Result<CaRole, String> {
    if !summary.is_ca || !summary.key_cert_sign_allowed {
        return Err("Certificate is not a CA with keyCertSign.".into());
    }
    if !is_valid_at(summary, now_unix_s) {
        return Err("CA certificate is expired or not yet valid.".into());
    }
    EndEntityCert::try_from(der).map_err(|_| "Invalid X.509 certificate for webpki.")?;
    if summary.issuer_full != summary.subject_full {
        return Ok(CaRole::Intermediate);
    }
    if !is_verified_self_signed_ca(der, summary, sig_algs) {
        return Err("Self-signed CA certificate failed signature verification.".into());
    }
    anchor_from_trusted_cert(der)
        .map(|anchor| CaRole::Root(anchor.to_owned()))
        .map_err(|e| format!("Invalid root CA for TLS trust store: {e}"))
}

pub(super) fn load_ssl_ca_bundle(
    path: &Path,
    max_pem_bytes: u64,
    chain: &CaChain<'_>,
) -> Result<SslCaBundle, String> {
    let canonical_path = resolve_ssl_cert_file(path)?;
    let label = format!("SSL_CERT_FILE `{}`", canonical_path.display());
    let entries = load_pem_cert_entries(&canonical_path, max_pem_bytes)?;
    let candidates: Vec<Result<_, String>> = entries
        .into_iter()
        .map(|entry| {
            let der = entry?;
            let summary = parse_x509_der_strict(der.as_ref())
                .map_err(|reason| format!("Malformed X.509 certificate: {reason}"))?;
            let role = inspect_ca(&der, &summary, chain.sig_algs, chain.now_unix_s)?;
            let not_after_s = summary.not_after_s;
            Ok(SslCaEntry {
                der,
                role,
                not_after_s,
            })
        })
        .collect();

    let mut ca_pool = chain.ca_pool.to_vec();
    ca_pool.extend(
        candidates
            .iter()
            .filter_map(|entry| entry.as_ref().ok().map(|ca| ca.der.clone())),
    );
    let chain = CaChain {
        ca_pool: &ca_pool,
        ..*chain
    };
    let entries = candidates
        .into_iter()
        .map(|entry| {
            let ca = entry?;
            if matches!(ca.role, CaRole::Intermediate) {
                let summary = parse_x509_der_strict(ca.der.as_ref())?;
                if !verify_intermediate_ca_to_root(&ca.der, &summary, &chain) {
                    return Err(
                        "Intermediate CA failed trust-chain or pathLenConstraint verification."
                            .into(),
                    );
                }
            }
            Ok(ca)
        })
        .collect();

    Ok(SslCaBundle { label, entries })
}

pub(super) fn is_verified_self_signed_ca(
    der: &CertificateDer<'_>,
    summary: &ParsedCertSummary<'_>,
    sig_algs: &[&dyn SignatureVerificationAlgorithm],
) -> bool {
    if !summary.is_ca
        || !summary.key_cert_sign_allowed
        || summary.issuer_full != summary.subject_full
    {
        return false;
    }
    let Ok(ee) = EndEntityCert::try_from(der) else {
        return false;
    };
    sig_algs.iter().any(|alg| {
        ee.verify_signature(*alg, summary.tbs_full, summary.sig_bytes)
            .is_ok()
    })
}

fn is_valid_at(summary: &ParsedCertSummary<'_>, now_unix_s: i64) -> bool {
    now_unix_s >= summary.not_before_s && now_unix_s <= summary.not_after_s
}

pub(super) fn verify_intermediate_ca_to_root(
    start_der: &CertificateDer<'_>,
    start_summary: &ParsedCertSummary<'_>,
    ctx: &CaChain<'_>,
) -> bool {
    let mut visited: Vec<&[u8]> = vec![start_der.as_ref()];
    verify_intermediate_recursive(start_summary, ctx, ctx.max_depth, 0, &mut visited)
}

fn verify_ca_parent_sig<'a>(
    cand: &'a CertificateDer<'a>,
    cur: &ParsedCertSummary<'_>,
    needed_sub_cas: usize,
    ctx: &CaChain<'_>,
) -> Option<ParsedCertSummary<'a>> {
    let cand_sum = parse_x509_der_strict(cand.as_ref()).ok()?;
    if !cand_sum.is_ca
        || !cand_sum.key_cert_sign_allowed
        || !is_valid_at(&cand_sum, ctx.now_unix_s)
        || cand_sum.subject_full != cur.issuer_full
        || cand_sum
            .path_len_constraint
            .is_some_and(|max| needed_sub_cas > max)
    {
        return None;
    }
    let cand_ee = EndEntityCert::try_from(cand).ok()?;
    ctx.sig_algs
        .iter()
        .any(|alg| {
            cand_ee
                .verify_signature(*alg, cur.tbs_full, cur.sig_bytes)
                .is_ok()
        })
        .then_some(cand_sum)
}

fn verify_intermediate_recursive<'a>(
    cur: &ParsedCertSummary<'_>,
    ctx: &CaChain<'a>,
    remaining_depth: usize,
    intermediates_below: usize,
    visited: &mut Vec<&'a [u8]>,
) -> bool {
    if remaining_depth == 0 {
        return false;
    }
    let needed_sub_cas = intermediates_below.saturating_add(1);
    if ctx
        .builtin_roots
        .iter()
        .any(|root| verify_ca_parent_sig(root, cur, needed_sub_cas, ctx).is_some())
    {
        return true;
    }
    for cand in ctx.ca_pool {
        if visited.contains(&cand.as_ref()) {
            continue;
        }
        let Some(cand_sum) = verify_ca_parent_sig(cand, cur, needed_sub_cas, ctx) else {
            continue;
        };
        if is_verified_self_signed_ca(cand, &cand_sum, ctx.sig_algs)
            && anchor_from_trusted_cert(cand).is_ok()
        {
            return true;
        }
        visited.push(cand.as_ref());
        let ok = verify_intermediate_recursive(
            &cand_sum,
            ctx,
            remaining_depth.saturating_sub(1),
            needed_sub_cas,
            visited,
        );
        visited.pop();
        if ok {
            return true;
        }
    }
    false
}
