// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::server_preflight::der_parse::{ParsedCertSummary, parse_x509_der_strict};
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PreflightThresholds, ProbeOutcomeKind, RawProbeResult,
};
use crate::server_preflight::ssl_env::{load_pem_certs_strict, resolve_ssl_cert_file};

const SECS_PER_DAY: i64 = 86_400;

pub(super) struct CertVerifyCtx<'a> {
    pub(super) anchors: &'a [TrustAnchor<'a>],
    pub(super) intermediates: &'a [CertificateDer<'a>],
    pub(super) ca_pool: &'a [CertificateDer<'static>],
    pub(super) builtin_roots: &'a [CertificateDer<'static>],
    pub(super) sig_algs: &'a [&'a dyn SignatureVerificationAlgorithm],
    pub(super) thresholds: &'a PreflightThresholds,
    pub(super) now_unix_s: i64,
}

pub(crate) use crate::server_preflight::ssl_env::env_ssl_cert_file;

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

fn register_ca_blocks(
    blocks: &[CertificateDer<'static>],
    sig_algs: &[&dyn SignatureVerificationAlgorithm],
    now_unix_s: i64,
    anchors: &mut Vec<TrustAnchor<'static>>,
    extra_ca_pool: &mut Vec<CertificateDer<'static>>,
) {
    for der in blocks {
        let Ok(summary) = parse_x509_der_strict(der.as_ref()) else {
            continue;
        };
        if !summary.is_ca || !summary.key_cert_sign_allowed {
            continue;
        }
        if is_verified_self_signed_ca(der, &summary, sig_algs)
            && is_valid_at(&summary, now_unix_s)
            && let Ok(anchor) = anchor_from_trusted_cert(der)
        {
            anchors.push(anchor.to_owned());
        }
        extra_ca_pool.push(der.clone());
    }
}

fn register_ssl_ca_blocks(
    ssl_label: &str,
    blocks: &[CertificateDer<'static>],
    sig_algs: &[&dyn SignatureVerificationAlgorithm],
    now_unix_s: i64,
    anchors: &mut Vec<TrustAnchor<'static>>,
    extra_ca_pool: &mut Vec<CertificateDer<'static>>,
    out: &mut Vec<RawProbeResult>,
) -> usize {
    let mut valid_ca_count = 0usize;
    for (idx, der) in blocks.iter().enumerate() {
        let summary = match parse_x509_der_strict(der.as_ref()) {
            Ok(s) => s,
            Err(reason) => {
                out.push(cert_res(
                    "PF-09",
                    ProbeOutcomeKind::Fail,
                    format!(
                        "Malformed X.509 certificate #{idx} in SSL_CERT_FILE `{ssl_label}`: {reason}"
                    ),
                    Some("Remove malformed certificate blocks from SSL_CERT_FILE."),
                ));
                continue;
            }
        };
        if !summary.is_ca || !summary.key_cert_sign_allowed {
            out.push(cert_res(
                "PF-09",
                ProbeOutcomeKind::Fail,
                format!(
                    "SSL_CERT_FILE `{ssl_label}` certificate #{idx} is not a CA certificate with keyCertSign."
                ),
                Some("Configure SSL_CERT_FILE to contain only valid CA certificates."),
            ));
            continue;
        }
        if is_verified_self_signed_ca(der, &summary, sig_algs)
            && is_valid_at(&summary, now_unix_s)
            && let Ok(anchor) = anchor_from_trusted_cert(der)
        {
            anchors.push(anchor.to_owned());
        }
        extra_ca_pool.push(der.clone());
        valid_ca_count = valid_ca_count.saturating_add(1);
    }
    valid_ca_count
}

pub fn probe_pem_certificates(
    cert_files: &[std::path::PathBuf],
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> Vec<RawProbeResult> {
    let env_ssl = env_ssl_cert_file();
    probe_pem_certificates_with_roots_and_ssl(
        cert_files,
        webpki_root_certs::TLS_SERVER_ROOT_CERTS,
        env_ssl.as_deref(),
        thresholds,
        now_unix_s,
    )
}

pub(crate) fn probe_pem_certificates_with_roots_and_ssl(
    cert_files: &[std::path::PathBuf],
    builtin_roots: &[CertificateDer<'static>],
    ssl_cert_file: Option<&Path>,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> Vec<RawProbeResult> {
    let mut out = Vec::new();
    let sig_algs = default_provider().signature_verification_algorithms.all;
    let mut loaded_files: Vec<(String, Vec<CertificateDer<'static>>)> = Vec::new();
    let mut extra_ca_pool: Vec<CertificateDer<'static>> = Vec::new();
    let mut anchors: Vec<TrustAnchor<'static>> = builtin_roots
        .iter()
        .filter_map(|der| anchor_from_trusted_cert(der).ok().map(|a| a.to_owned()))
        .collect();

    for path in cert_files {
        let label = path.display().to_string();
        match load_pem_certs_strict(path, thresholds.max_cert_pem_bytes) {
            Ok(blocks) => {
                register_ca_blocks(
                    &blocks,
                    sig_algs,
                    now_unix_s,
                    &mut anchors,
                    &mut extra_ca_pool,
                );
                loaded_files.push((label, blocks));
            }
            Err(detail) => out.push(cert_res(
                "PF-09",
                ProbeOutcomeKind::Fail,
                detail,
                Some("Provide a valid non-symlink PEM certificate file."),
            )),
        }
    }

    let mut ssl_bundle: Option<(String, Vec<CertificateDer<'static>>)> = None;
    if let Some(ssl_raw) = ssl_cert_file.filter(|p| !p.to_string_lossy().trim().is_empty()) {
        match resolve_ssl_cert_file(ssl_raw).and_then(|canon| {
            let label = canon.display().to_string();
            load_pem_certs_strict(&canon, thresholds.max_cert_pem_bytes)
                .map(|blocks| (label, blocks))
        }) {
            Ok((ssl_label, blocks)) => {
                let ca_count = register_ssl_ca_blocks(
                    &ssl_label,
                    &blocks,
                    sig_algs,
                    now_unix_s,
                    &mut anchors,
                    &mut extra_ca_pool,
                    &mut out,
                );
                if ca_count == 0 {
                    out.push(cert_res(
                        "PF-09",
                        ProbeOutcomeKind::Fail,
                        format!("SSL_CERT_FILE `{ssl_label}` contained no valid CA certificates."),
                        Some(
                            "Configure SSL_CERT_FILE as a bundle containing at least one valid CA.",
                        ),
                    ));
                }
                ssl_bundle = Some((ssl_label, blocks));
            }
            Err(detail) => out.push(cert_res(
                "PF-09",
                ProbeOutcomeKind::Fail,
                format!("SSL_CERT_FILE rejected: {detail}"),
                Some("Configure SSL_CERT_FILE as an absolute non-writable PEM bundle."),
            )),
        }
    }

    // Pool intermediates across all configured files and SSL_CERT_FILE so split chains verify.
    let mut pooled_intermediates: Vec<CertificateDer<'_>> = Vec::new();
    for der in &extra_ca_pool {
        if let Ok(s) = parse_x509_der_strict(der.as_ref())
            && s.is_ca
            && s.key_cert_sign_allowed
            && s.issuer_full != s.subject_full
        {
            pooled_intermediates.push(der.as_ref().into());
        }
    }

    let ctx = CertVerifyCtx {
        anchors: &anchors,
        intermediates: &pooled_intermediates,
        ca_pool: &extra_ca_pool,
        builtin_roots,
        sig_algs,
        thresholds,
        now_unix_s,
    };
    for (label, blocks) in &loaded_files {
        for (idx, der) in blocks.iter().enumerate() {
            verify_cert_entry(&ctx, der, idx, label, &mut out);
        }
    }
    if let Some((ssl_label, blocks)) = &ssl_bundle {
        for (idx, der) in blocks.iter().enumerate() {
            if let Ok(s) = parse_x509_der_strict(der.as_ref())
                && s.is_ca
                && s.key_cert_sign_allowed
            {
                verify_cert_entry(&ctx, der, idx, ssl_label, &mut out);
            }
        }
    }
    out
}

fn verify_cert_entry(
    ctx: &CertVerifyCtx<'_>,
    der: &CertificateDer<'_>,
    idx: usize,
    label: &str,
    out: &mut Vec<RawProbeResult>,
) {
    let summary = match parse_x509_der_strict(der.as_ref()) {
        Ok(s) => s,
        Err(reason) => {
            out.push(cert_res(
                "PF-09",
                ProbeOutcomeKind::Fail,
                format!("Malformed X.509 certificate #{idx} in `{label}`: {reason}"),
                Some("Reissue valid RFC 5280 DER X.509 certificate."),
            ));
            return;
        }
    };
    let Ok(ee) = EndEntityCert::try_from(der) else {
        out.push(cert_res(
            "PF-09",
            ProbeOutcomeKind::Fail,
            format!("Invalid X.509 certificate #{idx} in `{label}` for webpki."),
            Some("Verify ASN.1 DER structure and key algorithm."),
        ));
        return;
    };

    let chain_ok = if summary.is_ca {
        if !summary.key_cert_sign_allowed {
            false
        } else {
            is_verified_self_signed_ca(der, &summary, ctx.sig_algs)
                || verify_intermediate_ca_to_root(der, &summary, ctx)
        }
    } else {
        let now_u64 = u64::try_from(ctx.now_unix_s).unwrap_or(0);
        ee.verify_for_usage(
            ctx.sig_algs,
            ctx.anchors,
            ctx.intermediates,
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(now_u64)),
            KeyUsage::server_auth(),
            None,
            None,
        )
        .is_ok()
    };
    if !chain_ok {
        out.push(cert_res(
            "PF-09",
            ProbeOutcomeKind::Fail,
            format!(
                "Certificate #{idx} in `{label}` failed signature/trust-chain/EKU verification."
            ),
            Some("Provide a valid server/CA chain rooted in trusted CAs with valid signatures."),
        ));
        return;
    }

    check_cert_dates(
        idx,
        label,
        summary.not_before_s,
        summary.not_after_s,
        ctx.thresholds,
        ctx.now_unix_s,
        out,
    );
}

pub(super) fn is_valid_at(summary: &ParsedCertSummary<'_>, now_unix_s: i64) -> bool {
    now_unix_s >= summary.not_before_s && now_unix_s <= summary.not_after_s
}

pub(super) fn verify_intermediate_ca_to_root(
    start_der: &CertificateDer<'_>,
    start_summary: &ParsedCertSummary<'_>,
    ctx: &CertVerifyCtx<'_>,
) -> bool {
    let mut visited: Vec<&[u8]> = vec![start_der.as_ref()];
    verify_intermediate_recursive(
        start_summary,
        ctx,
        ctx.thresholds.max_ca_chain_depth,
        0,
        &mut visited,
    )
}

fn verify_ca_parent_sig<'a>(
    cand: &'a CertificateDer<'a>,
    cur: &ParsedCertSummary<'_>,
    needed_sub_cas: usize,
    ctx: &CertVerifyCtx<'_>,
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
    ctx: &CertVerifyCtx<'a>,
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
        if is_verified_self_signed_ca(cand, &cand_sum, ctx.sig_algs) {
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

fn check_cert_dates(
    idx: usize,
    label: &str,
    not_before_s: i64,
    not_after_s: i64,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
    out: &mut Vec<RawProbeResult>,
) {
    if now_unix_s < not_before_s {
        out.push(cert_res(
            "PF-09",
            ProbeOutcomeKind::Fail,
            format!("Certificate #{idx} in `{label}` is not yet valid."),
            Some("Check host clock or replace premature certificate."),
        ));
        return;
    }
    let remaining_s = not_after_s.saturating_sub(now_unix_s);
    let min_s = thresholds
        .cert_min_validity_days
        .saturating_mul(SECS_PER_DAY);
    if remaining_s <= 0 {
        out.push(cert_res(
            "PF-09",
            ProbeOutcomeKind::Fail,
            format!("Certificate #{idx} in `{label}` has expired."),
            Some("Rotate expired certificate immediately (RB-11)."),
        ));
    } else if remaining_s < min_s {
        let days_left = remaining_s / SECS_PER_DAY;
        out.push(cert_res(
            "PF-09",
            ProbeOutcomeKind::Fail,
            format!(
                "Certificate #{idx} in `{label}` expires in {days_left}d (< {}d minimum).",
                thresholds.cert_min_validity_days
            ),
            Some("Renew certificate before rotation threshold (RB-11)."),
        ));
    } else {
        let days_left = remaining_s / SECS_PER_DAY;
        out.push(RawProbeResult {
            id: "PF-09",
            name: "tls_certificate_validity",
            kind: ProbeOutcomeKind::Pass,
            err_slot: ErrCodeSlot::None,
            detail: format!("Certificate #{idx} in `{label}` verified and valid for {days_left}d."),
            remedy: None,
        });
    }
}

fn cert_res(
    id: &'static str,
    kind: ProbeOutcomeKind,
    detail: String,
    remedy: Option<&'static str>,
) -> RawProbeResult {
    RawProbeResult {
        id,
        name: "tls_certificate_validity",
        kind,
        err_slot: ErrCodeSlot::Storage,
        detail,
        remedy,
    }
}
