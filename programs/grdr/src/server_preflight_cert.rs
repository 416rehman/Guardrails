// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::server_preflight::ca_bundles::{
    CaChain, CaRole, inspect_ca, is_verified_self_signed_ca, load_ssl_ca_bundle,
    verify_intermediate_ca_to_root,
};
use crate::server_preflight::der_parse::parse_x509_der_strict;
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PreflightThresholds, ProbeOutcomeKind, RawProbeResult, TlsTrust,
};
use crate::server_preflight::ssl_env::load_pem_certs_strict;

const SECS_PER_DAY: i64 = 86_400;

struct CertVerifyCtx<'a> {
    anchors: &'a [TrustAnchor<'a>],
    intermediates: &'a [CertificateDer<'a>],
    chain: CaChain<'a>,
    thresholds: &'a PreflightThresholds,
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
        let Ok(role) = inspect_ca(der, &summary, sig_algs, now_unix_s) else {
            continue;
        };
        if let CaRole::Root(anchor) = role {
            anchors.push(anchor);
        }
        extra_ca_pool.push(der.clone());
    }
}

fn register_ssl_ca_bundle(
    path: &Path,
    thresholds: &PreflightThresholds,
    chain: &CaChain<'_>,
    anchors: &mut Vec<TrustAnchor<'static>>,
    out: &mut Vec<RawProbeResult>,
) -> Vec<CertificateDer<'static>> {
    let bundle = match load_ssl_ca_bundle(path, thresholds.max_cert_pem_bytes, chain) {
        Ok(bundle) => bundle,
        Err(detail) => {
            out.push(cert_res(
                "PF-09",
                ProbeOutcomeKind::Fail,
                format!("SSL_CERT_FILE rejected: {detail}"),
                Some("Configure SSL_CERT_FILE as an absolute non-writable PEM bundle."),
            ));
            return Vec::new();
        }
    };
    let root_result = bundle.require_root();
    let mut accepted = Vec::new();
    for (idx, entry) in bundle.entries.into_iter().enumerate() {
        match entry {
            Ok(ca) if root_result.is_ok() => {
                out.push(cert_expiry_result(
                    idx,
                    &bundle.label,
                    ca.not_after_s.saturating_sub(chain.now_unix_s),
                    thresholds,
                    ProbeOutcomeKind::Warn,
                ));
                if let CaRole::Root(anchor) = ca.role {
                    anchors.push(anchor);
                }
                accepted.push(ca.der);
            }
            Ok(_) => {}
            Err(reason) => out.push(cert_res(
                "PF-09",
                ProbeOutcomeKind::Warn,
                format!("Skipped certificate #{idx} in {}: {reason}", bundle.label),
                Some("Update the system CA bundle or review the rejected certificate."),
            )),
        }
    }
    if let Err(detail) = root_result {
        out.push(cert_res(
            "PF-09",
            ProbeOutcomeKind::Fail,
            detail,
            Some("Configure SSL_CERT_FILE with at least one usable root CA certificate."),
        ));
    }
    accepted
}

pub fn probe_pem_certificates(
    trust: TlsTrust<'_>,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> Vec<RawProbeResult> {
    probe_pem_certificates_with_roots_and_ssl(
        trust.cert_files,
        webpki_root_certs::TLS_SERVER_ROOT_CERTS,
        trust.ssl_cert_file,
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

    let chain = CaChain {
        ca_pool: &extra_ca_pool,
        builtin_roots,
        sig_algs,
        now_unix_s,
        max_depth: thresholds.max_ca_chain_depth,
    };
    if let Some(path) = ssl_cert_file.filter(|p| !p.to_string_lossy().trim().is_empty()) {
        let accepted = register_ssl_ca_bundle(path, thresholds, &chain, &mut anchors, &mut out);
        extra_ca_pool.extend(accepted);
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
        chain: CaChain {
            ca_pool: &extra_ca_pool,
            builtin_roots,
            sig_algs,
            now_unix_s,
            max_depth: thresholds.max_ca_chain_depth,
        },
        thresholds,
    };
    for (label, blocks) in &loaded_files {
        for (idx, der) in blocks.iter().enumerate() {
            verify_cert_entry(&ctx, der, idx, label, &mut out);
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
            is_verified_self_signed_ca(der, &summary, ctx.chain.sig_algs)
                || verify_intermediate_ca_to_root(der, &summary, &ctx.chain)
        }
    } else {
        let now_u64 = u64::try_from(ctx.chain.now_unix_s).unwrap_or(0);
        ee.verify_for_usage(
            ctx.chain.sig_algs,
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
        ctx.chain.now_unix_s,
        out,
    );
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
    if remaining_s <= 0 {
        out.push(cert_res(
            "PF-09",
            ProbeOutcomeKind::Fail,
            format!("Certificate #{idx} in `{label}` has expired."),
            Some("Rotate expired certificate immediately (RB-11)."),
        ));
        return;
    }
    out.push(cert_expiry_result(
        idx,
        &format!("`{label}`"),
        remaining_s,
        thresholds,
        ProbeOutcomeKind::Fail,
    ));
}

fn cert_expiry_result(
    idx: usize,
    label: &str,
    remaining_s: i64,
    thresholds: &PreflightThresholds,
    renewal_outcome: ProbeOutcomeKind,
) -> RawProbeResult {
    let min_s = thresholds
        .cert_min_validity_days
        .saturating_mul(SECS_PER_DAY);
    let days_left = remaining_s / SECS_PER_DAY;
    if remaining_s < min_s {
        cert_res(
            "PF-09",
            renewal_outcome,
            format!(
                "Certificate #{idx} in {label} expires in {days_left}d (< {}d minimum).",
                thresholds.cert_min_validity_days
            ),
            Some("Renew certificate before rotation threshold (RB-11)."),
        )
    } else {
        RawProbeResult {
            id: "PF-09",
            name: "tls_certificate_validity",
            kind: ProbeOutcomeKind::Pass,
            err_slot: ErrCodeSlot::None,
            detail: format!("Certificate #{idx} in {label} verified and valid for {days_left}d."),
            remedy: None,
        }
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
