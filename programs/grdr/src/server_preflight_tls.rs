// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, TrustAnchor};
use rustls_platform_verifier::BuilderVerifierExt;
use webpki::EndEntityCert;

use crate::server_preflight::ca_bundles::{
    CaChain, CaRole, inspect_ca, load_ssl_ca_bundle, verify_intermediate_ca_to_root,
};
use crate::server_preflight::der_parse::parse_x509_der_strict;
use crate::server_preflight::probe_types::{PreflightThresholds, current_unix_s};
use crate::server_preflight::ssl_env::load_pem_certs_strict;

fn verify_ca_bundles_to_roots(
    cert_files: &[PathBuf],
    ssl_cert_file: Option<&Path>,
    builtin_roots: &[CertificateDer<'static>],
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> Result<Vec<TrustAnchor<'static>>, String> {
    let sig_algs = default_provider().signature_verification_algorithms.all;
    let mut ca_pool = Vec::new();
    let mut roots = Vec::new();
    let mut explicit_intermediates = Vec::new();

    for path in cert_files {
        let blocks = load_pem_certs_strict(path, thresholds.max_cert_pem_bytes)?;
        for (idx, der) in blocks.into_iter().enumerate() {
            let label = || format!("Certificate #{idx} in `{}`", path.display());
            let summary = parse_x509_der_strict(der.as_ref()).map_err(|reason| {
                format!("{} is invalid for the TLS trust store: {reason}", label())
            })?;
            if !summary.is_ca {
                EndEntityCert::try_from(&der)
                    .map_err(|_| format!("{} is invalid for the TLS trust store.", label()))?;
                continue;
            }
            match inspect_ca(&der, &summary, sig_algs, now_unix_s)
                .map_err(|reason| format!("{}: {reason}", label()))?
            {
                CaRole::Root(anchor) => roots.push(anchor),
                CaRole::Intermediate => explicit_intermediates.push((path, idx, der.clone())),
            }
            ca_pool.push(der);
        }
    }

    if let Some(path) = ssl_cert_file.filter(|p| !p.to_string_lossy().trim().is_empty()) {
        let chain = CaChain {
            ca_pool: &ca_pool,
            builtin_roots,
            sig_algs,
            now_unix_s,
            max_depth: thresholds.max_ca_chain_depth,
        };
        let bundle = load_ssl_ca_bundle(path, thresholds.max_cert_pem_bytes, &chain)?;
        bundle.require_root()?;
        for ca in bundle.entries.into_iter().flatten() {
            if let CaRole::Root(anchor) = ca.role {
                roots.push(anchor);
            }
            ca_pool.push(ca.der);
        }
    }

    if !cert_files.is_empty() && ca_pool.is_empty() {
        return Err(
            "Configured certificate trust bundles contained no valid CA certificates.".into(),
        );
    }

    let chain = CaChain {
        ca_pool: &ca_pool,
        builtin_roots,
        sig_algs,
        now_unix_s,
        max_depth: thresholds.max_ca_chain_depth,
    };
    for (path, idx, der) in explicit_intermediates {
        let summary = parse_x509_der_strict(der.as_ref())?;
        if !verify_intermediate_ca_to_root(&der, &summary, &chain) {
            return Err(format!(
                "Intermediate CA #{idx} in `{}` failed trust-chain or pathLenConstraint verification.",
                path.display()
            ));
        }
    }
    Ok(roots)
}

fn collect_root_certs_with_ssl(
    cert_files: &[PathBuf],
    ssl_cert_file: Option<&Path>,
    thresholds: &PreflightThresholds,
) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    let builtin_roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
    for der in builtin_roots {
        store
            .add(der.clone())
            .map_err(|e| format!("Failed loading built-in root CA certificate: {e}"))?;
    }
    let now_unix_s = current_unix_s()?;
    store.roots.extend(verify_ca_bundles_to_roots(
        cert_files,
        ssl_cert_file,
        builtin_roots,
        thresholds,
        now_unix_s,
    )?);
    Ok(store)
}

pub(crate) fn build_rustls_client_config_for_trust(
    trust: crate::server_preflight::probe_types::TlsTrust<'_>,
    thresholds: &PreflightThresholds,
) -> Result<ClientConfig, String> {
    if let Some(pem) = trust.boot_ca_pem.filter(|pem| !pem.trim().is_empty()) {
        return grdr_blob::build_s3_tls_config(Some(pem)).map_err(|err| err.message);
    }
    build_rustls_client_config_with_ssl(trust.cert_files, trust.ssl_cert_file, thresholds)
}

pub(crate) fn build_rustls_client_config_with_ssl(
    cert_files: &[PathBuf],
    ssl_cert_file: Option<&Path>,
    thresholds: &PreflightThresholds,
) -> Result<ClientConfig, String> {
    let provider = grdr_blob::fips_rustls_provider().map_err(|err| err.message)?;
    let has_ssl = ssl_cert_file.is_some_and(|p| !p.to_string_lossy().trim().is_empty());
    let has_custom = !cert_files.is_empty() || has_ssl;

    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed setting TLS protocol versions: {e}"))?;
    if !has_custom {
        builder
            .with_platform_verifier()
            .map(|b| b.with_no_client_auth())
            .map_err(|e| format!("Failed initializing platform TLS verifier: {e}"))
    } else {
        let store = collect_root_certs_with_ssl(cert_files, ssl_cert_file, thresholds)?;
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider)
            .build()
            .map_err(|e| format!("Failed building webpki TLS verifier: {e}"))?;
        Ok(builder.with_webpki_verifier(verifier).with_no_client_auth())
    }
}

pub(crate) fn connect_tls_on_tcp(
    host: &str,
    mut tcp: std::net::TcpStream,
    trust: crate::server_preflight::probe_types::TlsTrust<'_>,
    thresholds: &PreflightThresholds,
) -> Result<(), String> {
    let read_timeout = std::time::Duration::from_millis(thresholds.tcp_probe_timeout_ms);
    tcp.set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("Failed setting TLS read timeout: {e}"))?;
    tcp.set_write_timeout(Some(read_timeout))
        .map_err(|e| format!("Failed setting TLS write timeout: {e}"))?;
    let cfg = Arc::new(build_rustls_client_config_for_trust(trust, thresholds)?);
    let sni = rustls_pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| format!("Invalid TLS server name `{host}`."))?;
    let mut conn = rustls::ClientConnection::new(cfg, sni)
        .map_err(|e| format!("TLS connection setup failed: {e}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }
    Ok(())
}
