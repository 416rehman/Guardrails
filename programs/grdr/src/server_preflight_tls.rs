// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, TrustAnchor};
use rustls_platform_verifier::ConfigVerifierExt;
use webpki::{EndEntityCert, anchor_from_trusted_cert};

use crate::server_preflight::cert_probes::{
    CertVerifyCtx, is_valid_at, is_verified_self_signed_ca, verify_intermediate_ca_to_root,
};
use crate::server_preflight::der_parse::parse_x509_der_strict;
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PreflightThresholds, ProbeOutcomeKind, RawProbeResult, current_unix_s,
    parse_host_and_optional_port,
};
use crate::server_preflight::ssl_env::{
    env_ssl_cert_file, load_pem_certs_strict, resolve_ssl_cert_file,
};

fn verify_ca_bundles_to_roots(
    bundles: &[(String, Vec<CertificateDer<'static>>, bool)],
    builtin_roots: &[CertificateDer<'static>],
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let sig_algs = default_provider().signature_verification_algorithms.all;
    let mut anchors: Vec<TrustAnchor<'static>> = builtin_roots
        .iter()
        .filter_map(|der| anchor_from_trusted_cert(der).ok().map(|a| a.to_owned()))
        .collect();
    let mut extra_ca_pool: Vec<CertificateDer<'static>> = Vec::new();
    let mut verified_roots: Vec<CertificateDer<'static>> = Vec::new();
    let mut pending_intermediates = Vec::new();

    let mut total_valid_cas = 0usize;
    for (label, blocks, only_cas) in bundles {
        let mut valid_cas_in_bundle = 0usize;
        for (idx, der) in blocks.iter().enumerate() {
            let summary = parse_x509_der_strict(der.as_ref()).map_err(|reason| {
                format!(
                    "Invalid X.509 certificate #{idx} in `{label}` for TLS trust store: {reason}"
                )
            })?;
            EndEntityCert::try_from(der).map_err(|_| {
                format!("Invalid X.509 certificate #{idx} in `{label}` for TLS trust store.")
            })?;
            if !summary.is_ca || !summary.key_cert_sign_allowed {
                if *only_cas || summary.is_ca {
                    return Err(format!(
                        "Certificate #{idx} in `{label}` is not a valid CA with keyCertSign."
                    ));
                }
                continue;
            }
            if !is_valid_at(&summary, now_unix_s) {
                return Err(format!(
                    "CA certificate #{idx} in `{label}` is expired or not yet valid."
                ));
            }
            if summary.issuer_full == summary.subject_full {
                if !is_verified_self_signed_ca(der, &summary, sig_algs) {
                    return Err(format!(
                        "Self-signed CA certificate #{idx} in `{label}` failed signature verification."
                    ));
                }
                let anchor = anchor_from_trusted_cert(der).map_err(|e| {
                    format!("Invalid root CA #{idx} in `{label}` for TLS trust store: {e}")
                })?;
                anchors.push(anchor.to_owned());
                verified_roots.push(der.clone());
                extra_ca_pool.push(der.clone());
            } else {
                extra_ca_pool.push(der.clone());
                pending_intermediates.push((label.as_str(), idx, der, summary));
            }
            valid_cas_in_bundle = valid_cas_in_bundle.saturating_add(1);
        }
        total_valid_cas = total_valid_cas.saturating_add(valid_cas_in_bundle);
        if *only_cas && valid_cas_in_bundle == 0 {
            return Err(format!(
                "Trust bundle `{label}` contained no valid CA certificates."
            ));
        }
    }
    if !bundles.is_empty() && total_valid_cas == 0 {
        return Err(
            "Configured certificate trust bundles contained no valid CA certificates.".into(),
        );
    }

    let ctx = CertVerifyCtx {
        anchors: &anchors,
        intermediates: &[],
        ca_pool: &extra_ca_pool,
        builtin_roots,
        sig_algs,
        thresholds,
        now_unix_s,
    };
    for (label, idx, der, summary) in pending_intermediates {
        if !verify_intermediate_ca_to_root(der, &summary, &ctx) {
            return Err(format!(
                "Intermediate CA #{idx} in `{label}` failed trust-chain or pathLenConstraint verification."
            ));
        }
    }
    Ok(verified_roots)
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
    let mut bundles = Vec::new();
    for path in cert_files {
        let label = path.display().to_string();
        let blocks = load_pem_certs_strict(path, thresholds.max_cert_pem_bytes)?;
        bundles.push((label, blocks, false));
    }
    if let Some(raw_ssl_path) = ssl_cert_file.filter(|p| !p.to_string_lossy().trim().is_empty()) {
        let ssl_path = resolve_ssl_cert_file(raw_ssl_path)?;
        let label = ssl_path.display().to_string();
        let blocks = load_pem_certs_strict(&ssl_path, thresholds.max_cert_pem_bytes)?;
        bundles.push((label, blocks, true));
    }
    let now_unix_s = current_unix_s()?;
    let verified_roots =
        verify_ca_bundles_to_roots(&bundles, builtin_roots, thresholds, now_unix_s)?;
    for der in verified_roots {
        store
            .add(der)
            .map_err(|e| format!("Failed adding verified root CA certificate to TLS store: {e}"))?;
    }
    Ok(store)
}

pub(crate) fn build_rustls_client_config_raw(
    cert_files: &[PathBuf],
    thresholds: &PreflightThresholds,
) -> Result<ClientConfig, String> {
    let env_ssl = env_ssl_cert_file();
    build_rustls_client_config_with_ssl(cert_files, env_ssl.as_deref(), thresholds)
}

pub fn build_rustls_client_config(
    cert_files: &[PathBuf],
    thresholds: &PreflightThresholds,
) -> Result<Arc<ClientConfig>, String> {
    build_rustls_client_config_raw(cert_files, thresholds).map(Arc::new)
}

pub(crate) fn build_rustls_client_config_with_ssl(
    cert_files: &[PathBuf],
    ssl_cert_file: Option<&Path>,
    thresholds: &PreflightThresholds,
) -> Result<ClientConfig, String> {
    let provider = Arc::new(default_provider());
    let has_ssl = ssl_cert_file.is_some_and(|p| !p.to_string_lossy().trim().is_empty());
    let has_custom = !cert_files.is_empty() || has_ssl;

    if !has_custom {
        ClientConfig::with_platform_verifier()
            .map_err(|e| format!("Failed initializing platform TLS verifier: {e}"))
    } else {
        let store = collect_root_certs_with_ssl(cert_files, ssl_cert_file, thresholds)?;
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone())
                .build()
                .map_err(|e| format!("Failed building webpki TLS verifier: {e}"))?;
        Ok(ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("Failed setting TLS protocol versions: {e}"))?
            .with_webpki_verifier(verifier)
            .with_no_client_auth())
    }
}

pub fn connect_tls_on_tcp(
    host: &str,
    mut tcp: TcpStream,
    cert_files: &[PathBuf],
    thresholds: &PreflightThresholds,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let read_timeout = Duration::from_millis(thresholds.tls_read_timeout_ms);
    tcp.set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("Failed setting TLS read timeout: {e}"))?;
    tcp.set_write_timeout(Some(read_timeout))
        .map_err(|e| format!("Failed setting TLS write timeout: {e}"))?;
    let cfg = build_rustls_client_config(cert_files, thresholds)?;
    let sni = ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid TLS server name `{host}`."))?;
    let mut conn =
        ClientConnection::new(cfg, sni).map_err(|e| format!("TLS connection setup failed: {e}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }
    Ok(StreamOwned::new(conn, tcp))
}

pub fn probe_nats_tls(
    server_url: &str,
    cert_files: &[PathBuf],
    thresholds: &PreflightThresholds,
) -> RawProbeResult {
    let Some(authority) = server_url.strip_prefix("tls://") else {
        return RawProbeResult {
            id: "PF-03",
            name: "nats_tls_handshake",
            kind: ProbeOutcomeKind::Fail,
            err_slot: ErrCodeSlot::NatsTcp,
            detail: format!("NATS URL `{server_url}` must use tls:// scheme."),
            remedy: Some("Configure GRDR_NATS_URL=tls://host:4222."),
        };
    };
    let (host, port_opt) = match parse_host_and_optional_port(authority, true) {
        Ok(hp) => hp,
        Err(msg) => {
            return RawProbeResult {
                id: "PF-03",
                name: "nats_tls_handshake",
                kind: ProbeOutcomeKind::Fail,
                err_slot: ErrCodeSlot::NatsTcp,
                detail: msg,
                remedy: None,
            };
        }
    };
    let port = port_opt.unwrap_or(4222);
    let dial_target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs: Vec<_> = match dial_target.to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            return RawProbeResult {
                id: "PF-03",
                name: "nats_tls_handshake",
                kind: ProbeOutcomeKind::Fail,
                err_slot: ErrCodeSlot::NatsTcp,
                detail: format!("Failed resolving NATS TLS endpoint `{dial_target}`: {e}"),
                remedy: None,
            };
        }
    };
    let timeout = Duration::from_millis(thresholds.tls_connect_timeout_ms);
    let mut last_err = String::from("no addresses");
    for addr in addrs {
        match verify_nats_addr(addr, &host, cert_files, thresholds, timeout) {
            Ok(()) => {
                return RawProbeResult {
                    id: "PF-03",
                    name: "nats_tls_handshake",
                    kind: ProbeOutcomeKind::Pass,
                    err_slot: ErrCodeSlot::None,
                    detail: format!(
                        "Verified NATS TLS handshake and certificate chain on `{dial_target}`."
                    ),
                    remedy: None,
                };
            }
            Err(err) => last_err = err,
        }
    }
    RawProbeResult {
        id: "PF-03",
        name: "nats_tls_handshake",
        kind: ProbeOutcomeKind::Fail,
        err_slot: ErrCodeSlot::NatsTcp,
        detail: format!("NATS TLS handshake failed on `{dial_target}`: {last_err}"),
        remedy: Some("Verify NATS TLS listener, SANs, and --cert / SSL_CERT_FILE trust chain."),
    }
}

fn verify_nats_addr(
    addr: SocketAddr,
    host: &str,
    cert_files: &[PathBuf],
    thresholds: &PreflightThresholds,
    timeout: Duration,
) -> Result<(), String> {
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    let mut tls_stream = connect_tls_on_tcp(host, tcp, cert_files, thresholds)?;
    tls_stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(
            thresholds.nats_banner_read_timeout_ms,
        )))
        .map_err(|e| format!("Failed configuring NATS TLS socket read timeout: {e}"))?;
    let mut buf = [0u8; 512];
    match tls_stream.read(&mut buf) {
        Ok(0) => Err("NATS peer closed TLS connection immediately after handshake".into()),
        Ok(n) => {
            let banner = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
            if banner.starts_with("HTTP/") {
                Err("Peer responded HTTP instead of NATS TLS protocol".into())
            } else {
                Ok(())
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(format!("TLS post-handshake alert: {e}")),
    }
}
