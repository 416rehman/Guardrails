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
use webpki::EndEntityCert;

use crate::server_preflight::ca_bundles::{
    CaChain, CaRole, inspect_ca, load_ssl_ca_bundle, verify_intermediate_ca_to_root,
};
use crate::server_preflight::der_parse::parse_x509_der_strict;
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PreflightThresholds, ProbeOutcomeKind, RawProbeResult, TlsTrust, current_unix_s,
    parse_host_and_optional_port,
};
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
    trust: TlsTrust<'_>,
    thresholds: &PreflightThresholds,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let read_timeout = Duration::from_millis(thresholds.tls_read_timeout_ms);
    tcp.set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("Failed setting TLS read timeout: {e}"))?;
    tcp.set_write_timeout(Some(read_timeout))
        .map_err(|e| format!("Failed setting TLS write timeout: {e}"))?;
    let cfg = Arc::new(build_rustls_client_config_with_ssl(
        trust.cert_files,
        trust.ssl_cert_file,
        thresholds,
    )?);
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
    trust: TlsTrust<'_>,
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
        match verify_nats_addr(addr, &host, trust, thresholds, timeout) {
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
    trust: TlsTrust<'_>,
    thresholds: &PreflightThresholds,
    timeout: Duration,
) -> Result<(), String> {
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    let mut tls_stream = connect_tls_on_tcp(host, tcp, trust, thresholds)?;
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
