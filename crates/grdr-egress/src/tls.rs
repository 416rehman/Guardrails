// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use grdr_wire::tls_fips::{FipsStartupMode, FipsTlsPolicy, startup_fips_mode_from_env};
use grdr_wire::x509_ca::parse_x509_ca_constraints_der;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::EgressError;
use crate::policy::embedded_limits_config;
use crate::target::PinnedSocket;

/// Builds the workspace `aws-lc-rs` `CryptoProvider`, filtering suites and kx groups when FIPS is required.
pub fn rustls_provider_for_mode(
    startup_mode: FipsStartupMode,
) -> Result<Arc<CryptoProvider>, EgressError> {
    let policy = FipsTlsPolicy::validated_for_mode(startup_mode)
        .map_err(|e| EgressError::Settings(format!("FIPS TLS policy error: {e}")))?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if startup_mode == FipsStartupMode::RequireValidated {
        provider
            .cipher_suites
            .retain(|suite| policy.allows_cipher_suite_id(u16::from(suite.suite())));
        provider
            .kx_groups
            .retain(|kx| policy.allows_kx_group_id(u16::from(kx.name())));
        if provider.cipher_suites.is_empty() || provider.kx_groups.is_empty() {
            return Err(EgressError::Settings(
                "no FIPS-approved TLS cipher suites or key-exchange groups available".to_owned(),
            ));
        }
    }
    Ok(Arc::new(provider))
}

/// Builds the active `CryptoProvider` driven by `GRDR_FIPS_REQUIRE_VALIDATED_MODULE`.
pub fn fips_rustls_provider() -> Result<Arc<CryptoProvider>, EgressError> {
    let mode = startup_fips_mode_from_env()
        .map_err(|e| EgressError::Settings(format!("invalid FIPS startup mode: {e}")))?;
    rustls_provider_for_mode(mode)
}

/// TLS client settings that trust the operating system's roots.
pub fn default_tls_client_config() -> Result<Arc<ClientConfig>, EgressError> {
    let provider = fips_rustls_provider()?;
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EgressError::Settings(format!("TLS protocol setup failed: {e}")))?
        .with_platform_verifier()
        .map_err(|e| EgressError::Settings(format!("TLS verifier setup failed: {e}")))?
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Parses and validates PEM-encoded CA certificates as non-empty X.509 CA anchors.
pub(crate) fn parse_pem_ca_roots(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, EgressError> {
    let max_pem_bytes =
        usize::try_from(embedded_limits_config()?.server.tls.max_pem_bytes).unwrap_or(usize::MAX);
    if pem.len() > max_pem_bytes {
        return Err(EgressError::Settings(format!(
            "custom CA PEM length {} exceeds {max_pem_bytes} byte cap",
            pem.len()
        )));
    }
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item.map_err(|e| {
            EgressError::Settings(format!("custom CA PEM could not be decoded: {e}"))
        })?;
        parse_x509_ca_constraints_der(cert.as_ref()).map_err(|reason| {
            EgressError::Settings(format!("custom CA certificate rejected: {reason}"))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(EgressError::Settings(
            "custom CA PEM contained no certificates".to_owned(),
        ));
    }
    root_store_from_certs(&certs)?;
    Ok(certs)
}

pub(crate) fn root_store_from_certs(
    certs: &[CertificateDer<'static>],
) -> Result<RootCertStore, EgressError> {
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert.clone())
            .map_err(|e| EgressError::Settings(format!("custom CA certificate is invalid: {e}")))?;
    }
    Ok(roots)
}

/// TLS client settings that trust only the supplied root CA certificates.
pub fn tls_client_config_with_roots(
    certs: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, EgressError> {
    if certs.is_empty() {
        return Err(EgressError::Settings(
            "custom TLS root store requires at least one CA certificate".to_owned(),
        ));
    }
    let roots = root_store_from_certs(certs)?;
    let provider = fips_rustls_provider()?;
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EgressError::Settings(format!("TLS protocol setup failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// PEM client certificate chain and private key for mutual TLS authentication.
pub struct ClientIdentityPem<'a> {
    pub cert_pem: &'a [u8],
    pub key_pem: &'a [u8],
}

/// Builds TLS client settings for `startup_mode`, trusting only `ca_pem` when supplied and
/// platform roots otherwise.
pub fn tls_client_config_for_mode(
    startup_mode: FipsStartupMode,
    ca_pem: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, EgressError> {
    tls_client_config_for_mode_with_identity(startup_mode, ca_pem, None)
}

/// Builds TLS client settings for `startup_mode`, optionally presenting `client_identity` for mTLS.
pub fn tls_client_config_for_mode_with_identity(
    startup_mode: FipsStartupMode,
    ca_pem: Option<&[u8]>,
    client_identity: Option<ClientIdentityPem<'_>>,
) -> Result<Arc<ClientConfig>, EgressError> {
    let provider = rustls_provider_for_mode(startup_mode)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EgressError::Settings(format!("TLS protocol setup failed: {e}")))?;
    let wants_auth = match ca_pem {
        Some(pem) => {
            let certs = parse_pem_ca_roots(pem)?;
            let roots = root_store_from_certs(&certs)?;
            builder.with_root_certificates(roots)
        }
        None => builder
            .with_platform_verifier()
            .map_err(|e| EgressError::Settings(format!("TLS verifier setup failed: {e}")))?,
    };
    let cfg = match client_identity {
        Some(identity) => {
            let max_pem_bytes = usize::try_from(embedded_limits_config()?.server.tls.max_pem_bytes)
                .unwrap_or(usize::MAX);
            if identity.cert_pem.len() > max_pem_bytes || identity.key_pem.len() > max_pem_bytes {
                return Err(EgressError::Settings(format!(
                    "client identity PEM exceeds {max_pem_bytes} byte cap"
                )));
            }
            let mut certs = Vec::new();
            for item in CertificateDer::pem_slice_iter(identity.cert_pem) {
                certs.push(item.map_err(|e| {
                    EgressError::Settings(format!("client certificate PEM invalid: {e}"))
                })?);
            }
            if certs.is_empty() {
                return Err(EgressError::Settings(
                    "client certificate PEM contained no certificates".to_owned(),
                ));
            }
            let key = PrivateKeyDer::from_pem_slice(identity.key_pem).map_err(|e| {
                EgressError::Settings(format!("client private key PEM invalid: {e}"))
            })?;
            wants_auth
                .with_client_auth_cert(certs, key)
                .map_err(|e| EgressError::Settings(format!("client identity rejected: {e}")))?
        }
        None => wants_auth.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

/// Connects to the first pinned address.
pub async fn connect_tcp(
    target: &PinnedSocket,
    timeout: Duration,
) -> Result<TcpStream, EgressError> {
    let addr = *target
        .addrs
        .first()
        .ok_or_else(|| EgressError::Denied("no pinned address to connect to".to_owned()))?;
    tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| EgressError::Transient("TCP connect timed out".to_owned()))?
        .map_err(|e| EgressError::Transient(format!("TCP connect failed: {e}")))
}

/// Upgrades `stream` to TLS, checking the certificate against the pinned host name.
pub async fn connect_tls(
    target: &PinnedSocket,
    stream: TcpStream,
    config: Option<Arc<ClientConfig>>,
    timeout: Duration,
) -> Result<TlsStream<TcpStream>, EgressError> {
    let cfg = match config {
        Some(c) => c,
        None => default_tls_client_config()?,
    };
    let server_name = ServerName::try_from(target.host.clone())
        .map_err(|e| EgressError::InvalidRequest(format!("invalid TLS server name: {e}")))?;
    tokio::time::timeout(
        timeout,
        TlsConnector::from(cfg).connect(server_name, stream),
    )
    .await
    .map_err(|_| EgressError::Transient("TLS handshake timed out".to_owned()))?
    .map_err(|e| EgressError::Transient(format!("TLS handshake failed: {e}")))
}
