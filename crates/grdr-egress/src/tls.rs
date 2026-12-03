// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::EgressError;
use crate::target::PinnedSocket;

/// TLS client settings that trust the operating system's roots.
pub fn default_tls_client_config() -> Result<Arc<ClientConfig>, EgressError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EgressError::Settings(format!("TLS protocol setup failed: {e}")))?
        .with_platform_verifier()
        .map_err(|e| EgressError::Settings(format!("TLS verifier setup failed: {e}")))?
        .with_no_client_auth();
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
