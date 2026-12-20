// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use grdr_crypto::{FipsStartupMode, FipsTlsPolicy, startup_fips_mode_from_env};
use grdr_model::CodedError;
use grdr_ports::CODE_BLOB_IO;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;

use crate::s3_config::parse_ca_pem_certs;

/// Builds a rustls client configuration with the active FIPS policy. When `ca_cert_pem` is
/// supplied, only those CA certificates are trusted with no fallback to public roots.
pub fn build_s3_tls_config(ca_cert_pem: Option<&str>) -> Result<ClientConfig, CodedError> {
    let provider = fips_rustls_provider()?;
    let mut roots = RootCertStore::empty();
    match ca_cert_pem.filter(|pem| !pem.trim().is_empty()) {
        Some(pem) => {
            for der in parse_ca_pem_certs(pem)? {
                roots
                    .add(CertificateDer::from(der))
                    .map_err(|e| tls_err(format!("Invalid CA certificate for S3 TLS: {e}")))?;
            }
        }
        None => {
            for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                roots.add(der.clone()).map_err(|e| {
                    tls_err(format!("Failed loading built-in root CA certificate: {e}"))
                })?;
            }
        }
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| tls_err(format!("Failed building S3 TLS verifier: {e}")))?;
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| tls_err(format!("Failed setting S3 TLS protocol versions: {e}")))
        .map(|builder| builder.with_webpki_verifier(verifier).with_no_client_auth())
}

pub fn fips_rustls_provider() -> Result<Arc<CryptoProvider>, CodedError> {
    let mode = startup_fips_mode_from_env()
        .map_err(|e| tls_err(format!("Invalid FIPS startup mode for S3 TLS: {e}")))?;
    let policy = FipsTlsPolicy::validated_for_mode(mode)
        .map_err(|e| tls_err(format!("FIPS TLS policy error for S3 TLS: {e}")))?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if mode == FipsStartupMode::RequireValidated {
        provider
            .cipher_suites
            .retain(|suite| policy.allows_cipher_suite_id(u16::from(suite.suite())));
        provider
            .kx_groups
            .retain(|kx| policy.allows_kx_group_id(u16::from(kx.name())));
        if provider.cipher_suites.is_empty() || provider.kx_groups.is_empty() {
            return Err(tls_err(
                "No FIPS-approved TLS cipher suites or key-exchange groups available for S3 TLS."
                    .into(),
            ));
        }
    }
    Ok(Arc::new(provider))
}

fn tls_err(message: String) -> CodedError {
    CodedError::new(
        CODE_BLOB_IO,
        message,
        "Check S3 TLS CA certificates and FIPS configuration.",
    )
}
