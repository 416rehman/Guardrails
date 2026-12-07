// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Proves an enrolment key to a server before a machine joins it. The server's TLS is checked
//! against the root the administrator handed over (an enrolment file's private CA), the public
//! roots, or a pinned certificate key fingerprint, and the server's signed enrolment offer comes
//! back for the caller to verify against the fleet key it pinned.

use std::sync::Arc;
use std::time::Duration;

use grdr_wire::enrolment_file::{
    ENROLMENT_CREDENTIAL_HEADER, ENROLMENT_VERIFY_PATH, SignedEnrolmentOffer,
};
use grdr_wire::x509_ca::{parse_x509_ca_constraints_der, x509_spki_sha256_hex};
use reqwest::header::HeaderValue;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject as _};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

use crate::EgressError;
use crate::http::{classify_send_error, client_setup_error, enrolment_client, read_bounded_body};
use crate::target::PinnedTarget;

/// How a joining machine authenticates the enrolment server.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnrolmentTlsTrust<'a> {
    /// PEM roots the administrator handed over; without them the public roots apply.
    pub anchors: Option<&'a str>,
    /// Hex SHA-256 fingerprints of the server certificate's public key. When set, the server's
    /// certificate key must match one; without `anchors` the fingerprint alone identifies it.
    pub spki_pins: &'a [String],
}

/// What an enrolment origin said about a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrolmentVerdict {
    /// The credential is an active enrolment key and the server signed these terms for it.
    Offered(SignedEnrolmentOffer),
    /// The origin refused the credential with this HTTP status.
    Refused(u16),
}

/// A server whose certificate key must hash to one of `pins`. With handed-over roots the chain
/// must verify too; with a fingerprint alone the fingerprint is the server's identity, the way a
/// pinned SSH host key is. The handshake signature is always checked against that key.
#[derive(Debug)]
struct SpkiPinned {
    pins: Vec<String>,
    chain: Option<Arc<dyn ServerCertVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for SpkiPinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(chain) = &self.chain {
            chain.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        let fingerprint = x509_spki_sha256_hex(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if !self.pins.contains(&fingerprint) {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Checks a credential at an already vetted enrolment origin and returns the server's signed
/// offer for an active key. The request goes through the machine's configured proxy when there is
/// one; the TLS checks above hold end to end through it.
pub async fn verify_enrolment(
    target: PinnedTarget,
    token: &str,
    trust: EnrolmentTlsTrust<'_>,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<EnrolmentVerdict, EgressError> {
    verify_enrolment_with_proxy(target, token, trust, timeout, max_response_bytes, None).await
}

pub(crate) async fn verify_enrolment_with_proxy(
    mut target: PinnedTarget,
    token: &str,
    trust: EnrolmentTlsTrust<'_>,
    timeout: Duration,
    max_response_bytes: usize,
    explicit_proxy: Option<reqwest::Proxy>,
) -> Result<EnrolmentVerdict, EgressError> {
    let proxied = explicit_proxy.is_some() || crate::proxy_applies_to(&target.url);
    if !proxied && target.url.domain().is_some() && target.addrs.is_empty() {
        return Err(EgressError::Denied(
            "pinned domain target has no checked addresses and no proxy applies".to_owned(),
        ));
    }
    target.url.set_path(ENROLMENT_VERIFY_PATH);
    let tls_config = enrolment_tls_config(trust)?;
    let mut credential = HeaderValue::from_str(token)
        .map_err(|_| EgressError::InvalidRequest("invalid enrolment credential".into()))?;
    credential.set_sensitive(true);
    let response = enrolment_client(&target, timeout, explicit_proxy)
        .tls_backend_preconfigured(tls_config)
        .build()
        .map_err(client_setup_error)?
        .post(target.url)
        .header(ENROLMENT_CREDENTIAL_HEADER, credential)
        .send()
        .await
        .map_err(classify_send_error)?;
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        return Ok(EnrolmentVerdict::Refused(status.as_u16()));
    }
    let body = read_bounded_body(response, max_response_bytes).await?;
    serde_json::from_slice(&body)
        .map(EnrolmentVerdict::Offered)
        .map_err(|_| EgressError::ResponseRejected("invalid enrolment offer".into()))
}

/// TLS 1.3 client settings for the enrolment request.
pub fn enrolment_tls_config(trust: EnrolmentTlsTrust<'_>) -> Result<ClientConfig, EgressError> {
    let provider = crate::fips_rustls_provider()?;
    let verifier = enrolment_cert_verifier(trust, &provider)?;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| EgressError::Settings(format!("TLS 1.3 setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

fn enrolment_cert_verifier(
    trust: EnrolmentTlsTrust<'_>,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, EgressError> {
    let pin_only = trust.anchors.is_none() && !trust.spki_pins.is_empty();
    let chain = if pin_only {
        None
    } else {
        Some(chain_verifier(trust.anchors, provider)?)
    };
    Ok(match chain {
        Some(chain) if trust.spki_pins.is_empty() => chain,
        chain => Arc::new(SpkiPinned {
            pins: trust
                .spki_pins
                .iter()
                .map(|pin| pin.to_ascii_lowercase())
                .collect(),
            chain,
            algorithms: provider.signature_verification_algorithms,
        }),
    })
}

/// The chain check: the handed-over roots, or the platform's roots when there are none.
fn chain_verifier(
    anchors: Option<&str>,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, EgressError> {
    let Some(pem) = anchors else {
        let platform = rustls_platform_verifier::Verifier::new(Arc::clone(provider))
            .map_err(|e| EgressError::Settings(format!("platform TLS verifier failed: {e}")))?;
        return Ok(Arc::new(platform));
    };
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = item.map_err(|_| EgressError::Settings("invalid enrolment CA bundle".into()))?;
        parse_x509_ca_constraints_der(cert.as_ref())
            .map_err(|_| EgressError::Settings("invalid enrolment CA anchor".into()))?;
        roots
            .add(cert)
            .map_err(|_| EgressError::Settings("invalid enrolment CA root".into()))?;
    }
    if roots.is_empty() {
        return Err(EgressError::Settings("empty enrolment CA bundle".into()));
    }
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
            .build()
            .map_err(|e| EgressError::Settings(format!("enrolment TLS verifier failed: {e}")))?;
    Ok(verifier)
}

#[cfg(test)]
#[path = "enrol_verify_tests.rs"]
mod tests;
