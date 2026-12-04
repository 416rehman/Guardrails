// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! RFC 9421 request signing with an ephemeral transport key (`D-22`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SigningKeypair, sha256_digest};
use grdr_wire::fleet_response::compute_rfc9530_sha256_digest;

use crate::auth_certs::{RequestKind, TransportKeyCertificate};
use crate::error::UplinkError;
use crate::rfc9421::{REQUEST_SIGNATURE_TTL_S, Rfc9421RequestHeaders, validate_rfc9421_token};

/// Per-epoch RFC 9421 signer that never holds long-lived device identity private keys.
#[derive(Clone)]
pub struct EphemeralTransportSigner {
    transport_keypair: SigningKeypair,
    cert: TransportKeyCertificate,
    cert_b64: String,
}

impl EphemeralTransportSigner {
    /// Construct a per-epoch signer pinned to an expected enrolled device public key and timestamp.
    pub fn new_verified_against_device(
        transport_keypair: SigningKeypair,
        cert: TransportKeyCertificate,
        expected_device_public_key_b64: &str,
        now_unix_s: i64,
    ) -> Result<Self, UplinkError> {
        cert.validate_against_device_key(expected_device_public_key_b64, Some(now_unix_s))?;
        Self::finish_build(transport_keypair, cert)
    }

    pub(crate) fn cert(&self) -> &TransportKeyCertificate {
        &self.cert
    }

    fn finish_build(
        transport_keypair: SigningKeypair,
        cert: TransportKeyCertificate,
    ) -> Result<Self, UplinkError> {
        if cert.transport_key_id != transport_keypair.key_id()
            || cert.transport_public_key_b64 != transport_keypair.public_key_b64()
        {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport certificate key binding does not match ephemeral keypair"
                    .to_string(),
            });
        }
        let cert_b64 = cert.to_header_b64()?;
        Ok(Self {
            transport_keypair,
            cert,
            cert_b64,
        })
    }

    /// Sign an outbound HTTP request per RFC 9421 (`tag="grdr-uplink-v1"`).
    pub fn sign_request(
        &self,
        method: &str,
        target_uri: &str,
        body: &[u8],
        kind: RequestKind,
        created_unix_s: i64,
        nonce: Option<&str>,
    ) -> Result<Rfc9421RequestHeaders, UplinkError> {
        validate_rfc9421_token("method", method)?;
        validate_rfc9421_token("target_uri", target_uri)?;
        if let Some(n) = nonce {
            validate_rfc9421_token("nonce", n)?;
        }
        if created_unix_s < self.cert.not_before_unix_s
            || created_unix_s > self.cert.not_after_unix_s
        {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport key certificate outside valid epoch window".to_string(),
            });
        }
        if kind == RequestKind::CheckIn && nonce.is_none_or(|n| n.trim().is_empty()) {
            return Err(UplinkError::SignatureCreationFailed {
                detail: "CheckIn requests require a fresh anti-replay nonce".to_string(),
            });
        }

        let content_digest = compute_rfc9530_sha256_digest(body);
        let expires_unix_s = created_unix_s.saturating_add(REQUEST_SIGNATURE_TTL_S);
        let keyid = &self.cert.transport_key_id;
        let nonce_param = nonce
            .filter(|n| !n.is_empty())
            .map(|n| format!(";nonce=\"{n}\""))
            .unwrap_or_default();

        let params = format!(
            "(\"@method\" \"@target-uri\" \"content-digest\" \"grdr-device\" \"grdr-cert\");created={created_unix_s};expires={expires_unix_s};keyid=\"{keyid}\";alg=\"ed25519\";tag=\"grdr-uplink-v1\"{nonce_param}"
        );
        let signature_base = format!(
            "\"@method\": {}\n\"@target-uri\": {target_uri}\n\"content-digest\": {content_digest}\n\"grdr-device\": {}\n\"grdr-cert\": {}\n\"@signature-params\": {params}",
            method.to_ascii_uppercase(),
            self.cert.device_id,
            self.cert_b64,
        );
        let sig_b64 = self
            .transport_keypair
            .sign_bytes("grdr-uplink-v1", signature_base.as_bytes());
        let sig_hash = sha256_digest(sig_b64.as_bytes());
        let request_sig_digest_b64 = STANDARD.encode(sig_hash);

        Ok(Rfc9421RequestHeaders {
            content_digest,
            signature_input: format!("sig1={params}"),
            signature: format!("sig1=:{sig_b64}:"),
            grdr_device: self.cert.device_id.clone(),
            grdr_cert_b64: self.cert_b64.clone(),
            request_sig_digest_b64,
            created_unix_s,
        })
    }
}

impl std::fmt::Debug for EphemeralTransportSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralTransportSigner")
            .field("device_id", &self.cert.device_id)
            .field("transport_key_id", &self.cert.transport_key_id)
            .finish_non_exhaustive()
    }
}
