// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! RFC 9421 response proof of a fleet reply (`D-22`): the header names, the response-key
//! certificate and the signer. `grdr-server` signs with it and `grdr-uplink` verifies.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SigningKeypair, sha256_digest};
use serde::{Deserialize, Serialize};

use crate::WireError;
use crate::limits::{EmbeddedLimits, embedded_limits};

const SECONDS_PER_HOUR: i64 = 3_600;

pub const HEADER_CONTENT_DIGEST: &str = "content-digest";
pub const HEADER_SIGNATURE_INPUT: &str = "signature-input";
pub const HEADER_SIGNATURE: &str = "signature";
pub const HEADER_RESPONSE_CERT: &str = "grdr-response-cert";
pub const HEADER_SERVER_TIME: &str = "x-grdr-server-time";
pub const HEADER_CHECKIN_SIGNATURE: &str = "x-grdr-checkin-signature";
/// Request header carrying the digest of the request signature that a response binds to.
pub const HEADER_REQUEST_BINDING: &str = "x-grdr-req-digest";

pub const RESPONSE_SIGNATURE_TAG: &str = "grdr-fleet-v1";
pub const RESPONSE_CERT_DOMAIN: &str = "grdr-response-cert-v1";
/// Covered components of every response signature.
pub const REQUIRED_RESPONSE_COVERED: &str = "(\"content-digest\")";

/// Short-lived response-signing certificate that a pinned fleet key vouches for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseKeyCertificate {
    pub cert_version: u32,
    pub fleet_key_id: String,
    pub deployment_id: String,
    pub cell_id: String,
    pub response_key_id: String,
    pub response_public_key_b64: String,
    pub not_before_unix_s: i64,
    pub not_after_unix_s: i64,
    pub fleet_signature_b64: String,
}

/// The three headers that prove one response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseSignature {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
}

impl ResponseKeyCertificate {
    /// Issue a certificate for `response_keypair`, signed by `fleet_signer`.
    pub fn issue(
        fleet_signer: &SigningKeypair,
        deployment_id: impl Into<String>,
        cell_id: impl Into<String>,
        response_keypair: &SigningKeypair,
        not_before_unix_s: i64,
        not_after_unix_s: i64,
    ) -> Result<Self, WireError> {
        let max_ttl = max_response_cert_lifetime_s()?;
        if not_after_unix_s <= not_before_unix_s
            || not_after_unix_s.saturating_sub(not_before_unix_s) > max_ttl
        {
            return Err(WireError::Crypto(format!(
                "response cert lifetime invalid or exceeds {max_ttl}s ceiling"
            )));
        }
        let mut cert = Self {
            cert_version: 1,
            fleet_key_id: fleet_signer.key_id().to_string(),
            deployment_id: deployment_id.into(),
            cell_id: cell_id.into(),
            response_key_id: response_keypair.key_id().to_string(),
            response_public_key_b64: response_keypair.public_key_b64(),
            not_before_unix_s,
            not_after_unix_s,
            fleet_signature_b64: String::new(),
        };
        let canonical = cert.canonical_payload()?;
        cert.fleet_signature_b64 = fleet_signer.sign_bytes(RESPONSE_CERT_DOMAIN, &canonical);
        Ok(cert)
    }

    /// Canonical tuple that the fleet key signs.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, WireError> {
        let signable = (
            self.cert_version,
            &self.fleet_key_id,
            &self.deployment_id,
            &self.cell_id,
            &self.response_key_id,
            &self.response_public_key_b64,
            self.not_before_unix_s,
            self.not_after_unix_s,
        );
        serde_json::to_vec(&signable)
            .map_err(|e| WireError::Codec(format!("canonical response cert encode failed: {e}")))
    }

    /// Base64 JSON form carried in the `Grdr-Response-Cert` header.
    pub fn to_header_b64(&self) -> Result<String, WireError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| WireError::Codec(format!("response cert encode failed: {e}")))?;
        Ok(STANDARD.encode(json))
    }

    /// Parse the `Grdr-Response-Cert` header form; it checks nothing about the certificate.
    pub fn from_header_b64(raw: &str) -> Result<Self, WireError> {
        let json = STANDARD
            .decode(raw.trim())
            .map_err(|e| WireError::Codec(format!("invalid Grdr-Response-Cert base64: {e}")))?;
        serde_json::from_slice(&json)
            .map_err(|e| WireError::Codec(format!("invalid Grdr-Response-Cert JSON: {e}")))
    }

    /// Whether `at_unix_s` falls inside the certificate's validity window.
    #[must_use]
    pub fn covers(&self, at_unix_s: i64) -> bool {
        self.not_before_unix_s <= at_unix_s && at_unix_s <= self.not_after_unix_s
    }
}

/// Lifetime cap of a response-key certificate (`uplink.schedule.fleet_response_key_hours`).
pub fn max_response_cert_lifetime_s() -> Result<i64, WireError> {
    Ok(i64::from(response_limits()?.fleet_response_key_hours).saturating_mul(SECONDS_PER_HOUR))
}

/// Lifetime of one response signature (`uplink.schedule.fleet_response_signature_ttl_s`).
pub fn response_signature_ttl_s() -> Result<i64, WireError> {
    i64::try_from(response_limits()?.fleet_response_signature_ttl_s)
        .map_err(|_| WireError::Codec("fleet_response_signature_ttl_s exceeds i64".into()))
}

/// Longest signature lifetime a device accepts (`uplink.schedule.fleet_response_signature_max_ttl_s`).
pub fn max_response_signature_ttl_s() -> Result<i64, WireError> {
    i64::try_from(response_limits()?.fleet_response_signature_max_ttl_s)
        .map_err(|_| WireError::Codec("fleet_response_signature_max_ttl_s exceeds i64".into()))
}

fn response_limits() -> Result<EmbeddedLimits, WireError> {
    embedded_limits().map_err(|e| WireError::Codec(format!("response signature limits: {e}")))
}

/// A value safe to interpolate into a signature base and a quoted header parameter.
#[must_use]
pub fn is_valid_rfc9421_token(value: &str) -> bool {
    !value.is_empty()
        && !value
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'"' | b'\\' | b'\0') || b < 0x20 || b == 0x7f)
}

/// RFC 9530 `Content-Digest` value (`sha-256=:<base64>:`).
#[must_use]
pub fn compute_rfc9530_sha256_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(sha256_digest(body)))
}

/// Signature base that a response signature covers.
#[must_use]
pub fn response_signature_base(content_digest: &str, signature_params: &str) -> String {
    format!("\"content-digest\": {content_digest}\n\"@signature-params\": {signature_params}")
}

/// Sign `body` as the response to the request whose signature digest is `request_binding`.
pub fn sign_response(
    response_signer: &SigningKeypair,
    key_id: &str,
    request_binding: &str,
    body: &[u8],
    created_unix_s: i64,
) -> Result<ResponseSignature, WireError> {
    for (field, value) in [("keyid", key_id), ("req", request_binding)] {
        if !is_valid_rfc9421_token(value) {
            return Err(WireError::Crypto(format!(
                "unsafe character in RFC 9421 field '{field}'"
            )));
        }
    }
    let content_digest = compute_rfc9530_sha256_digest(body);
    let expires_unix_s = created_unix_s.saturating_add(response_signature_ttl_s()?);
    let params = format!(
        "{REQUIRED_RESPONSE_COVERED};created={created_unix_s};expires={expires_unix_s};keyid=\"{key_id}\";alg=\"ed25519\";tag=\"{RESPONSE_SIGNATURE_TAG}\";req=\"{request_binding}\""
    );
    let base = response_signature_base(&content_digest, &params);
    let sig_b64 = response_signer.sign_bytes(RESPONSE_SIGNATURE_TAG, base.as_bytes());
    Ok(ResponseSignature {
        content_digest,
        signature_input: format!("sig1={params}"),
        signature: format!("sig1=:{sig_b64}:"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_is_bounded_and_signed_by_the_fleet_key() {
        let fleet = SigningKeypair::generate().expect("fleet key");
        let response = SigningKeypair::generate().expect("response key");
        let cert = ResponseKeyCertificate::issue(&fleet, "dep-1", "cell-1", &response, 100, 200)
            .expect("issue");
        assert_eq!(cert.fleet_key_id, fleet.key_id());
        assert_eq!(cert.response_key_id, response.key_id());
        let canonical = cert.canonical_payload().expect("canonical");
        grdr_crypto::verify_bytes(
            &fleet.public_key_b64(),
            RESPONSE_CERT_DOMAIN,
            &canonical,
            &cert.fleet_signature_b64,
        )
        .expect("fleet signature verifies");

        let too_long = 100_i64
            .saturating_add(max_response_cert_lifetime_s().expect("limits"))
            .saturating_add(1);
        assert!(
            ResponseKeyCertificate::issue(&fleet, "dep-1", "cell-1", &response, 100, too_long)
                .is_err()
        );
        assert!(
            ResponseKeyCertificate::issue(&fleet, "dep-1", "cell-1", &response, 200, 200).is_err()
        );
    }

    #[test]
    fn response_signature_covers_digest_binding_and_time() {
        let signer = SigningKeypair::generate().expect("signer");
        let proof =
            sign_response(&signer, signer.key_id(), "binding-b64", b"body", 1_000).expect("sign");
        assert_eq!(proof.content_digest, compute_rfc9530_sha256_digest(b"body"));
        let expires = 1_000 + response_signature_ttl_s().expect("limits");
        assert!(proof.signature_input.starts_with(&format!(
            "sig1=(\"content-digest\");created=1000;expires={expires};"
        )));
        assert!(
            proof
                .signature_input
                .contains("tag=\"grdr-fleet-v1\";req=\"binding-b64\"")
        );

        let params = proof.signature_input.strip_prefix("sig1=").expect("prefix");
        let sig_b64 = proof
            .signature
            .strip_prefix("sig1=:")
            .and_then(|s| s.strip_suffix(':'))
            .expect("signature framing");
        let base = response_signature_base(&proof.content_digest, params);
        grdr_crypto::verify_bytes(
            &signer.public_key_b64(),
            RESPONSE_SIGNATURE_TAG,
            base.as_bytes(),
            sig_b64,
        )
        .expect("signature verifies over the shared base");
    }

    #[test]
    fn unsafe_binding_or_key_id_is_refused() {
        let signer = SigningKeypair::generate().expect("signer");
        assert!(sign_response(&signer, "k\"1", "b", b"x", 1).is_err());
        assert!(sign_response(&signer, "k1", "b\r\nx", b"x", 1).is_err());
        assert!(sign_response(&signer, "k1", "", b"x", 1).is_err());
    }
}
