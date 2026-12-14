// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{
    SigningKeypair, constant_time_eq, sha256_digest, sha256_hex, validate_ed25519_public_key,
    verify_bytes, verify_ed25519_raw,
};
use serde::{Deserialize, Serialize};

use crate::WireError;
use crate::fleet_response::{compute_rfc9530_sha256_digest, is_valid_rfc9421_token};

pub const ENROL_DEVICE_PATH: &str = "/grdr.api.inventory.v1alpha1.InventoryService/EnrolDevice";
pub const CHECKIN_PATH: &str = "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin";
pub const INGEST_PATH: &str = "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch";
pub const ROTATE_DEVICE_KEY_PATH: &str =
    "/grdr.api.inventory.v1alpha1.InventoryService/RotateDeviceKey";
pub const REPORT_UPDATE_PATH: &str = "/grdr.fleet.v1alpha1.FleetService/ReportUpdate";
pub const PENDING_COMMANDS_PATH: &str = "/grdr.fleet.v1alpha1.FleetService/PendingCommands";
pub const ENROL_TOKEN_HEADER: &str = "x-guardrails-enroll-token";
pub const DEVICE_JSON_CONTENT_TYPE: &str = "application/json";
pub const REQUEST_SIGNATURE_TTL_S: i64 = 300;
pub const DEVICE_NOT_ENROLLED: &str = "GRDR-ENROL-0003";
pub const NEXT_DEVICE_KEY_DOMAIN: &str = "grdr.next-device-key.v1";
/// Maximum lifetime permitted on an ephemeral per-epoch transport key certificate (24 hours).
pub const MAX_TRANSPORT_CERT_LIFETIME_S: i64 = 86_400;

const COVERED: &str =
    "\"@method\" \"@target-uri\" \"content-type\" \"content-digest\" \"grdr-device\" \"grdr-cert\"";
const TRANSPORT_CERT_DOMAIN: &str = "grdr-transport-cert-v1";

/// A transport key can sign requests within its lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUse {
    DeviceIdentity,
    Transport,
}

/// Request classification (`CheckIn` binds an explicit anti-replay `nonce`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestKind {
    CheckIn,
    PushBatch,
    CommandPoll,
}

/// Short-lived transport key certificate signed by the privileged daemon's device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportKeyCertificate {
    pub cert_version: u32,
    pub device_id: String,
    pub deployment_id: String,
    pub transport_key_id: String,
    pub transport_public_key_b64: String,
    pub use_kind: KeyUse,
    pub not_before_unix_s: i64,
    pub not_after_unix_s: i64,
    pub device_key_id: String,
    pub device_public_key_b64: String,
    pub device_signature_b64: String,
}

pub struct DeviceRequestProof {
    pub device_id: String,
    pub certificate: TransportKeyCertificate,
    pub nonce: String,
    pub expires_at: i64,
    pub binding: String,
}

pub struct SignedDeviceHeaders<'a> {
    pub target: DeviceRequestTarget<'a>,
    pub device_id: &'a str,
    pub certificate: &'a str,
    pub content_digest: &'a str,
    pub signature_input: &'a str,
    pub signature: &'a str,
}

pub struct SignedDeviceRequest<'a> {
    pub target: DeviceRequestTarget<'a>,
    pub body: &'a [u8],
    pub device_id: &'a str,
    pub certificate: &'a str,
    pub content_digest: &'a str,
    pub signature_input: &'a str,
    pub signature: &'a str,
}

pub struct DeviceRequestTarget<'a> {
    pub method: &'a str,
    pub uri: &'a str,
    pub content_type: &'a str,
    pub enrol_token: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rfc9421RequestHeaders {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
    pub grdr_device: String,
    pub grdr_cert_b64: String,
    pub request_sig_digest_b64: String,
    pub created_unix_s: i64,
}

impl TransportKeyCertificate {
    pub fn issue(
        device_signer: &SigningKeypair,
        device_id: impl Into<String>,
        deployment_id: impl Into<String>,
        transport_keypair: &SigningKeypair,
        not_before_unix_s: i64,
        ttl_s: i64,
    ) -> Result<Self, WireError> {
        let device_id = device_id.into();
        let deployment_id = deployment_id.into();
        validate_token("device_id", &device_id)?;
        validate_token("deployment_id", &deployment_id)?;
        if ttl_s <= 0 || ttl_s > MAX_TRANSPORT_CERT_LIFETIME_S {
            return Err(WireError::Crypto(format!(
                "transport cert TTL {ttl_s}s out of bounds (1..={MAX_TRANSPORT_CERT_LIFETIME_S})"
            )));
        }
        let not_after_unix_s = not_before_unix_s.checked_add(ttl_s).ok_or_else(|| {
            WireError::Crypto("transport cert expiry timestamp overflow".to_string())
        })?;
        let mut cert = Self {
            cert_version: 1,
            device_id,
            deployment_id,
            transport_key_id: transport_keypair.key_id().to_string(),
            transport_public_key_b64: transport_keypair.public_key_b64(),
            use_kind: KeyUse::Transport,
            not_before_unix_s,
            not_after_unix_s,
            device_key_id: device_signer.key_id().to_string(),
            device_public_key_b64: device_signer.public_key_b64(),
            device_signature_b64: String::new(),
        };
        let canonical = cert.canonical_payload()?;
        cert.device_signature_b64 = device_signer.sign_bytes(TRANSPORT_CERT_DOMAIN, &canonical);
        Ok(cert)
    }

    /// Check certificate structure and optional expiry. Verify the issuer separately.
    pub fn validate(&self, now_unix_s: Option<i64>) -> Result<(), WireError> {
        if self.cert_version != 1 {
            return Err(WireError::Crypto(format!(
                "unsupported transport cert_version {}",
                self.cert_version
            )));
        }
        if self.use_kind != KeyUse::Transport {
            return Err(WireError::Crypto(
                "ephemeral signer requires KeyUse::Transport certificate".to_string(),
            ));
        }
        validate_token("device_id", &self.device_id)?;
        validate_token("deployment_id", &self.deployment_id)?;
        validate_token("transport_key_id", &self.transport_key_id)?;
        validate_token("device_key_id", &self.device_key_id)?;
        if self.not_after_unix_s <= self.not_before_unix_s
            || self.not_after_unix_s.saturating_sub(self.not_before_unix_s)
                > MAX_TRANSPORT_CERT_LIFETIME_S
        {
            return Err(WireError::Crypto(
                "transport cert lifetime invalid or exceeds 24h maximum".to_string(),
            ));
        }
        if let Some(now_s) = now_unix_s
            && (now_s < self.not_before_unix_s || now_s > self.not_after_unix_s)
        {
            return Err(WireError::Crypto(
                "transport key certificate outside valid epoch window".to_string(),
            ));
        }
        let _ = decode_ed25519_key_32(
            &self.transport_public_key_b64,
            "transport Ed25519 public key",
        )?;
        let _ = decode_ed25519_key_32(&self.device_public_key_b64, "device Ed25519 public key")?;
        if self.device_signature_b64 != self.device_signature_b64.trim() {
            return Err(WireError::Crypto(
                "transport cert device signature must not contain leading or trailing whitespace"
                    .to_string(),
            ));
        }
        let sig_raw = STANDARD.decode(&self.device_signature_b64).map_err(|_| {
            WireError::Crypto(
                "missing or invalid base64 device signature on transport cert".to_string(),
            )
        })?;
        if sig_raw.len() != 64 {
            return Err(WireError::Crypto(
                "transport cert device signature must be 64 bytes".to_string(),
            ));
        }
        let canonical = self.canonical_payload()?;
        verify_bytes(
            &self.device_public_key_b64,
            TRANSPORT_CERT_DOMAIN,
            &canonical,
            &self.device_signature_b64,
        )
        .map_err(|_| {
            WireError::Crypto("transport cert device Ed25519 signature verification failed".into())
        })?;
        Ok(())
    }

    pub fn validate_against_device_key(
        &self,
        expected_device_public_key_b64: &str,
        now_unix_s: Option<i64>,
    ) -> Result<(), WireError> {
        let expected = decode_ed25519_key_32(
            expected_device_public_key_b64,
            "expected device Ed25519 public key",
        )?;
        let embedded =
            decode_ed25519_key_32(&self.device_public_key_b64, "device Ed25519 public key")?;
        if !constant_time_eq(&expected, &embedded) {
            return Err(WireError::Crypto(
                "transport cert device public key does not match enrolled device key".to_string(),
            ));
        }
        self.validate(now_unix_s)
    }

    /// Encode this certificate as base64 JSON for the `Grdr-Cert` header.
    pub fn to_header_b64(&self) -> Result<String, WireError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| WireError::Crypto(format!("failed to serialize transport cert: {e}")))?;
        Ok(STANDARD.encode(json))
    }

    /// Decode and cryptographically validate a `Grdr-Cert` header value against `now_unix_s`.
    pub fn from_verified_header_b64(b64: &str, now_unix_s: i64) -> Result<Self, WireError> {
        let trimmed = b64.trim();
        if trimmed.len() > 4096 {
            return Err(invalid_request());
        }
        let raw = STANDARD.decode(trimmed).map_err(|_| invalid_request())?;
        let cert: Self = serde_json::from_slice(&raw).map_err(|_| invalid_request())?;
        cert.validate(Some(now_unix_s))?;
        Ok(cert)
    }

    pub fn canonical_payload(&self) -> Result<Vec<u8>, WireError> {
        let signable = (
            self.cert_version,
            &self.device_id,
            &self.deployment_id,
            &self.transport_key_id,
            &self.transport_public_key_b64,
            self.use_kind,
            self.not_before_unix_s,
            self.not_after_unix_s,
            &self.device_key_id,
            &self.device_public_key_b64,
        );
        serde_json::to_vec(&signable)
            .map_err(|e| WireError::Crypto(format!("canonical cert encode failed: {e}")))
    }
}

fn decode_ed25519_key_32(b64: &str, label: &str) -> Result<[u8; 32], WireError> {
    if b64 != b64.trim() {
        return Err(WireError::Crypto(format!(
            "{label} must not contain leading or trailing whitespace"
        )));
    }
    let raw = STANDARD
        .decode(b64)
        .map_err(|_| WireError::Crypto(format!("invalid base64 {label}")))?;
    let key: [u8; 32] = raw
        .try_into()
        .map_err(|_| WireError::Crypto(format!("{label} must be 32 bytes")))?;
    validate_ed25519_public_key(&key)
        .map_err(|e| WireError::Crypto(format!("invalid {label}: {e}")))?;
    Ok(key)
}

pub fn device_id_for_key(public_key_b64: &str) -> String {
    let hex = sha256_hex(public_key_b64.as_bytes());
    let short = hex.get(..24).unwrap_or(&hex);
    format!("dev-{short}")
}

fn invalid_request() -> WireError {
    WireError::Crypto("invalid signed device request".into())
}

fn validate_token(field: &str, value: &str) -> Result<(), WireError> {
    if !is_valid_rfc9421_token(value) {
        return Err(WireError::Crypto(format!("invalid RFC 9421 {field}")));
    }
    Ok(())
}

fn valid_header_value(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn valid_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce.len() <= 128
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn covered_components(enrolment: bool) -> String {
    if enrolment {
        format!("({COVERED} \"{ENROL_TOKEN_HEADER}\")")
    } else {
        format!("({COVERED})")
    }
}

fn signature_params(
    covered: &str,
    created: i64,
    expires: i64,
    key: &str,
    nonce: Option<&str>,
) -> String {
    let nonce_param = nonce.map_or_else(String::new, |n| format!(";nonce=\"{n}\""));
    format!(
        "{covered};created={created};expires={expires};keyid=\"{key}\";alg=\"ed25519\";tag=\"grdr-uplink-v1\"{nonce_param}"
    )
}

fn signature_base(
    target: &DeviceRequestTarget<'_>,
    digest: &str,
    device_id: &str,
    certificate: &str,
    params: &str,
) -> zeroize::Zeroizing<String> {
    use std::fmt::Write as _;

    let prefix = format!(
        "\"@method\": {}\n\"@target-uri\": {}\n\"content-type\": {}\n\"content-digest\": {digest}\n\"grdr-device\": {device_id}\n\"grdr-cert\": {certificate}\n",
        target.method, target.uri, target.content_type,
    );
    let parameter_line = format!("\"@signature-params\": {params}");
    let token_line_len = target.enrol_token.map_or(0, |token| {
        ENROL_TOKEN_HEADER
            .len()
            .saturating_add(token.len())
            .saturating_add("\"\": \n".len())
    });
    let capacity = prefix
        .len()
        .saturating_add(token_line_len)
        .saturating_add(parameter_line.len());
    let mut base = zeroize::Zeroizing::new(String::with_capacity(capacity));
    base.push_str(&prefix);
    if let Some(token) = target.enrol_token {
        let _ = writeln!(base, "\"{ENROL_TOKEN_HEADER}\": {token}");
    }
    base.push_str(&parameter_line);
    base
}

pub fn sign_device_request(
    signer: &SigningKeypair,
    cert: &TransportKeyCertificate,
    target: DeviceRequestTarget<'_>,
    body: &[u8],
    created: i64,
    nonce: Option<&str>,
) -> Result<Rfc9421RequestHeaders, WireError> {
    validate_token("method", target.method)?;
    validate_token("target_uri", target.uri)?;
    if !valid_header_value(target.content_type) {
        return Err(WireError::Crypto("invalid RFC 9421 content_type".into()));
    }
    if target
        .enrol_token
        .is_some_and(|token| !valid_header_value(token))
    {
        return Err(WireError::Crypto("invalid RFC 9421 enrol_token".into()));
    }
    if nonce.is_some_and(|n| !valid_nonce(n)) {
        return Err(invalid_request());
    }
    cert.validate(Some(created))?;
    let cert_b64 = cert.to_header_b64()?;
    let digest = compute_rfc9530_sha256_digest(body);
    let params = signature_params(
        &covered_components(target.enrol_token.is_some()),
        created,
        created
            .saturating_add(REQUEST_SIGNATURE_TTL_S)
            .min(cert.not_after_unix_s),
        signer.key_id(),
        nonce,
    );
    let base = signature_base(&target, &digest, &cert.device_id, &cert_b64, &params);
    let signature = STANDARD.encode(signer.sign_ed25519_raw(base.as_bytes()));
    Ok(Rfc9421RequestHeaders {
        content_digest: digest,
        signature_input: format!("sig1={params}"),
        signature: format!("sig1=:{signature}:"),
        grdr_device: cert.device_id.clone(),
        grdr_cert_b64: cert_b64,
        request_sig_digest_b64: STANDARD.encode(sha256_digest(signature.as_bytes())),
        created_unix_s: created,
    })
}

impl SignedDeviceHeaders<'_> {
    pub fn verify(&self, deployment_id: &str, now: i64) -> Result<DeviceRequestProof, WireError> {
        let bad = invalid_request;
        let params = self.signature_input.strip_prefix("sig1=").ok_or_else(bad)?;
        let covered = covered_components(self.target.enrol_token.is_some());
        let after_covered = params.strip_prefix(&covered).ok_or_else(bad)?;
        let mut fields = after_covered.split(';').skip(1);
        let created: i64 = fields
            .next()
            .and_then(|f| f.strip_prefix("created="))
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)?;
        let expires: i64 = fields
            .next()
            .and_then(|f| f.strip_prefix("expires="))
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)?;
        let nonce = params
            .rsplit_once(";nonce=\"")
            .and_then(|(_, n)| n.strip_suffix('"'))
            .filter(|n| valid_nonce(n))
            .ok_or_else(bad)?;
        if created > now
            || expires <= now
            || expires <= created
            || expires.saturating_sub(created) > REQUEST_SIGNATURE_TTL_S
            || !is_valid_rfc9421_token(self.target.method)
            || !is_valid_rfc9421_token(self.target.uri)
            || !valid_header_value(self.target.content_type)
            || self
                .target
                .enrol_token
                .is_some_and(|token| !valid_header_value(token))
        {
            return Err(bad());
        }
        let cert = TransportKeyCertificate::from_verified_header_b64(self.certificate, now)?;
        if self.device_id != cert.device_id
            || cert.deployment_id != deployment_id
            || created < cert.not_before_unix_s
            || expires > cert.not_after_unix_s
            || params
                != signature_params(
                    &covered,
                    created,
                    expires,
                    &cert.transport_key_id,
                    Some(nonce),
                )
        {
            return Err(bad());
        }
        let public_key = STANDARD
            .decode(&cert.transport_public_key_b64)
            .map_err(|_| bad())?
            .try_into()
            .map_err(|_| bad())?;
        let sig_b64 = self
            .signature
            .strip_prefix("sig1=:")
            .and_then(|s| s.strip_suffix(':'))
            .ok_or_else(bad)?;
        let signature = STANDARD
            .decode(sig_b64)
            .map_err(|_| bad())?
            .try_into()
            .map_err(|_| bad())?;
        let base = signature_base(
            &self.target,
            self.content_digest,
            self.device_id,
            self.certificate,
            params,
        );
        verify_ed25519_raw(&public_key, base.as_bytes(), &signature).map_err(|_| bad())?;
        Ok(DeviceRequestProof {
            device_id: cert.device_id.clone(),
            certificate: cert,
            nonce: nonce.to_owned(),
            expires_at: expires,
            binding: STANDARD.encode(sha256_digest(sig_b64.as_bytes())),
        })
    }
}

impl SignedDeviceRequest<'_> {
    pub fn verify(&self, deployment_id: &str, now: i64) -> Result<DeviceRequestProof, WireError> {
        if self.content_digest != compute_rfc9530_sha256_digest(self.body) {
            return Err(invalid_request());
        }
        SignedDeviceHeaders {
            target: DeviceRequestTarget {
                method: self.target.method,
                uri: self.target.uri,
                content_type: self.target.content_type,
                enrol_token: self.target.enrol_token,
            },
            device_id: self.device_id,
            certificate: self.certificate,
            content_digest: self.content_digest,
            signature_input: self.signature_input,
            signature: self.signature,
        }
        .verify(deployment_id, now)
    }
}

impl DeviceRequestProof {
    pub fn verify_device_key(&self, key_id: &str, public_key_b64: &str) -> Result<(), WireError> {
        if self.certificate.device_key_id != key_id {
            return Err(invalid_request());
        }
        self.certificate
            .validate_against_device_key(public_key_b64, None)
            .map_err(|_| invalid_request())
    }
}

pub fn next_device_key_payload(
    deployment_id: &str,
    device_id: &str,
    old_key_id: &str,
    next: &grdr_model::TrustedKeyInfo,
) -> Result<Vec<u8>, WireError> {
    serde_json::to_vec(&(
        deployment_id,
        device_id,
        old_key_id,
        &next.key_id,
        &next.public_key_b64,
    ))
    .map_err(|e| WireError::Codec(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_or_control_bytes_in_header_fields() {
        let device = SigningKeypair::generate().expect("device key");
        let transport = SigningKeypair::generate().expect("transport key");
        let device_id = device_id_for_key(&device.public_key_b64());
        let cert =
            TransportKeyCertificate::issue(&device, &device_id, "dep-1", &transport, 1_000, 300)
                .expect("issue transport cert");
        let uri = "https://fleet.example.test/v1/enrol";
        let plain_headers = sign_device_request(
            &transport,
            &cert,
            DeviceRequestTarget {
                method: "POST",
                uri,
                content_type: "application/json",
                enrol_token: None,
            },
            b"{}",
            1_000,
            Some("nonce-plain"),
        )
        .expect("sign plain request");
        let token_headers = sign_device_request(
            &transport,
            &cert,
            DeviceRequestTarget {
                method: "POST",
                uri,
                content_type: "application/json",
                enrol_token: Some("enrol-tok-1"),
            },
            b"{}",
            1_000,
            Some("nonce-token"),
        )
        .expect("sign enrolment request");

        for (method, target_uri, content_type, enrol_token) in [
            ("POST", uri, "", None),
            ("POST", uri, "application/json\r\nX-Injected: 1", None),
            ("POST", uri, "application/json\n", None),
            ("POST", uri, "application/json\0", None),
            ("POST", uri, "application/json\t", None),
            ("POST", uri, "application/json\x7f", None),
            ("POST", uri, "application/json", Some("")),
            ("POST", uri, "application/json", Some("tok\r\n")),
            ("POST", uri, "application/json", Some("tok\0")),
            ("POST", uri, "application/json", Some("tok\t")),
            ("POST", uri, "application/json", Some("tok\x7f")),
            ("", uri, "application/json", None),
            ("POST\r\n", uri, "application/json", None),
            ("POST", "", "application/json", None),
            (
                "POST",
                "https://fleet.example.test/v1/enrol\r\nX: 1",
                "application/json",
                None,
            ),
            (
                "POST",
                "https://fleet.example.test/v1/enrol\0",
                "application/json",
                None,
            ),
        ] {
            assert!(
                sign_device_request(
                    &transport,
                    &cert,
                    DeviceRequestTarget {
                        method,
                        uri: target_uri,
                        content_type,
                        enrol_token,
                    },
                    b"{}",
                    1_000,
                    Some("nonce-bad"),
                )
                .is_err()
            );

            let base = if enrol_token.is_some() {
                &token_headers
            } else {
                &plain_headers
            };
            let candidate = SignedDeviceRequest {
                target: DeviceRequestTarget {
                    method,
                    uri: target_uri,
                    content_type,
                    enrol_token,
                },
                body: b"{}",
                device_id: &base.grdr_device,
                certificate: &base.grdr_cert_b64,
                content_digest: &base.content_digest,
                signature_input: &base.signature_input,
                signature: &base.signature,
            };
            assert!(candidate.verify("dep-1", 1_000).is_err());
        }
    }
}
