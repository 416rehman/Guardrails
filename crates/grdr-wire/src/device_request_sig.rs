// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! RFC 9421 device HTTP request signing, verification, and next-key payload helpers.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SigningKeypair, sha256_digest, verify_ed25519_raw};

use crate::WireError;
use crate::fleet_response::{compute_rfc9530_sha256_digest, is_valid_rfc9421_token};

use super::{
    DeviceRequestProof, DeviceRequestTarget, ENROL_TOKEN_HEADER, REQUEST_SIGNATURE_TTL_S,
    Rfc9421RequestHeaders, SignedDeviceHeaders, SignedDeviceRequest, TransportKeyCertificate,
    invalid_request, valid_header_value, validate_token,
};

const COVERED: &str =
    "\"@method\" \"@target-uri\" \"content-type\" \"content-digest\" \"grdr-device\" \"grdr-cert\"";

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
