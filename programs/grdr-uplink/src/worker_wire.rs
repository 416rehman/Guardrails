// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Request building and response-header helpers shared by the live check-in and flush paths.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::sha256_digest;
use grdr_model::proto_conv::{attempt_to_proto, receipt_to_proto};
use grdr_model::{ActionAttempt, DecisionReceipt, TrustedKeyInfo};
use grdr_proto::api::verdict::IngestBatchRequest;
use grdr_proto::common as pb;
use grdr_wire::generate_nonce;
use reqwest::header::HeaderMap;

use serde::Deserialize;

use crate::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, RequestKind, ResponseKeyCertificate,
    Rfc9421RequestHeaders,
};
use crate::error::UplinkError;
use crate::lanes::QueuedRecord;
use crate::rfc9421::compute_rfc9530_sha256_digest;
use crate::tls_pin::TlsPinPolicy;

#[derive(Deserialize)]
struct EnvelopeSigField {
    #[serde(default)]
    signature: Option<String>,
}

pub(crate) fn build_ingest_batch_request(
    device_id: &str,
    records: &[QueuedRecord],
) -> Result<IngestBatchRequest, UplinkError> {
    let mut attempts = Vec::new();
    let mut receipts = Vec::new();
    for rec in records {
        if let Ok(r) = serde_json::from_slice::<DecisionReceipt>(&rec.payload) {
            receipts.push(receipt_to_proto(&r));
        } else if let Ok(a) = serde_json::from_slice::<ActionAttempt>(&rec.payload) {
            attempts.push(attempt_to_proto(&a));
        } else if let Ok(pr) = serde_json::from_slice::<pb::DecisionReceipt>(&rec.payload) {
            receipts.push(pr);
        } else if let Ok(pa) = serde_json::from_slice::<pb::ActionAttempt>(&rec.payload) {
            attempts.push(pa);
        } else {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!(
                    "flush_spool record seq={} is neither valid DecisionReceipt nor ActionAttempt JSON",
                    rec.seq
                ),
            });
        }
    }
    Ok(IngestBatchRequest {
        device_id: device_id.to_string(),
        attempts,
        receipts,
    })
}

pub(crate) fn build_bound_request_headers(
    provided: Option<&Rfc9421RequestHeaders>,
    signer: Option<&EphemeralTransportSigner>,
    kind: RequestKind,
    device_id: &str,
    target_url: &str,
    body: &[u8],
    created_unix_s: i64,
) -> Result<Rfc9421RequestHeaders, UplinkError> {
    if let Some(h) = provided {
        return Ok(h.clone());
    }
    let nonce = generate_nonce().map_err(|e| UplinkError::SignatureCreationFailed {
        detail: e.to_string(),
    })?;
    if let Some(s) = signer {
        return s.sign_request("POST", target_url, body, kind, created_unix_s, Some(&nonce));
    }
    let content_digest = compute_rfc9530_sha256_digest(body);
    let binding_input = format!("{device_id}:{nonce}:{content_digest}");
    let request_sig_digest_b64 = STANDARD.encode(sha256_digest(binding_input.as_bytes()));
    Ok(Rfc9421RequestHeaders {
        content_digest,
        signature_input: format!(
            "sig1=(\"@method\" \"@target-uri\" \"content-digest\" \"grdr-device\");created={created_unix_s};nonce=\"{nonce}\""
        ),
        signature: String::new(),
        grdr_device: device_id.to_string(),
        grdr_cert_b64: String::new(),
        request_sig_digest_b64,
        created_unix_s,
    })
}

/// The RFC 9421 response proof headers of a fleet reply.
#[derive(Debug)]
pub(crate) struct SignedResponseHeaders {
    pub(crate) content_digest: String,
    pub(crate) signature_input: String,
    pub(crate) signature: String,
    pub(crate) response_cert: Option<ResponseKeyCertificate>,
    pub(crate) server_time_unix_s: i64,
}

pub(crate) fn extract_signed_response_headers(
    headers: &HeaderMap,
) -> Result<SignedResponseHeaders, UplinkError> {
    let content_digest = header_str(headers, "content-digest").unwrap_or_default();
    let signature_input =
        header_str(headers, "signature-input").ok_or_else(|| UplinkError::AckUnverified {
            reason: "fleet HTTP response missing Signature-Input header".to_string(),
        })?;
    let signature = header_str(headers, "signature").ok_or_else(|| UplinkError::AckUnverified {
        reason: "fleet HTTP response missing Signature header".to_string(),
    })?;
    let response_cert = match header_str(headers, "grdr-response-cert") {
        Some(raw_b64) if !raw_b64.trim().is_empty() => {
            let decoded =
                STANDARD
                    .decode(raw_b64.trim())
                    .map_err(|e| UplinkError::CertificateInvalid {
                        reason: format!("invalid Grdr-Response-Cert base64: {e}"),
                    })?;
            let cert: ResponseKeyCertificate =
                serde_json::from_slice(&decoded).map_err(|e| UplinkError::CertificateInvalid {
                    reason: format!("invalid Grdr-Response-Cert JSON: {e}"),
                })?;
            Some(cert)
        }
        _ => None,
    };
    let server_time_s = header_str(headers, "x-grdr-server-time")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .ok_or_else(|| UplinkError::AckUnverified {
            reason: "fleet HTTP response missing valid x-grdr-server-time header".to_string(),
        })?;
    Ok(SignedResponseHeaders {
        content_digest,
        signature_input,
        signature,
        response_cert,
        server_time_unix_s: server_time_s,
    })
}

pub(crate) fn extract_checkin_sig_b64(headers: &HeaderMap, body: &[u8]) -> String {
    if let Some(sig) = header_str(headers, "x-grdr-checkin-signature")
        && !sig.trim().is_empty()
    {
        return sig.trim().to_string();
    }
    extract_body_sig_b64(body)
}

pub(crate) fn extract_body_sig_b64(body: &[u8]) -> String {
    serde_json::from_slice::<EnvelopeSigField>(body)
        .ok()
        .and_then(|f| f.signature)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn anchor_to_trusted_keys(anchor: &FleetTrustAnchor) -> Vec<TrustedKeyInfo> {
    anchor
        .fleet_public_keys
        .iter()
        .map(|(k, v)| TrustedKeyInfo {
            key_id: k.clone(),
            public_key_b64: v.clone(),
        })
        .collect()
}

pub(crate) fn merge_directive_pins(base: &TlsPinPolicy, directive_pins: &[String]) -> TlsPinPolicy {
    let mut merged = base.clone();
    for pin in directive_pins {
        let trimmed = pin.trim();
        if !trimmed.is_empty()
            && !merged
                .pinned_spki_sha256
                .iter()
                .any(|p| p.eq_ignore_ascii_case(trimmed))
        {
            merged.pinned_spki_sha256.push(trimmed.to_string());
        }
    }
    merged
}

pub(crate) fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

pub(crate) fn append_rpc_path(base: &str, suffix: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with(suffix) {
        trimmed.to_string()
    } else {
        format!("{trimmed}{suffix}")
    }
}
