// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Request building and response-header helpers shared by the live check-in and flush paths.

use grdr_model::content_capture::{
    CaptureSite, capture_wire_attempt, require_fingerprinted_wire_receipt,
};
use grdr_model::enrolment::CaptureLevel;
use grdr_model::proto_conv::{attempt_to_proto, receipt_to_proto};
use grdr_model::{ActionAttempt, DecisionReceipt, TrustedKeyInfo};
use grdr_proto::api::verdict::IngestBatchRequest;
use grdr_proto::common as pb;
use grdr_wire::fleet_response::{
    HEADER_CHECKIN_SIGNATURE, HEADER_CONTENT_DIGEST, HEADER_RESPONSE_CERT, HEADER_SERVER_TIME,
    HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT,
};
use grdr_wire::generate_nonce;
use reqwest::header::HeaderMap;

use serde::Deserialize;

use crate::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, RequestKind, ResponseKeyCertificate,
    Rfc9421RequestHeaders,
};
use crate::error::UplinkError;
use crate::lanes::QueuedRecord;
use crate::tls_pin::TlsPinPolicy;

#[derive(Deserialize)]
struct EnvelopeSigField {
    #[serde(default)]
    signature: Option<String>,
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

/// Builds the batch that leaves the machine. Every record passes the capture filter at the
/// organisation's level first, so content above that level never reaches the network.
pub(crate) fn build_ingest_batch_request(
    device_id: &str,
    records: &[QueuedRecord],
    capture_level: CaptureLevel,
) -> Result<IngestBatchRequest, UplinkError> {
    let mut attempts = Vec::new();
    let mut receipts = Vec::new();
    for rec in records {
        if let Ok(r) = serde_json::from_slice::<DecisionReceipt>(&rec.payload) {
            receipts.push(checked_receipt(receipt_to_proto(&r))?);
        } else if let Ok(a) = serde_json::from_slice::<ActionAttempt>(&rec.payload) {
            attempts.push(captured_attempt(&attempt_to_proto(&a), capture_level)?);
        } else if let Ok(pr) = serde_json::from_slice::<pb::DecisionReceipt>(&rec.payload) {
            receipts.push(checked_receipt(pr)?);
        } else if let Ok(pa) = serde_json::from_slice::<pb::ActionAttempt>(&rec.payload) {
            attempts.push(captured_attempt(&pa, capture_level)?);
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

fn captured_attempt(
    attempt: &pb::ActionAttempt,
    level: CaptureLevel,
) -> Result<pb::ActionAttempt, UplinkError> {
    capture_wire_attempt(attempt, level, CaptureSite::Device)
        .map(|(captured, _)| captured)
        .map_err(|err| UplinkError::CaptureRefused {
            detail: err.message,
        })
}

fn checked_receipt(receipt: pb::DecisionReceipt) -> Result<pb::DecisionReceipt, UplinkError> {
    require_fingerprinted_wire_receipt(&receipt).map_err(|err| UplinkError::CaptureRefused {
        detail: err.message,
    })?;
    Ok(receipt)
}

pub(crate) fn build_bound_request_headers(
    provided: Option<&Rfc9421RequestHeaders>,
    signer: Option<&EphemeralTransportSigner>,
    kind: RequestKind,
    target_url: &str,
    body: &[u8],
    created_unix_s: i64,
) -> Result<Rfc9421RequestHeaders, UplinkError> {
    if let Some(h) = provided {
        return Ok(h.clone());
    }
    let signer = signer.ok_or_else(|| UplinkError::SignatureCreationFailed {
        detail: "live fleet requests require a device transport credential".to_owned(),
    })?;
    let nonce = generate_nonce().map_err(|e| UplinkError::SignatureCreationFailed {
        detail: e.to_string(),
    })?;
    signer.sign_request("POST", target_url, body, kind, created_unix_s, Some(&nonce))
}

pub(crate) fn extract_signed_response_headers(
    headers: &HeaderMap,
) -> Result<SignedResponseHeaders, UplinkError> {
    let content_digest = header_str(headers, HEADER_CONTENT_DIGEST).unwrap_or_default();
    let signature_input =
        header_str(headers, HEADER_SIGNATURE_INPUT).ok_or_else(|| UplinkError::AckUnverified {
            reason: "fleet HTTP response missing Signature-Input header".to_string(),
        })?;
    let signature =
        header_str(headers, HEADER_SIGNATURE).ok_or_else(|| UplinkError::AckUnverified {
            reason: "fleet HTTP response missing Signature header".to_string(),
        })?;
    let response_cert = match header_str(headers, HEADER_RESPONSE_CERT) {
        Some(raw_b64) if !raw_b64.trim().is_empty() => Some(
            ResponseKeyCertificate::from_header_b64(&raw_b64).map_err(|e| {
                UplinkError::CertificateInvalid {
                    reason: e.to_string(),
                }
            })?,
        ),
        _ => None,
    };
    let server_time_s = header_str(headers, HEADER_SERVER_TIME)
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
    if let Some(sig) = header_str(headers, HEADER_CHECKIN_SIGNATURE)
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
        .map(|(k, v)| {
            TrustedKeyInfo::new(
                k.clone(),
                v.clone(),
                &[grdr_model::KeyPurpose::CheckinReply],
            )
        })
        .collect()
}

pub(crate) fn merge_directive_pins(
    base: &TlsPinPolicy,
    directive_pins: &[String],
    protected: bool,
) -> Result<TlsPinPolicy, UplinkError> {
    let non_empty: Vec<&str> = directive_pins
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if protected && !non_empty.is_empty() {
        return Err(UplinkError::AckUnverified {
            reason: "protected profile refuses runtime directive spki_pins".to_owned(),
        });
    }
    if !base.pinned_spki_sha256.is_empty()
        && non_empty.iter().any(|pin| {
            !base
                .pinned_spki_sha256
                .iter()
                .any(|existing| existing.trim().eq_ignore_ascii_case(pin))
        })
    {
        return Err(UplinkError::AckUnverified {
            reason: "runtime directive cannot widen configured SPKI pins".to_owned(),
        });
    }
    let mut merged = base.clone();
    for trimmed in non_empty {
        if !merged
            .pinned_spki_sha256
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(trimmed))
        {
            merged.pinned_spki_sha256.push(trimmed.to_string());
        }
    }
    Ok(merged)
}

pub(crate) fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

pub(crate) fn append_rpc_path(base: &str, suffix: &str) -> Result<String, UplinkError> {
    let invalid = || UplinkError::InvalidEndpoint {
        detail: "fleet RPC URL must have a valid origin without credentials, query, or fragment"
            .into(),
    };
    let mut url = reqwest::Url::parse(base).map_err(|_| invalid())?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    let path = url.path().trim_end_matches('/');
    if !path.ends_with(suffix) {
        let path = format!("{path}{suffix}");
        url.set_path(&path);
    }
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use grdr_model::proto_conv::proto_to_attempt;
    use grdr_model::{ActionClass, ControlPoint, Verdict, Workload};
    use prost::Message;

    use super::*;
    use crate::lanes::Lane;

    #[test]
    fn a_spooled_pod_attempt_reaches_the_server_with_its_workload() {
        let attempt = ActionAttempt {
            id: "att-seccheck-1".into(),
            session_id: "k8s-agents-coder-0".into(),
            device_id: "dev_node".into(),
            device_name: "node-a".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Sensor,
            target: "/bin/sh -c id".into(),
            workload: Some(Box::new(Workload {
                cluster: "prod".into(),
                cluster_uid: "6f1c".into(),
                node: "node-a".into(),
                namespace: "agents".into(),
                pod: "coder-0".into(),
                pod_uid: "8d7e-11".into(),
                container_name: "runner".into(),
                container_id: "0123456789abcdef".into(),
                image_digest: "sha256:abc".into(),
                runtime_class: "runsc".into(),
                spiffe_id: None,
                exec_id: None,
            })),
            ..ActionAttempt::default()
        };
        let spooled = QueuedRecord {
            seq: 1,
            lane: Lane::Spine,
            enqueued_mono_ms: 0,
            payload: serde_json::to_vec(&attempt).expect("spool json"),
        };
        let request = build_ingest_batch_request("dev_node", &[spooled], CaptureLevel::FullContent)
            .expect("batch");
        let wire = IngestBatchRequest::decode(request.encode_to_vec().as_slice()).expect("decode");
        let received = wire
            .attempts
            .into_iter()
            .map(proto_to_attempt)
            .collect::<Result<Vec<_>, _>>()
            .expect("server converts the attempt");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].workload, attempt.workload);
        assert_eq!(received[0].device_id, "dev_node");
    }

    fn spooled(payload: Vec<u8>) -> QueuedRecord {
        QueuedRecord {
            seq: 1,
            lane: Lane::Spine,
            enqueued_mono_ms: 0,
            payload,
        }
    }

    fn command_attempt(target: &str) -> ActionAttempt {
        ActionAttempt {
            id: "att-capture".into(),
            session_id: "sess-capture".into(),
            target: target.into(),
            summary: "Pushed the release branch".into(),
            ..ActionAttempt::default()
        }
    }

    #[test]
    fn content_above_the_capture_level_never_reaches_the_batch() {
        let payload = serde_json::to_vec(&command_attempt("git push origin main")).expect("json");
        let request =
            build_ingest_batch_request("dev_node", &[spooled(payload)], CaptureLevel::Metadata)
                .expect("batch");
        let sent = request.attempts.first().expect("attempt");
        assert!(sent.target.is_empty() && sent.summary.is_empty());
        assert_eq!(sent.session_id, "sess-capture");
    }

    #[test]
    fn a_secret_in_an_allowed_argument_is_replaced_before_upload() {
        let secret = format!("ghp_{}", "A1b2C3d4".repeat(5));
        let payload = serde_json::to_vec(&command_attempt(&format!("deploy --token {secret}")))
            .expect("json");
        let request = build_ingest_batch_request(
            "dev_node",
            &[spooled(payload)],
            CaptureLevel::RedactedArguments,
        )
        .expect("batch");
        let sent = request.attempts.first().expect("attempt");
        assert!(sent.target.starts_with("deploy --token "));
        assert!(!sent.target.contains(&secret));
        assert!(
            sent.summary.is_empty(),
            "bodies stay withheld at this level"
        );
    }

    #[test]
    fn a_receipt_that_carries_content_is_refused_not_uploaded() {
        let receipt = DecisionReceipt {
            receipt_id: "rcpt-raw".into(),
            attempt_id: "att-raw".into(),
            session_id: "sess-raw".into(),
            device_id: "dev_node".into(),
            agent_name: "claude".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "cat ~/.aws/credentials".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: String::new(),
            next_step: String::new(),
            receipt_digest: "digest".into(),
            decided_at: jiff::Timestamp::UNIX_EPOCH,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };
        let payload = serde_json::to_vec(&receipt).expect("json");
        let err =
            build_ingest_batch_request("dev_node", &[spooled(payload)], CaptureLevel::FullContent)
                .expect_err("a raw target cannot be uploaded");
        assert!(matches!(err, UplinkError::CaptureRefused { .. }));
        assert!(!err.to_string().contains("credentials"));
    }
}
