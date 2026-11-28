// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live `Dialer`-gated HTTPS transport execution for `grdr-uplink` `check_in` and `flush_spool`.

use std::collections::VecDeque;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::sha256_digest;
use grdr_model::proto_conv::{attempt_to_proto, receipt_to_proto};
use grdr_model::{ActionAttempt, DecisionReceipt, TrustedKeyInfo};
use grdr_proto::api::verdict::IngestBatchRequest;
use grdr_proto::common as pb;
use grdr_wire::generate_nonce;
use grdr_wire::messages::UplinkCommandFrame;
use reqwest::header::HeaderMap;
use serde::Deserialize;

use crate::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, OutboundAuth, RequestKind, ResponseKeyCertificate,
    ResponseVerifier, Rfc9421RequestHeaders, SignedResponse,
};
use crate::dialer::{DialPurpose, NetworkMode};
use crate::error::UplinkError;
use crate::lanes::{Lane, PackedPushBatch, QueuedRecord, WatermarkAdvance};
use crate::rfc9421::compute_rfc9530_sha256_digest;
use crate::tls_pin::TlsPinPolicy;
use crate::watermark::WatermarkTracker;
use crate::worker_connect::{
    apply_connect_ingest_ack, has_rfc9421_response_headers, validate_connect_checkin_response,
};
use crate::worker_pool::WorkerHttpPool;
use crate::worker_verify::{
    CheckInDirective, SignedFlushAck, check_and_record_replay, prevalidate_checkin_directive,
    verify_checkin_response_pinned, verify_egress_and_directive, verify_flush_ack_and_advance,
};

pub(crate) struct LiveCheckInReply {
    pub(crate) server_url: String,
    pub(crate) body: Vec<u8>,
    pub(crate) checkin_sig_b64: String,
}

pub(crate) struct LiveCheckInOutcome {
    pub(crate) server_url: String,
    pub(crate) response_hash: String,
    pub(crate) response_body: Vec<u8>,
}

#[derive(Deserialize)]
struct EnvelopeSigField {
    #[serde(default)]
    signature: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn process_checkin_command(
    pool: &mut WorkerHttpPool,
    cmd: &UplinkCommandFrame,
    default_server_url: Option<&str>,
    network_mode: &NetworkMode,
    tls_pins: &TlsPinPolicy,
    pinned_anchor: Option<&FleetTrustAnchor>,
    verifier: Option<&mut ResponseVerifier>,
    signer: Option<&EphemeralTransportSigner>,
    outbound_auth: &OutboundAuth,
    seen_digests: &mut VecDeque<String>,
    expected_device_id: &str,
    now_wall_s: i64,
    now_mono_ms: u64,
) -> Result<LiveCheckInOutcome, UplinkError> {
    let mut directive = parse_checkin_command(cmd, default_server_url)?;
    if directive.server_url.trim().is_empty()
        && let Some(srv) = default_server_url
    {
        directive.server_url = srv.to_string();
    }
    let effective_pins = merge_directive_pins(tls_pins, &directive.spki_pins);
    effective_pins.validate()?;

    let has_prefetched_response =
        !directive.response_payload.is_empty() || !directive.signature.trim().is_empty();
    if has_prefetched_response {
        verify_egress_and_directive(
            pool.runtime(),
            network_mode,
            &effective_pins,
            pinned_anchor,
            verifier,
            seen_digests,
            expected_device_id,
            &directive,
            now_wall_s,
            now_mono_ms,
        )?;
        let sig = if !directive.checkin_signature_b64.trim().is_empty() {
            directive.checkin_signature_b64.trim().to_string()
        } else {
            extract_body_sig_b64(&directive.response_payload)
        };
        if !sig.is_empty()
            && let Some(anchor) = pinned_anchor
        {
            let trusted = anchor_to_trusted_keys(anchor);
            verify_checkin_response_pinned(&trusted, &directive.response_payload, &sig)?;
        }
        return Ok(LiveCheckInOutcome {
            server_url: directive.server_url,
            response_hash: sig,
            response_body: directive.response_payload,
        });
    }

    prevalidate_checkin_directive(pinned_anchor, expected_device_id, &directive)?;
    let reply = execute_live_checkin(
        pool,
        network_mode,
        &effective_pins,
        pinned_anchor,
        verifier,
        signer,
        outbound_auth,
        seen_digests,
        expected_device_id,
        &directive,
        now_wall_s,
        now_mono_ms,
    )?;
    Ok(LiveCheckInOutcome {
        server_url: reply.server_url,
        response_hash: reply.checkin_sig_b64,
        response_body: reply.body,
    })
}

fn parse_checkin_command(
    cmd: &UplinkCommandFrame,
    default_server_url: Option<&str>,
) -> Result<CheckInDirective, UplinkError> {
    if let Ok(req) = serde_json::from_slice::<grdr_model::DeviceCheckinRequest>(&cmd.payload) {
        if req.hostname.trim().is_empty() && req.os.trim().is_empty() {
            return Err(UplinkError::InvalidEndpoint {
                detail: "invalid check_in directive payload".to_string(),
            });
        }
        let lane_url = cmd.lane.trim();
        let server_url = if lane_url.starts_with("https://") {
            lane_url.to_string()
        } else {
            default_server_url.unwrap_or_default().to_string()
        };
        return Ok(CheckInDirective {
            server_url,
            request_json: cmd.payload.clone(),
            ..CheckInDirective::default()
        });
    }
    serde_json::from_slice::<CheckInDirective>(&cmd.payload).map_err(|_| {
        UplinkError::InvalidEndpoint {
            detail: "invalid check_in directive payload".to_string(),
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_live_checkin(
    pool: &mut WorkerHttpPool,
    network_mode: &NetworkMode,
    tls_pins: &TlsPinPolicy,
    pinned_anchor: Option<&FleetTrustAnchor>,
    verifier: Option<&mut ResponseVerifier>,
    signer: Option<&EphemeralTransportSigner>,
    outbound_auth: &OutboundAuth,
    seen_digests: &mut VecDeque<String>,
    expected_device_id: &str,
    directive: &CheckInDirective,
    now_wall_s: i64,
    now_mono_ms: u64,
) -> Result<LiveCheckInReply, UplinkError> {
    let has_anchor = pinned_anchor.is_some() && verifier.is_some();
    if !has_anchor && !outbound_auth.has_credentials() && signer.is_none() {
        return Err(UplinkError::AckUnverified {
            reason: "refusing live check_in without pinned fleet trust anchor or credentials"
                .to_string(),
        });
    }
    if directive.server_url.trim().is_empty() {
        return Err(UplinkError::InvalidEndpoint {
            detail: "check_in server_url must not be empty".to_string(),
        });
    }
    let client = pool.client_for_target(
        network_mode,
        &directive.server_url,
        &directive.resolved_ips,
        DialPurpose::FleetControl,
        tls_pins,
        now_mono_ms,
    )?;
    let target_url = append_rpc_path(
        &directive.server_url,
        "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin",
    );
    let req_headers = build_bound_request_headers(
        directive.request_headers.as_ref(),
        signer,
        RequestKind::CheckIn,
        expected_device_id,
        &target_url,
        &directive.request_json,
        now_wall_s,
    )?;

    let (headers, body) = pool.post_bounded_json(
        &client,
        &target_url,
        &directive.request_json,
        &req_headers,
        outbound_auth,
        tls_pins,
    )?;
    let has_signed = has_rfc9421_response_headers(&headers);
    let checkin_sig_b64 = extract_checkin_sig_b64(&headers, &body);
    if pinned_anchor.is_some() || verifier.is_some() || has_signed || !checkin_sig_b64.is_empty() {
        let (Some(anchor), Some(verifier)) = (pinned_anchor, verifier) else {
            return Err(UplinkError::AckUnverified {
                reason: "refusing signed check_in verification without pinned fleet trust anchor"
                    .to_string(),
            });
        };
        let (content_digest, sig_input, sig_val, resp_cert, server_time_s) =
            extract_signed_response_headers(&headers)?;
        let _meta = verifier.verify_response(
            &req_headers,
            &SignedResponse {
                content_digest: &content_digest,
                signature_input: &sig_input,
                signature: &sig_val,
                response_cert: resp_cert.as_ref(),
                server_time_unix_s: server_time_s,
                body: &body,
            },
            now_wall_s,
            now_mono_ms,
        )?;
        check_and_record_replay(seen_digests, &req_headers.request_sig_digest_b64)?;
        if checkin_sig_b64.is_empty() {
            return Err(UplinkError::AckUnverified {
                reason: "live check_in response missing Ed25519 check-in signature".to_string(),
            });
        }
        let trusted = anchor_to_trusted_keys(anchor);
        verify_checkin_response_pinned(&trusted, &body, &checkin_sig_b64)?;
        return Ok(LiveCheckInReply {
            server_url: directive.server_url.clone(),
            body,
            checkin_sig_b64,
        });
    }

    validate_connect_checkin_response(&body, expected_device_id, now_wall_s)?;
    Ok(LiveCheckInReply {
        server_url: directive.server_url.clone(),
        body,
        checkin_sig_b64: String::new(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_live_flush_batch(
    pool: &mut WorkerHttpPool,
    network_mode: &NetworkMode,
    tls_pins: &TlsPinPolicy,
    verifier: Option<&mut ResponseVerifier>,
    signer: Option<&EphemeralTransportSigner>,
    outbound_auth: &OutboundAuth,
    watermarks: &mut WatermarkTracker,
    seen_digests: &mut VecDeque<String>,
    device_id: &str,
    lane: Lane,
    server_url: &str,
    resolved_ips: &[IpAddr],
    batch: &PackedPushBatch,
    now_wall_s: i64,
    now_mono_ms: u64,
) -> Result<(WatermarkAdvance, String), UplinkError> {
    if verifier.is_none() && !outbound_auth.has_credentials() && signer.is_none() {
        return Err(UplinkError::AckUnverified {
            reason: "offline-queued: awaiting pinned fleet trust anchor or credentials".to_string(),
        });
    }
    let payload = build_ingest_batch_request(device_id, &batch.records)?;
    let expected_count = payload
        .receipts
        .len()
        .saturating_add(payload.attempts.len());
    let req_bytes = serde_json::to_vec(&payload).map_err(|e| UplinkError::Transport {
        detail: format!("encode IngestBatchRequest JSON: {e}"),
    })?;
    let client = pool.client_for_target(
        network_mode,
        server_url,
        resolved_ips,
        DialPurpose::FleetPush,
        tls_pins,
        now_mono_ms,
    )?;
    let target_url = append_rpc_path(
        server_url,
        "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch",
    );
    let req_headers = build_bound_request_headers(
        None,
        signer,
        RequestKind::PushBatch,
        device_id,
        &target_url,
        &req_bytes,
        now_wall_s,
    )?;
    let (headers, body) = pool.post_bounded_json(
        &client,
        &target_url,
        &req_bytes,
        &req_headers,
        outbound_auth,
        tls_pins,
    )?;
    if verifier.is_some() || has_rfc9421_response_headers(&headers) {
        let (content_digest, signature_input, signature, response_cert, server_time_unix_s) =
            extract_signed_response_headers(&headers)?;
        let ack = SignedFlushAck {
            request_headers: req_headers,
            content_digest,
            signature_input,
            signature,
            response_cert,
            server_time_unix_s,
            response_body: body,
        };
        return verify_flush_ack_and_advance(
            verifier,
            watermarks,
            seen_digests,
            device_id,
            lane,
            &ack,
            now_wall_s,
            now_mono_ms,
        );
    }
    apply_connect_ingest_ack(watermarks, lane, batch.max_seq, expected_count, &body)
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

fn build_bound_request_headers(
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

#[allow(clippy::type_complexity)]
pub(crate) fn extract_signed_response_headers(
    headers: &HeaderMap,
) -> Result<(String, String, String, Option<ResponseKeyCertificate>, i64), UplinkError> {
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
    Ok((
        content_digest,
        signature_input,
        signature,
        response_cert,
        server_time_s,
    ))
}

fn extract_checkin_sig_b64(headers: &HeaderMap, body: &[u8]) -> String {
    if let Some(sig) = header_str(headers, "x-grdr-checkin-signature")
        && !sig.trim().is_empty()
    {
        return sig.trim().to_string();
    }
    extract_body_sig_b64(body)
}

fn extract_body_sig_b64(body: &[u8]) -> String {
    serde_json::from_slice::<EnvelopeSigField>(body)
        .ok()
        .and_then(|f| f.signature)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn anchor_to_trusted_keys(anchor: &FleetTrustAnchor) -> Vec<TrustedKeyInfo> {
    anchor
        .fleet_public_keys
        .iter()
        .map(|(k, v)| TrustedKeyInfo {
            key_id: k.clone(),
            public_key_b64: v.clone(),
        })
        .collect()
}

fn merge_directive_pins(base: &TlsPinPolicy, directive_pins: &[String]) -> TlsPinPolicy {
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

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

fn append_rpc_path(base: &str, suffix: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with(suffix) {
        trimmed.to_string()
    } else {
        format!("{trimmed}{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_crypto::SigningKeypair;
    use grdr_model::{ActionClass, ControlPoint, Verdict};
    use jiff::Timestamp;

    use crate::auth::{RequestKind, TransportKeyCertificate};

    #[test]
    fn builds_proto_ingest_batch_request_and_requires_server_time_header() {
        let receipt = DecisionReceipt {
            receipt_id: "rcp-1".to_string(),
            attempt_id: "att-1".to_string(),
            session_id: "sess-1".to_string(),
            device_id: "dev-1".to_string(),
            agent_name: "claude".to_string(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo ok".to_string(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "allowed".to_string(),
            next_step: String::new(),
            receipt_digest: "deadbeef".to_string(),
            decided_at: Timestamp::UNIX_EPOCH,
            key_id: None,
            signature: None,
            signature_verified: None,
        };
        let payload = serde_json::to_vec(&receipt).expect("serialize receipt");
        let rec = QueuedRecord {
            seq: 1,
            lane: Lane::Decision,
            enqueued_mono_ms: 100,
            payload,
        };
        let batch = build_ingest_batch_request("dev-1", &[rec]).expect("build IngestBatchRequest");
        assert_eq!(batch.device_id, "dev-1");
        assert_eq!(batch.receipts.len(), 1);
        assert!(batch.attempts.is_empty());

        let mut hdrs = HeaderMap::new();
        hdrs.insert("content-digest", "sha-256=:abc=:".parse().expect("hdr"));
        hdrs.insert(
            "signature-input",
            "sig1=(\"content-digest\");created=1;expires=60;keyid=\"k1\";alg=\"ed25519\""
                .parse()
                .expect("hdr"),
        );
        hdrs.insert("signature", "sig1=:AAAA:".parse().expect("hdr"));
        let err = extract_signed_response_headers(&hdrs)
            .expect_err("missing x-grdr-server-time must fail closed");
        assert!(matches!(err, UplinkError::AckUnverified { .. }));

        hdrs.insert("x-grdr-server-time", "1700000000".parse().expect("hdr"));
        let parsed = extract_signed_response_headers(&hdrs).expect("valid headers");
        assert_eq!(parsed.4, 1_700_000_000);
    }

    #[test]
    fn transport_signer_attaches_rfc9421_signature_and_cert_headers() {
        let device_kp = SigningKeypair::generate().expect("dev kp");
        let transport_kp = SigningKeypair::generate().expect("tr kp");
        let cert = TransportKeyCertificate::issue(
            &device_kp,
            "dev-1",
            "dep-1",
            &transport_kp,
            1_700_000_000,
            3_600,
        )
        .expect("cert");
        let signer = EphemeralTransportSigner::new(transport_kp, cert).expect("signer");
        let hdrs = build_bound_request_headers(
            None,
            Some(&signer),
            RequestKind::PushBatch,
            "dev-1",
            "https://cell.fleet.example/v1/push",
            b"{}",
            1_700_000_100,
        )
        .expect("signed headers");
        assert!(hdrs.signature.starts_with("sig1=:"));
        assert!(!hdrs.grdr_cert_b64.is_empty());
    }
}
