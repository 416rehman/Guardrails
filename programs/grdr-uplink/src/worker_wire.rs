// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Request building and response-header helpers shared by the live check-in and flush paths.

use grdr_model::proto_conv::{attempt_to_proto, receipt_to_proto};
use grdr_model::{ActionAttempt, DecisionReceipt, TrustedKeyInfo};
use grdr_proto::canonical::common_types::Lane as ProtoLane;
use grdr_proto::canonical::feed::GapRecord;
use grdr_proto::canonical::ingest::PushBatchRequest;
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
use crate::lanes::{Lane, QueuedRecord};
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

/// Files one spooled record under the part of the push it belongs to; each is one sequence number.
fn add_record(request: &mut PushBatchRequest, rec: &QueuedRecord) -> Result<(), UplinkError> {
    let payload = rec.payload.as_slice();
    if let Ok(receipt) = serde_json::from_slice::<DecisionReceipt>(payload) {
        request.receipts.push(receipt_to_proto(&receipt));
    } else if let Ok(attempt) = serde_json::from_slice::<ActionAttempt>(payload) {
        request.attempts.push(attempt_to_proto(&attempt));
    } else if let Ok(receipt) = serde_json::from_slice::<pb::DecisionReceipt>(payload)
        && !receipt.receipt_id.is_empty()
    {
        request.receipts.push(receipt);
    } else if let Ok(attempt) = serde_json::from_slice::<pb::ActionAttempt>(payload)
        && !attempt.id.is_empty()
    {
        request.attempts.push(attempt);
    } else if let Ok(gap) = serde_json::from_slice::<GapRecord>(payload)
        && gap.start_seq > 0
        && gap.end_seq >= gap.start_seq
    {
        request.gaps.push(gap);
    } else {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!(
                "flush_spool record seq={} is not a DecisionReceipt, ActionAttempt or GapRecord JSON",
                rec.seq
            ),
        });
    }
    Ok(())
}

pub(crate) fn lane_to_proto(lane: Lane) -> i32 {
    match lane {
        Lane::Decision => ProtoLane::Decision as i32,
        Lane::Spine => ProtoLane::Spine as i32,
        Lane::Evidence => ProtoLane::Evidence as i32,
        Lane::Bulk => ProtoLane::Bulk as i32,
    }
}

pub(crate) fn lane_from_proto(raw: i32) -> Option<Lane> {
    match ProtoLane::try_from(raw).ok()? {
        ProtoLane::Decision => Some(Lane::Decision),
        ProtoLane::Spine => Some(Lane::Spine),
        ProtoLane::Evidence => Some(Lane::Evidence),
        ProtoLane::Bulk => Some(Lane::Bulk),
        ProtoLane::Unspecified | ProtoLane::Local => None,
    }
}

/// The first unbroken run of `lane`'s sequence numbers in `records`: what one push can carry.
/// Records of other lanes, and those after a break in the numbering, wait for a later push, so
/// the window the server sees always matches what it carries.
pub(crate) fn lane_run(records: &[QueuedRecord], lane: Lane) -> Vec<&QueuedRecord> {
    let mut lane_records: Vec<&QueuedRecord> = records.iter().filter(|r| r.lane == lane).collect();
    lane_records.sort_by_key(|r| r.seq);
    let mut run: Vec<&QueuedRecord> = Vec::with_capacity(lane_records.len());
    for rec in lane_records {
        match run.last() {
            Some(prev) if prev.seq.checked_add(1) != Some(rec.seq) => break,
            _ => run.push(rec),
        }
    }
    run
}

pub(crate) fn build_push_batch_request(
    device_id: &str,
    epoch: u64,
    lane: Lane,
    records: &[QueuedRecord],
) -> Result<PushBatchRequest, UplinkError> {
    let run = lane_run(records, lane);
    let mut request = PushBatchRequest {
        device_id: device_id.to_owned(),
        epoch,
        lane: lane_to_proto(lane),
        ..PushBatchRequest::default()
    };
    if let (Some(first), Some(last)) = (run.first(), run.last()) {
        request.first_seq = first.seq;
        request.last_seq = last.seq;
    }
    for rec in run {
        add_record(&mut request, rec)?;
    }
    Ok(request)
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
    use grdr_model::{ActionClass, ControlPoint, Workload};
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
        let request =
            build_push_batch_request("dev_node", 1, Lane::Spine, &[spooled]).expect("batch");
        let wire = PushBatchRequest::decode(request.encode_to_vec().as_slice()).expect("decode");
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

    fn receipt_record(seq: u64, lane: Lane) -> QueuedRecord {
        let attempt = ActionAttempt {
            id: format!("att-{seq}"),
            session_id: "sess".into(),
            device_id: "dev_node".into(),
            ..ActionAttempt::default()
        };
        QueuedRecord {
            seq,
            lane,
            enqueued_mono_ms: 0,
            payload: serde_json::to_vec(&attempt).expect("attempt json"),
        }
    }

    #[test]
    fn a_push_carries_the_first_unbroken_run_of_one_lane() {
        let records = [
            receipt_record(1, Lane::Decision),
            receipt_record(2, Lane::Decision),
            receipt_record(7, Lane::Spine),
            receipt_record(3, Lane::Decision),
            receipt_record(5, Lane::Decision),
        ];
        let request =
            build_push_batch_request("dev_node", 4, Lane::Decision, &records).expect("batch");
        assert_eq!(request.epoch, 4);
        assert_eq!((request.first_seq, request.last_seq), (1, 3));
        assert_eq!(request.attempts.len(), 3);
        let run_seqs: Vec<u64> = lane_run(&records, Lane::Decision)
            .iter()
            .map(|r| r.seq)
            .collect();
        assert_eq!(run_seqs, vec![1, 2, 3]);
    }

    #[test]
    fn a_gap_record_takes_its_own_sequence_number_in_the_window() {
        let gap = GapRecord {
            start_seq: 2,
            end_seq: 4,
            dropped_count: 3,
            reason: grdr_proto::canonical::common_types::GapReason::SpoolFull as i32,
            ..GapRecord::default()
        };
        let records = [
            receipt_record(1, Lane::Spine),
            QueuedRecord {
                seq: 2,
                lane: Lane::Spine,
                enqueued_mono_ms: 0,
                payload: serde_json::to_vec(&gap).expect("gap json"),
            },
        ];
        let request =
            build_push_batch_request("dev_node", 1, Lane::Spine, &records).expect("batch");
        assert_eq!(request.gaps.len(), 1);
        assert_eq!(request.attempts.len(), 1);
        assert_eq!((request.first_seq, request.last_seq), (1, 2));
    }

    #[test]
    fn a_lane_with_nothing_queued_sends_an_empty_push() {
        let request = build_push_batch_request(
            "dev_node",
            1,
            Lane::Bulk,
            &[receipt_record(1, Lane::Decision)],
        )
        .expect("batch");
        assert_eq!((request.first_seq, request.last_seq), (0, 0));
        assert!(request.attempts.is_empty() && request.receipts.is_empty());
    }

    #[test]
    fn a_record_that_is_no_telemetry_is_refused() {
        let junk = QueuedRecord {
            seq: 1,
            lane: Lane::Decision,
            enqueued_mono_ms: 0,
            payload: b"{}".to_vec(),
        };
        assert!(build_push_batch_request("dev_node", 1, Lane::Decision, &[junk]).is_err());
    }
}
