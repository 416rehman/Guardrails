// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live `Dialer`-gated HTTPS transport execution for `grdr-uplink` `check_in` and `flush_spool`.

use std::collections::VecDeque;
use std::net::IpAddr;

use grdr_wire::WireError;
use grdr_wire::checkin_reply::verify_checkin_reply;
use grdr_wire::messages::UplinkCommandFrame;

use crate::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, OutboundAuth, RequestKind, ResponseVerifier,
    SignedResponse,
};
use crate::dialer::{DialPurpose, NetworkMode, ProxySelection};
use crate::error::UplinkError;
use crate::lanes::{Lane, PackedPushBatch, WatermarkAdvance};
use crate::tls_pin::{TlsPinPolicy, TlsTransportOptions, TlsVersionPolicy};
use crate::watermark::WatermarkTracker;
use crate::worker_connect::{
    apply_connect_ingest_ack, has_rfc9421_response_headers, validate_connect_checkin_response,
};
use crate::worker_pool::WorkerHttpPool;
use crate::worker_verify::{
    CheckInDirective, SignedFlushAck, check_and_record_replay, prevalidate_checkin_directive,
    verify_egress_and_directive, verify_flush_ack_and_advance,
};
use crate::worker_wire::{
    anchor_to_trusted_keys, append_rpc_path, build_bound_request_headers,
    build_ingest_batch_request, extract_body_sig_b64, extract_checkin_sig_b64,
    extract_signed_response_headers, merge_directive_pins,
};

/// What every live fleet request needs besides the pool and the mutable verification state.
#[derive(Clone, Copy)]
pub(crate) struct LiveEnv<'a> {
    pub(crate) network_mode: &'a NetworkMode,
    pub(crate) proxy: &'a ProxySelection,
    pub(crate) tls_pins: &'a TlsPinPolicy,
    pub(crate) tls_options: &'a TlsTransportOptions,
    pub(crate) pinned_anchor: Option<&'a FleetTrustAnchor>,
    pub(crate) signer: Option<&'a EphemeralTransportSigner>,
    pub(crate) outbound_auth: &'a OutboundAuth,
    pub(crate) device_id: &'a str,
    pub(crate) now_wall_s: i64,
    pub(crate) now_mono_ms: u64,
    pub(crate) protected: bool,
}

pub(crate) fn validate_worker_config(
    config: &crate::worker::UplinkWorkerConfig,
    now_wall_s: i64,
) -> Result<(), UplinkError> {
    if config.device_id.trim().is_empty() {
        return Err(UplinkError::InvalidEndpoint {
            detail: "device_id must not be empty".to_string(),
        });
    }
    config.tls_pins.validate()?;
    config.tls_options.validate()?;
    if config.protected
        && matches!(
            config.tls_options.version_policy,
            TlsVersionPolicy::AllowTls12FallbackWhenUnpinned
        )
    {
        return Err(UplinkError::AckUnverified {
            reason: "protected profile prohibits unpinned TLS 1.2 fallback".to_string(),
        });
    }
    if config.protected
        && config
            .server_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && (config.pinned_anchor.is_none() || config.tls_pins.pinned_spki_sha256.is_empty())
    {
        return Err(UplinkError::AckUnverified {
            reason:
                "protected profile with server_url requires pinned deployment anchor and SPKI pins"
                    .to_string(),
        });
    }
    if let Some(ref signer) = config.transport_signer {
        signer.cert().validate(Some(now_wall_s))?;
    }
    Ok(())
}

fn ensure_live_egress_allowed(
    env: &LiveEnv<'_>,
    verifier: Option<&ResponseVerifier>,
    missing_auth_msg: &str,
) -> Result<(), UplinkError> {
    if env.protected {
        if matches!(
            env.tls_options.version_policy,
            TlsVersionPolicy::AllowTls12FallbackWhenUnpinned
        ) {
            return Err(UplinkError::AckUnverified {
                reason: "protected profile prohibits unpinned TLS 1.2 fallback".to_string(),
            });
        }
        if env.pinned_anchor.is_none()
            || verifier.is_none()
            || env.tls_pins.pinned_spki_sha256.is_empty()
        {
            return Err(UplinkError::AckUnverified {
                reason: "protected profile refuses live egress without pinned deployment anchor and SPKI pins".to_string(),
            });
        }
        return Ok(());
    }
    let has_anchor = env.pinned_anchor.is_some() && verifier.is_some();
    if !has_anchor && !env.outbound_auth.has_credentials() && env.signer.is_none() {
        return Err(UplinkError::AckUnverified {
            reason: missing_auth_msg.to_string(),
        });
    }
    Ok(())
}

/// The lane, destination and records of one spool flush.
pub(crate) struct FlushRequest<'a> {
    pub(crate) lane: Lane,
    pub(crate) server_url: &'a str,
    pub(crate) resolved_ips: &'a [IpAddr],
    pub(crate) batch: &'a PackedPushBatch,
}

/// The signature over a check-in reply and the certificate that vouches for its key, as the
/// daemon needs them to verify the reply itself.
#[derive(Default)]
pub(crate) struct CheckInProof {
    pub(crate) signature_b64: String,
    pub(crate) response_cert_b64: String,
}

pub(crate) struct LiveCheckInReply {
    pub(crate) server_url: String,
    pub(crate) body: Vec<u8>,
    pub(crate) proof: CheckInProof,
}

pub(crate) struct LiveCheckInOutcome {
    pub(crate) server_url: String,
    pub(crate) proof: CheckInProof,
    pub(crate) response_body: Vec<u8>,
}

pub(crate) fn process_checkin_command(
    pool: &mut WorkerHttpPool,
    cmd: &UplinkCommandFrame,
    default_server_url: Option<&str>,
    env: LiveEnv<'_>,
    verifier: Option<&mut ResponseVerifier>,
    seen_digests: &mut VecDeque<String>,
) -> Result<LiveCheckInOutcome, UplinkError> {
    let LiveEnv {
        network_mode,
        tls_pins,
        pinned_anchor,
        device_id: expected_device_id,
        now_wall_s,
        now_mono_ms,
        ..
    } = env;
    let mut directive = parse_checkin_command(cmd, default_server_url)?;
    if directive.server_url.trim().is_empty()
        && let Some(srv) = default_server_url
    {
        directive.server_url = srv.to_string();
    }
    let effective_pins = merge_directive_pins(tls_pins, &directive.spki_pins);
    effective_pins.validate()?;
    if env.protected {
        ensure_live_egress_allowed(&env, verifier.as_deref(), "")?;
    }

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
        let response_cert_b64 = match directive.response_cert.as_ref() {
            Some(cert) => cert.to_header_b64().map_err(checkin_unverified)?,
            None => String::new(),
        };
        if !sig.is_empty()
            && let Some(anchor) = pinned_anchor
        {
            let cert = directive
                .response_cert
                .as_ref()
                .ok_or_else(missing_response_cert)?;
            let trusted = anchor_to_trusted_keys(anchor);
            verify_checkin_reply(&trusted, &directive.response_payload, &sig, cert)
                .map_err(checkin_unverified)?;
        }
        return Ok(LiveCheckInOutcome {
            server_url: directive.server_url,
            proof: CheckInProof {
                signature_b64: sig,
                response_cert_b64,
            },
            response_body: directive.response_payload,
        });
    }

    prevalidate_checkin_directive(pinned_anchor, expected_device_id, &directive)?;
    let reply = execute_live_checkin(
        pool,
        LiveEnv {
            tls_pins: &effective_pins,
            ..env
        },
        verifier,
        seen_digests,
        &directive,
    )?;
    Ok(LiveCheckInOutcome {
        server_url: reply.server_url,
        proof: reply.proof,
        response_body: reply.body,
    })
}

fn checkin_unverified(err: WireError) -> UplinkError {
    UplinkError::AckUnverified {
        reason: err.to_string(),
    }
}

fn missing_response_cert() -> UplinkError {
    UplinkError::AckUnverified {
        reason: "check-in reply carries no response key certificate".to_string(),
    }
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

pub(crate) fn execute_live_checkin(
    pool: &mut WorkerHttpPool,
    env: LiveEnv<'_>,
    verifier: Option<&mut ResponseVerifier>,
    seen_digests: &mut VecDeque<String>,
    directive: &CheckInDirective,
) -> Result<LiveCheckInReply, UplinkError> {
    ensure_live_egress_allowed(
        &env,
        verifier.as_deref(),
        "refusing live check_in without pinned fleet trust anchor or credentials",
    )?;
    let LiveEnv {
        network_mode,
        proxy,
        tls_pins,
        tls_options,
        pinned_anchor,
        signer,
        outbound_auth,
        device_id: expected_device_id,
        now_wall_s,
        now_mono_ms,
        protected: _,
    } = env;
    if directive.server_url.trim().is_empty() {
        return Err(UplinkError::InvalidEndpoint {
            detail: "check_in server_url must not be empty".to_string(),
        });
    }
    let client = pool.client_for_target(
        network_mode,
        proxy,
        &directive.server_url,
        &directive.resolved_ips,
        DialPurpose::FleetControl,
        tls_pins,
        tls_options,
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
        let proof = extract_signed_response_headers(&headers)?;
        let _meta = verifier.verify_response(
            &req_headers,
            &SignedResponse {
                content_digest: &proof.content_digest,
                signature_input: &proof.signature_input,
                signature: &proof.signature,
                response_cert: proof.response_cert.as_ref(),
                server_time_unix_s: proof.server_time_unix_s,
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
        let cert = proof
            .response_cert
            .as_ref()
            .ok_or_else(missing_response_cert)?;
        let trusted = anchor_to_trusted_keys(anchor);
        verify_checkin_reply(&trusted, &body, &checkin_sig_b64, cert)
            .map_err(checkin_unverified)?;
        return Ok(LiveCheckInReply {
            server_url: directive.server_url.clone(),
            body,
            proof: CheckInProof {
                signature_b64: checkin_sig_b64,
                response_cert_b64: cert.to_header_b64().map_err(checkin_unverified)?,
            },
        });
    }

    validate_connect_checkin_response(&body, expected_device_id, now_wall_s)?;
    Ok(LiveCheckInReply {
        server_url: directive.server_url.clone(),
        body,
        proof: CheckInProof::default(),
    })
}

pub(crate) fn execute_live_flush_batch(
    pool: &mut WorkerHttpPool,
    env: LiveEnv<'_>,
    verifier: Option<&mut ResponseVerifier>,
    watermarks: &mut WatermarkTracker,
    seen_digests: &mut VecDeque<String>,
    request: &FlushRequest<'_>,
) -> Result<(WatermarkAdvance, String), UplinkError> {
    ensure_live_egress_allowed(
        &env,
        verifier.as_deref(),
        "offline-queued: awaiting pinned fleet trust anchor or credentials",
    )?;
    let LiveEnv {
        network_mode,
        proxy,
        tls_pins,
        tls_options,
        signer,
        outbound_auth,
        device_id,
        now_wall_s,
        now_mono_ms,
        ..
    } = env;
    let FlushRequest {
        lane,
        server_url,
        resolved_ips,
        batch,
    } = *request;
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
        proxy,
        server_url,
        resolved_ips,
        DialPurpose::FleetPush,
        tls_pins,
        tls_options,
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
    )?;
    if verifier.is_some() || has_rfc9421_response_headers(&headers) {
        let proof = extract_signed_response_headers(&headers)?;
        let ack = SignedFlushAck {
            request_headers: req_headers,
            content_digest: proof.content_digest,
            signature_input: proof.signature_input,
            signature: proof.signature,
            response_cert: proof.response_cert,
            server_time_unix_s: proof.server_time_unix_s,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lanes::QueuedRecord;
    use grdr_crypto::SigningKeypair;
    use grdr_model::DecisionReceipt;
    use grdr_model::{ActionClass, ControlPoint, Verdict};
    use jiff::Timestamp;
    use reqwest::header::HeaderMap;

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
        assert_eq!(parsed.server_time_unix_s, 1_700_000_000);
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
        let signer = EphemeralTransportSigner::new_verified_against_device(
            transport_kp,
            cert,
            &device_kp.public_key_b64(),
            1_700_000_100,
        )
        .expect("signer");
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
