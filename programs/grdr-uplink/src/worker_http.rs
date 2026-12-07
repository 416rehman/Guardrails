// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live `Dialer`-gated HTTPS transport execution for `grdr-uplink` `check_in` and `flush_spool`.

use std::collections::VecDeque;
use std::net::IpAddr;

use grdr_wire::WireError;
use grdr_wire::checkin_reply::verify_checkin_reply;
use grdr_wire::device_request::INGEST_PATH;
use grdr_wire::messages::{CheckinIntent, UplinkCheckinCommand, UplinkCommandFrame};

use crate::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, OutboundAuth, RequestKind, ResponseVerifier,
    SignedResponse,
};
use crate::dialer::{DialPurpose, NetworkMode, ProxySelection};
use crate::error::UplinkError;
use crate::lanes::{Lane, PackedPushBatch, WatermarkAdvance};
use crate::tls_pin::{TlsPinPolicy, TlsTransportOptions, TlsVersionPolicy};
use crate::watermark::WatermarkTracker;
use crate::worker_connect::{apply_connect_ingest_ack, request_is_leaving};
use crate::worker_pool::WorkerHttpPool;
use crate::worker_verify::{
    CheckInDirective, check_and_record_replay, prevalidate_checkin_directive,
    verify_egress_and_directive,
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

pub(crate) struct CheckinStep {
    pub(crate) result: Result<LiveCheckInOutcome, UplinkError>,
    pub(crate) clear_enroll_token: bool,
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
        signer
            .cert()
            .validate(Some(now_wall_s))
            .map_err(|e| UplinkError::CertificateInvalid {
                reason: e.to_string(),
            })?;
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

pub(crate) fn process_checkin_command(
    pool: &mut WorkerHttpPool,
    cmd: &UplinkCommandFrame,
    default_server_url: Option<&str>,
    env: LiveEnv<'_>,
    verifier: Option<&mut ResponseVerifier>,
    seen_digests: &mut VecDeque<String>,
) -> CheckinStep {
    let directive = match parse_checkin_command(cmd, default_server_url) {
        Ok(directive) => directive,
        Err(err) => {
            return CheckinStep {
                result: Err(err),
                clear_enroll_token: false,
            };
        }
    };
    run_checkin_directive(
        pool,
        directive,
        default_server_url,
        env,
        verifier,
        seen_digests,
    )
}

fn run_checkin_directive(
    pool: &mut WorkerHttpPool,
    mut directive: CheckInDirective,
    default_server_url: Option<&str>,
    env: LiveEnv<'_>,
    verifier: Option<&mut ResponseVerifier>,
    seen_digests: &mut VecDeque<String>,
) -> CheckinStep {
    let LiveEnv {
        network_mode,
        tls_pins,
        pinned_anchor,
        device_id: expected_device_id,
        now_wall_s,
        now_mono_ms,
        ..
    } = env;
    if directive.server_url.trim().is_empty()
        && let Some(srv) = default_server_url
    {
        directive.server_url = srv.to_string();
    }
    if env.protected
        && let Err(err) = ensure_live_egress_allowed(&env, verifier.as_deref(), "")
    {
        return CheckinStep {
            result: Err(err),
            clear_enroll_token: false,
        };
    }
    let effective_pins = match merge_directive_pins(tls_pins, &directive.spki_pins, env.protected) {
        Ok(pins) => pins,
        Err(err) => {
            return CheckinStep {
                result: Err(err),
                clear_enroll_token: false,
            };
        }
    };
    if let Err(err) = effective_pins.validate() {
        return CheckinStep {
            result: Err(err),
            clear_enroll_token: false,
        };
    }

    let has_prefetched_response =
        !directive.response_payload.is_empty() || !directive.signature.trim().is_empty();
    if has_prefetched_response {
        let res = (|| -> Result<LiveCheckInOutcome, UplinkError> {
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
            Ok(LiveCheckInOutcome {
                server_url: directive.server_url,
                proof: CheckInProof {
                    signature_b64: sig,
                    response_cert_b64,
                },
                response_body: directive.response_payload,
            })
        })();
        return CheckinStep {
            result: res,
            clear_enroll_token: false,
        };
    }

    if let Err(err) = prevalidate_checkin_directive(pinned_anchor, expected_device_id, &directive) {
        return CheckinStep {
            result: Err(err),
            clear_enroll_token: false,
        };
    }
    let can_consume_enroll = directive.allow_enrol
        && !request_is_leaving(&directive.request_json)
        && env.outbound_auth.enroll_token.is_some();
    let result = execute_live_checkin(
        pool,
        LiveEnv {
            tls_pins: &effective_pins,
            ..env
        },
        verifier,
        seen_digests,
        &directive,
        default_server_url,
    )
    .map(|reply| LiveCheckInOutcome {
        server_url: reply.server_url,
        proof: reply.proof,
        response_body: reply.body,
    });
    let clear_enroll_token =
        can_consume_enroll && result.as_ref().map_or_else(UplinkError::is_final, |_| true);
    CheckinStep {
        result,
        clear_enroll_token,
    }
}

pub(crate) fn checkin_unverified(err: WireError) -> UplinkError {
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
    let invalid = || UplinkError::InvalidEndpoint {
        detail: "invalid check_in directive payload".to_string(),
    };
    let (request, request_json, allow_enrol) = if let Ok(wrapped) =
        serde_json::from_slice::<UplinkCheckinCommand>(&cmd.payload)
    {
        if wrapped.request.leaving != (wrapped.intent == CheckinIntent::Leave) {
            return Err(invalid());
        }
        let json = serde_json::to_vec(&wrapped.request).map_err(|_| invalid())?;
        (
            Some(wrapped.request),
            json,
            wrapped.intent == CheckinIntent::Join,
        )
    } else if let Ok(req) = serde_json::from_slice::<grdr_model::DeviceCheckinRequest>(&cmd.payload)
    {
        (Some(req), cmd.payload.clone(), false)
    } else {
        return serde_json::from_slice::<CheckInDirective>(&cmd.payload).map_err(|_| invalid());
    };
    let req = request.ok_or_else(invalid)?;
    if req.hostname.trim().is_empty() && req.os.trim().is_empty() {
        return Err(invalid());
    }
    let lane_url = cmd.lane.trim();
    let server_url = if lane_url.starts_with("https://") {
        lane_url.to_string()
    } else {
        default_server_url.unwrap_or_default().to_string()
    };
    Ok(CheckInDirective {
        server_url,
        request_json,
        allow_enrol,
        ..CheckInDirective::default()
    })
}

pub(crate) fn execute_live_checkin(
    pool: &mut WorkerHttpPool,
    env: LiveEnv<'_>,
    verifier: Option<&mut ResponseVerifier>,
    seen_digests: &mut VecDeque<String>,
    directive: &CheckInDirective,
    default_server_url: Option<&str>,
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
        now_wall_s,
        now_mono_ms,
        ..
    } = env;
    let (Some(anchor), Some(verifier)) = (pinned_anchor, verifier) else {
        return Err(UplinkError::AckUnverified {
            reason: "live check_in requires a pinned fleet trust anchor".to_owned(),
        });
    };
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
    let (headers, body, req_headers) = crate::worker_connect::post_checkin(
        pool,
        &client,
        env,
        directive,
        verifier,
        seen_digests,
        default_server_url,
    )?;
    let checkin_sig_b64 = extract_checkin_sig_b64(&headers, &body);
    let proof = extract_signed_response_headers(&headers)?;
    verifier.verify_response(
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
    verify_checkin_reply(&trusted, &body, &checkin_sig_b64, cert).map_err(checkin_unverified)?;
    Ok(LiveCheckInReply {
        server_url: directive.server_url.clone(),
        body,
        proof: CheckInProof {
            signature_b64: checkin_sig_b64,
            response_cert_b64: cert.to_header_b64().map_err(checkin_unverified)?,
        },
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
    let verifier = verifier.ok_or_else(|| UplinkError::AckUnverified {
        reason: "offline-queued: awaiting pinned fleet trust anchor".to_owned(),
    })?;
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
    let target_url = append_rpc_path(server_url, INGEST_PATH)?;
    let req_headers = build_bound_request_headers(
        None,
        signer,
        RequestKind::PushBatch,
        &target_url,
        &req_bytes,
        now_wall_s,
    )?;
    let (headers, body) = pool.post_bounded_json(
        &client,
        &target_url,
        &req_bytes,
        &req_headers,
        &OutboundAuth::default(),
    )?;
    let proof = extract_signed_response_headers(&headers)?;
    verifier.verify_response(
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
    apply_connect_ingest_ack(watermarks, lane, batch.max_seq, expected_count, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_crypto::SigningKeypair;
    use grdr_model::{ActionClass, ControlPoint, DecisionReceipt, Verdict};
    use grdr_wire::device_request::CHECKIN_PATH;
    use jiff::Timestamp;
    use reqwest::header::HeaderMap;

    use crate::auth::{RequestKind, TransportKeyCertificate};
    use crate::lanes::QueuedRecord;

    #[test]
    fn fleet_target_matches_the_uri_sent_by_the_http_client() {
        assert_eq!(
            append_rpc_path("https://Fleet.Example:443/", CHECKIN_PATH).unwrap(),
            format!("https://fleet.example{CHECKIN_PATH}")
        );
        assert!(append_rpc_path("https://fleet.example/?other=1", CHECKIN_PATH).is_err());
    }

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
            "https://cell.fleet.example/v1/push",
            b"{}",
            1_700_000_100,
        )
        .expect("signed headers");
        assert!(hdrs.signature.starts_with("sig1=:"));
        assert!(!hdrs.grdr_cert_b64.is_empty());
    }
}
