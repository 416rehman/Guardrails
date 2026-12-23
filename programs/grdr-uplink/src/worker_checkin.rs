// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! `check_in` directive parsing, prefetched response verification, and enrolment-key state for `grdr-uplink`.

use std::collections::VecDeque;

use grdr_wire::checkin_reply::verify_checkin_reply;
use grdr_wire::messages::{CheckinIntent, UplinkCheckinCommand, UplinkCommandFrame};

use crate::auth::ResponseVerifier;
use crate::error::UplinkError;
use crate::tls_pin::TlsPinPolicy;
use crate::worker_connect::request_is_leaving;
use crate::worker_http::{
    CheckInProof, LiveCheckInOutcome, LiveEnv, checkin_unverified, ensure_live_egress_allowed,
    execute_live_checkin, missing_response_cert,
};
use crate::worker_pool::WorkerHttpPool;
use crate::worker_verify::{
    CheckInDirective, prevalidate_checkin_directive, screen_checkin_json,
    verify_egress_and_directive,
};
use crate::worker_wire::{anchor_to_trusted_keys, extract_body_sig_b64, merge_directive_pins};

pub(crate) struct CheckinStep {
    pub(crate) result: Result<LiveCheckInOutcome, UplinkError>,
    pub(crate) clear_enroll_token: bool,
}

impl CheckinStep {
    fn failed(err: UplinkError) -> Self {
        Self {
            result: Err(err),
            clear_enroll_token: false,
        }
    }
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
        Err(err) => return CheckinStep::failed(err),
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
        tls_pins,
        pinned_anchor,
        device_id: expected_device_id,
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
        return CheckinStep::failed(err);
    }
    let effective_pins = match merge_directive_pins(tls_pins, &directive.spki_pins, env.protected) {
        Ok(pins) => pins,
        Err(err) => return CheckinStep::failed(err),
    };
    if let Err(err) = effective_pins.validate() {
        return CheckinStep::failed(err);
    }

    let has_prefetched_response =
        !directive.response_payload.is_empty() || !directive.signature.trim().is_empty();
    if !has_prefetched_response && !directive.request_json.is_empty() {
        match screen_checkin_json(&directive.request_json) {
            Ok((screened_json, withheld)) => {
                if !withheld.is_empty() {
                    tracing::warn!(?withheld, "left fields out of the check-in inventory");
                }
                directive.request_json = screened_json;
            }
            Err(err) => return CheckinStep::failed(err),
        }
    }
    if has_prefetched_response {
        let res = verify_prefetched_checkin(
            pool,
            &env,
            &effective_pins,
            verifier,
            seen_digests,
            directive,
        );
        return CheckinStep {
            result: res,
            clear_enroll_token: false,
        };
    }

    if let Err(err) = prevalidate_checkin_directive(pinned_anchor, expected_device_id, &directive) {
        return CheckinStep::failed(err);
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

fn verify_prefetched_checkin(
    pool: &mut WorkerHttpPool,
    env: &LiveEnv<'_>,
    effective_pins: &TlsPinPolicy,
    verifier: Option<&mut ResponseVerifier>,
    seen_digests: &mut VecDeque<String>,
    directive: CheckInDirective,
) -> Result<LiveCheckInOutcome, UplinkError> {
    verify_egress_and_directive(
        pool.runtime(),
        env.network_mode,
        effective_pins,
        env.pinned_anchor,
        verifier,
        seen_digests,
        env.device_id,
        &directive,
        env.now_wall_s,
        env.now_mono_ms,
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
        && let Some(anchor) = env.pinned_anchor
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
}

fn parse_checkin_command(
    cmd: &UplinkCommandFrame,
    default_server_url: Option<&str>,
) -> Result<CheckInDirective, UplinkError> {
    let invalid = || UplinkError::InvalidEndpoint {
        detail: "invalid check_in directive payload".to_string(),
    };
    let (req, request_json, allow_enrol) = if let Ok(wrapped) =
        serde_json::from_slice::<UplinkCheckinCommand>(&cmd.payload)
    {
        if wrapped.request.leaving != (wrapped.intent == CheckinIntent::Leave) {
            return Err(invalid());
        }
        let json = serde_json::to_vec(&wrapped.request).map_err(|_| invalid())?;
        (wrapped.request, json, wrapped.intent == CheckinIntent::Join)
    } else if let Ok(req) = serde_json::from_slice::<grdr_model::DeviceCheckinRequest>(&cmd.payload)
    {
        (req, cmd.payload.clone(), false)
    } else {
        return serde_json::from_slice::<CheckInDirective>(&cmd.payload).map_err(|_| invalid());
    };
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

#[cfg(test)]
mod tests {
    use grdr_model::{DeviceCheckinRequest, InstallProfile, InventoryDelta};

    use super::*;

    #[test]
    fn the_inventory_delta_of_a_routine_check_in_reaches_the_request_the_server_gets() {
        let command = UplinkCheckinCommand {
            intent: CheckinIntent::Routine,
            request: DeviceCheckinRequest {
                device_id: Some("dev-1".to_owned()),
                hostname: "ws-1".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".to_owned(),
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                device_public_key: None,
                last_refusal: None,
                server_tls: None,
                leaving: false,
                inventory_delta: Some(InventoryDelta {
                    removed_item_keys: vec!["agent:gone".to_owned()],
                    inventory_digest: "0".repeat(64),
                }),
            },
        };
        let frame = UplinkCommandFrame {
            command_id: "ci-delta".to_owned(),
            action: "check_in".to_owned(),
            lane: "decision".to_owned(),
            seq_hint: 0,
            payload: serde_json::to_vec(&command).expect("encode"),
        };
        let directive =
            parse_checkin_command(&frame, Some("https://fleet.example.test")).expect("parse");
        let sent: serde_json::Value =
            serde_json::from_slice(&directive.request_json).expect("request json");
        assert_eq!(
            sent["inventory_delta"]["removed_item_keys"][0],
            "agent:gone"
        );
        assert_eq!(sent["inventory_delta"]["inventory_digest"], "0".repeat(64));
        assert_eq!(sent["agents"], serde_json::json!([]));
    }
}
