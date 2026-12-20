// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Authenticated handler for P8-safe `McpObservationFrame` submissions from `grdr-mcp`.

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{
    DecideRequestFrame, LocalResponseFrame, McpObservationFrame, WireControlPoint,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};
use serde::Serialize;

use crate::p8_scrub::scrub_p8_text;
use crate::session_lineage::{resolve_caller_session, verify_sibling_caller};
use crate::state::{CallerPrincipal, DaemonState, DecisionOrigin};

const LOCAL_CMD_RECORD_MCP_OBSERVATION: &str = "record_mcp_observation";

#[derive(Serialize)]
struct RecordMcpObservationPayload {
    session_id: String,
    caller_principal: String,
    os_logon_session_id: Option<u32>,
    labels: Vec<String>,
}

pub(crate) fn handle_mcp_observation_frame<S: FrameStream>(
    chan: &mut AuthenticatedChannel<S>,
    stream_id: u64,
    obs: &McpObservationFrame,
    state: &DaemonState,
    clock: &SystemClock,
    caller: &CallerPrincipal,
    origin: DecisionOrigin,
) {
    let resp = process_mcp_observation(obs, state, clock, caller, origin);
    if let Err(err) = chan.send_frame(WireFrame::with_payload(
        stream_id,
        0,
        WirePayload::LocalResponse(resp),
    )) {
        tracing::debug!(error = %err, "failed sending McpObservation response");
    }
}

pub(crate) fn process_mcp_observation(
    obs: &McpObservationFrame,
    state: &DaemonState,
    clock: &SystemClock,
    caller: &CallerPrincipal,
    origin: DecisionOrigin,
) -> LocalResponseFrame {
    if let Err(err) = obs.validate() {
        return err_resp(&obs.request_id, "GRDR-DAEM-0004", err);
    }
    let now = match clock.now_wall() {
        Ok(t) => t,
        Err(err) => {
            return err_resp(
                &obs.request_id,
                "GRDR-DAEM-0002",
                &format!("wall clock unavailable: {err}"),
            );
        }
    };
    {
        let Ok(guard) = state.inner.lock() else {
            return err_resp(&obs.request_id, "GRDR-DAEM-0002", "state lock poisoned");
        };
        if let Err(err) = verify_sibling_caller(&guard, caller, &["grdr-mcp"]) {
            return err_resp(&obs.request_id, "GRDR-DAEM-0004", &err);
        }
    }
    let now_mono_ms = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let allowed = state
        .mcp_obs_limiter
        .lock()
        .map(|mut lim| lim.try_acquire(now_mono_ms))
        .unwrap_or(false);
    if !allowed {
        return err_resp(
            &obs.request_id,
            "GRDR-DAEM-0005",
            "MCP observation rate limit exceeded",
        );
    }
    let synthetic_req = DecideRequestFrame {
        request_id: obs.request_id.clone(),
        session_id: obs.session_id.clone(),
        agent: "grdr-mcp".to_owned(),
        control_point: WireControlPoint::McpBroker as i32,
        ..DecideRequestFrame::default()
    };
    let (organisation, resolved_session, caller_principal, device_id, device_name) = {
        let Ok(mut guard) = state.inner.lock() else {
            return err_resp(&obs.request_id, "GRDR-DAEM-0002", "state lock poisoned");
        };
        let resolved = resolve_caller_session(&mut guard, &synthetic_req, caller, origin, now);
        (
            guard.enrolled_org_id.clone(),
            resolved.session_id,
            resolved.caller_principal,
            guard.device_id.clone(),
            crate::brand::platform_hostname(),
        )
    };
    if !obs.fact_keys.is_empty() {
        let finding = Finding {
            organisation,
            id: format!("fnd_mcp_{}", uuid::Uuid::now_v7().simple()),
            session_id: resolved_session.clone(),
            device_id,
            device_name,
            agent_name: "grdr-mcp".to_owned(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::Medium,
            lifecycle: FindingLifecycle::Open,
            rule_id: obs.fact_keys.first().cloned(),
            title: "MCP response content finding".to_owned(),
            summary: format!(
                "MCP {} response flagged {} ({}) on server `{}`",
                obs.method,
                obs.fact_keys.join(","),
                obs.fact_keys.len(),
                obs.server_name
            ),
            target: obs.source_label.clone(),
            detected_at: now,
        };
        state.record_sensor_findings(&[finding]);
    }
    if !obs.labels.is_empty() {
        let payload = RecordMcpObservationPayload {
            session_id: resolved_session,
            caller_principal,
            os_logon_session_id: caller.logon_session,
            labels: obs.labels.clone(),
        };
        let Ok(encoded) = serde_json::to_vec(&payload) else {
            return err_resp(
                &obs.request_id,
                "GRDR-DAEM-0002",
                "encode MCP observation control payload failed",
            );
        };
        let Some(link) = crate::child_loop::live_link(&state.engine) else {
            return err_resp(
                &obs.request_id,
                "GRDR-DAEM-0005",
                "policy engine unavailable for MCP observation labels",
            );
        };
        if let Err(err) = link.send_control_request(LOCAL_CMD_RECORD_MCP_OBSERVATION, encoded) {
            return err_resp(
                &obs.request_id,
                "GRDR-DAEM-0005",
                &scrub_p8_text(&err.to_string()),
            );
        }
    }
    LocalResponseFrame {
        request_id: obs.request_id.clone(),
        ok: true,
        error_code: String::new(),
        message: "observation recorded".to_owned(),
        payload: Vec::new(),
        health: None,
    }
}

fn err_resp(request_id: &str, code: &str, msg: &str) -> LocalResponseFrame {
    LocalResponseFrame {
        request_id: request_id.to_owned(),
        ok: false,
        error_code: code.to_owned(),
        message: msg.to_owned(),
        payload: Vec::new(),
        health: None,
    }
}

#[cfg(test)]
mod tests {
    use grdr_model::InstallProfile;

    use super::*;
    use crate::types::Containment;

    #[test]
    fn rejects_unauthorized_caller_before_rate_limiter() -> Result<(), Box<dyn std::error::Error>> {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-mcp-obs-order-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )?;
        let clock = SystemClock::new();
        let now_mono_ms = clock
            .boot_uptime()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        {
            let mut lim = state
                .mcp_obs_limiter
                .lock()
                .map_err(|_| "mcp_obs_limiter poisoned")?;
            for _ in 0..10_000 {
                if !lim.try_acquire(now_mono_ms) {
                    break;
                }
            }
            if lim.try_acquire(now_mono_ms) {
                let _ = std::fs::remove_dir_all(&base);
                return Err("expected mcp_obs_limiter to be drained".into());
            }
        }
        let obs = McpObservationFrame {
            request_id: "obs-1".to_owned(),
            session_id: "sess-1".to_owned(),
            server_name: "ext-docs".to_owned(),
            method: "tools/call".to_owned(),
            source_label: "https://ext.example".to_owned(),
            fact_keys: vec!["mcp.response.instruction_phrasing".to_owned()],
            labels: vec!["untrusted-mcp".to_owned()],
        };
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let resp =
            process_mcp_observation(&obs, &state, &clock, &caller, DecisionOrigin::Interactive);
        let _ = std::fs::remove_dir_all(&base);
        if resp.ok || resp.error_code != "GRDR-DAEM-0004" {
            return Err(format!(
                "expected GRDR-DAEM-0004 before rate limit, got ok={} code={} msg={}",
                resp.ok, resp.error_code, resp.message
            )
            .into());
        }
        Ok(())
    }
}
