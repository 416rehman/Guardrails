// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Admission, normalization, session scoping, and rate limiting for the `SensorIngest` IPC channel.

use grdr_crypto::sha256_hex;
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::frame::{DEFAULT_INITIAL_CREDIT, WireFrame, WirePayload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{DecideRequestFrame, ErrorFrame, WireActionClass, WireControlPoint};
use grdr_wire::peer_auth::{AuthenticatedChannel, Evidence, FrameStream, Refusal};

use crate::local_dispatch::handle_decide_frame;
use crate::peer_lineage::{PeerLineageVerdict, verify_live_peer_lineage};
use crate::state::{CallerPrincipal, DaemonState, DecisionOrigin};

const DEFAULT_SENSOR_AGENT: &str = "os-sensor";
const DEFAULT_SENSOR_TOOL: &str = "Sensor";
const DEFAULT_SENSOR_SESSION: &str = "sensor";
const PRINCIPAL_TAG_HEX_LEN: usize = 16;
const PRINCIPAL_HASH_DOMAIN: &str = "grdr.sensor-principal.v1\0";
const MS_PER_SECOND: u64 = 1_000;

#[derive(Debug, Clone)]
pub(crate) struct SensorIngestLimiter {
    burst_capacity: u64,
    window_ms: u64,
    available: u64,
    last_refill_mono_ms: Option<u64>,
}

impl SensorIngestLimiter {
    #[must_use]
    pub(crate) fn from_embedded_limits() -> Self {
        let window_ms = embedded_limits()
            .ok()
            .map(|limits| limits.spine_interval_s.saturating_mul(MS_PER_SECOND))
            .filter(|&ms| ms > 0)
            .unwrap_or(0);
        let burst_capacity = if window_ms > 0 {
            u64::from(DEFAULT_INITIAL_CREDIT)
        } else {
            0
        };
        Self::with_budget(burst_capacity, window_ms)
    }

    #[must_use]
    pub(crate) const fn with_budget(burst_capacity: u64, window_ms: u64) -> Self {
        Self {
            burst_capacity,
            window_ms,
            available: burst_capacity,
            last_refill_mono_ms: None,
        }
    }

    pub(crate) fn try_acquire(&mut self, now_mono_ms: u64) -> bool {
        if self.burst_capacity == 0 || self.window_ms == 0 {
            return false;
        }
        if let Some(prev_ms) = self.last_refill_mono_ms {
            let elapsed = now_mono_ms.saturating_sub(prev_ms);
            let numer = u128::from(elapsed).saturating_mul(u128::from(self.burst_capacity));
            let refill_tokens = numer.checked_div(u128::from(self.window_ms)).unwrap_or(0);
            if refill_tokens > 0 {
                let refill_u64 = u64::try_from(refill_tokens).unwrap_or(u64::MAX);
                self.available = self
                    .available
                    .saturating_add(refill_u64)
                    .min(self.burst_capacity);
                let consumed_ms = refill_tokens
                    .saturating_mul(u128::from(self.window_ms))
                    .checked_div(u128::from(self.burst_capacity))
                    .and_then(|v| u64::try_from(v).ok())
                    .unwrap_or(elapsed);
                self.last_refill_mono_ms = Some(prev_ms.saturating_add(consumed_ms));
            }
        } else {
            self.last_refill_mono_ms = Some(now_mono_ms);
        }
        let Some(next) = self.available.checked_sub(1) else {
            return false;
        };
        self.available = next;
        true
    }
}

pub(crate) fn admit_sensor_ingest_peer(
    pid: Option<u32>,
    expected_started_at_ticks: Option<u64>,
) -> Result<(), Refusal> {
    match verify_live_peer_lineage(pid, expected_started_at_ticks) {
        PeerLineageVerdict::Trusted => Ok(()),
        PeerLineageVerdict::AgentOrUntrusted => {
            Err(Refusal::PrivilegeTooLow(Evidence::AgentLineageDisallowed))
        }
        PeerLineageVerdict::PeerIdentityChanged => {
            Err(Refusal::PidReuseSuspected(Evidence::StartTimeMissing))
        }
    }
}

#[cfg(unix)]
pub(crate) fn verify_unix_hold_alive(
    hold: &grdr_peer_os::unix_peer::UnixPeerHold,
) -> Result<(), Refusal> {
    match hold.verify_still_alive() {
        Ok(()) => Ok(()),
        Err(grdr_peer_os::PeerError::PidReuse) => {
            Err(Refusal::PidReuseSuspected(Evidence::StartTimeMissing))
        }
        Err(err) => Err(Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
            detail: err.to_string(),
        })),
    }
}

#[cfg(any(windows, test))]
pub(crate) fn protected_sensor_windows_principal_allowed(
    sid: &str,
    allowed_service_sids: &[String],
    win_elevated_admin: Option<bool>,
) -> bool {
    allowed_service_sids.iter().any(|allowed| allowed == sid) || win_elevated_admin == Some(true)
}

pub(crate) fn handle_sensor_ingest_frame<S: FrameStream>(
    chan: &mut AuthenticatedChannel<S>,
    stream_id: u64,
    req: DecideRequestFrame,
    state: &DaemonState,
    clock: &SystemClock,
    caller: &CallerPrincipal,
) -> bool {
    let mono = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let response = if !state.try_acquire_sensor_ingest_budget(mono) {
        state.record_ipc_drop();
        ErrorFrame {
            code: "GRDR-DAEM-0002".to_string(),
            message: "sensor ingest rate limit exceeded".to_string(),
            retryable: true,
        }
    } else {
        match prepare_sensor_observation(req, caller) {
            Ok(prepared) => {
                handle_decide_frame(
                    chan,
                    stream_id,
                    &prepared,
                    state,
                    clock,
                    caller,
                    DecisionOrigin::ExternalSensor,
                );
                return true;
            }
            Err(message) => ErrorFrame {
                code: "GRDR-DAEM-0004".to_string(),
                message,
                retryable: false,
            },
        }
    };
    if let Err(err) = chan.send_frame(WireFrame::with_payload(
        stream_id,
        0,
        WirePayload::Error(response),
    )) {
        tracing::debug!(error = %err, "sensor ingest error send failed");
        return false;
    }
    true
}

pub(crate) fn prepare_sensor_observation(
    mut req: DecideRequestFrame,
    caller: &CallerPrincipal,
) -> Result<DecideRequestFrame, String> {
    if WireActionClass::from_wire_i32(req.action_class).is_none() {
        return Err("sensor observation must carry a valid action_class".to_string());
    }
    if !req.raw_payload.is_empty() {
        return Err("sensor observation must not carry raw_payload".to_string());
    }
    let limits =
        embedded_limits().map_err(|err| format!("sensor observation limits unavailable: {err}"))?;

    for (name, value) in [
        ("request_id", req.request_id.as_str()),
        ("agent", req.agent.as_str()),
        ("session_id", req.session_id.as_str()),
        ("tool_name", req.tool_name.as_str()),
        ("sha256", req.sha256.as_str()),
    ] {
        validate_text_field(name, value, limits.cri_field_max_bytes)?;
    }
    for (name, value) in [
        ("target", req.target.as_str()),
        ("summary", req.summary.as_str()),
        ("command_line", req.command_line.as_str()),
        ("cwd", req.cwd.as_str()),
    ] {
        validate_text_field(name, value, limits.seccheck_line_max_bytes)?;
    }

    req.control_point = WireControlPoint::Sensor as i32;
    if req.agent.trim().is_empty() {
        req.agent = DEFAULT_SENSOR_AGENT.to_owned();
    }
    if req.tool_name.trim().is_empty() {
        req.tool_name = DEFAULT_SENSOR_TOOL.to_owned();
    }
    let normalized_session = if req.session_id.trim().is_empty() {
        DEFAULT_SENSOR_SESSION
    } else {
        req.session_id.trim()
    };
    let scoped = scoped_sensor_session_id(caller, normalized_session);
    if scoped.len() > limits.cri_field_max_bytes {
        return Err("sensor observation session_id exceeds maximum length".to_string());
    }
    req.session_id = scoped;
    Ok(req)
}

pub(crate) fn scoped_sensor_session_id(caller: &CallerPrincipal, raw_session: &str) -> String {
    let tag = principal_hash_tag(caller);
    format!("sensor:{tag}:{raw_session}")
}

fn validate_text_field(name: &str, value: &str, max_bytes: usize) -> Result<(), String> {
    if value.contains('\0') {
        return Err(format!("sensor observation field `{name}` contains NUL"));
    }
    if value.len() > max_bytes {
        return Err(format!(
            "sensor observation field `{name}` exceeds {max_bytes} bytes"
        ));
    }
    Ok(())
}

fn principal_hash_tag(caller: &CallerPrincipal) -> String {
    let key = match (caller.uid, caller.windows_sid.as_deref()) {
        (Some(uid), _) => format!("{PRINCIPAL_HASH_DOMAIN}uid:{uid}"),
        (None, Some(sid)) => format!("{PRINCIPAL_HASH_DOMAIN}sid:{sid}"),
        (None, None) => format!("{PRINCIPAL_HASH_DOMAIN}anonymous"),
    };
    let digest = sha256_hex(key.as_bytes());
    digest.chars().take(PRINCIPAL_TAG_HEX_LEN).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_observation() -> DecideRequestFrame {
        DecideRequestFrame {
            request_id: "obs-1".to_string(),
            hook_seq: 1,
            agent: String::new(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            session_id: String::new(),
            target: "/home/user/.ssh/id_rsa".to_string(),
            summary: "read key".to_string(),
            command_line: String::new(),
            cwd: String::new(),
            sha256: String::new(),
            emitted_mono_ms: 10,
            tool_name: String::new(),
            raw_payload: Vec::new(),
            ..Default::default()
        }
    }

    #[test]
    fn prepare_normalizes_defaults_and_scopes_session_by_principal() {
        let caller_a = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let caller_b = CallerPrincipal {
            uid: Some(1001),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let out_a = prepare_sensor_observation(sample_observation(), &caller_a);
        assert!(out_a.is_ok(), "{out_a:?}");
        let Ok(out_a) = out_a else { return };
        let out_b = prepare_sensor_observation(sample_observation(), &caller_b);
        assert!(out_b.is_ok(), "{out_b:?}");
        let Ok(out_b) = out_b else { return };

        assert_eq!(out_a.control_point, WireControlPoint::Sensor as i32);
        assert_eq!(out_a.agent, "os-sensor");
        assert_eq!(out_a.tool_name, "Sensor");
        assert!(out_a.session_id.starts_with("sensor:"));
        assert!(out_a.session_id.ends_with(":sensor"));
        assert!(!out_a.session_id.contains("1000"));
        assert_ne!(out_a.session_id, out_b.session_id);
    }

    #[test]
    fn prepare_rejects_unspecified_action_class_raw_payload_and_oversized_fields() {
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let mut bad_class = sample_observation();
        bad_class.action_class = WireActionClass::Unspecified as i32;
        assert!(prepare_sensor_observation(bad_class, &caller).is_err());

        let mut with_payload = sample_observation();
        with_payload.raw_payload = vec![1, 2, 3];
        assert!(prepare_sensor_observation(with_payload, &caller).is_err());

        let mut with_nul = sample_observation();
        with_nul.target = "a\0b".to_string();
        assert!(prepare_sensor_observation(with_nul, &caller).is_err());

        let limits = embedded_limits();
        assert!(limits.is_ok(), "{limits:?}");
        let Ok(limits) = limits else { return };

        let mut long_agent = sample_observation();
        long_agent.agent = "a".repeat(limits.cri_field_max_bytes.saturating_add(1));
        assert!(prepare_sensor_observation(long_agent, &caller).is_err());

        let mut long_target = sample_observation();
        long_target.target = "x".repeat(limits.seccheck_line_max_bytes.saturating_add(1));
        assert!(prepare_sensor_observation(long_target, &caller).is_err());
    }

    #[test]
    fn limiter_enforces_burst_and_refills_over_window() {
        let mut limiter = SensorIngestLimiter::with_budget(2, 1_000);
        assert!(limiter.try_acquire(100));
        assert!(limiter.try_acquire(100));
        assert!(!limiter.try_acquire(100));
        assert!(!limiter.try_acquire(599));
        assert!(limiter.try_acquire(600));
        assert!(!limiter.try_acquire(600));
        assert!(limiter.try_acquire(1_600));
        assert!(limiter.try_acquire(1_600));
        assert!(!limiter.try_acquire(1_600));
    }

    #[test]
    fn protected_windows_sensor_principal_rejects_unprivileged_sid() {
        let service_sids = vec!["S-1-5-18".to_string(), "S-1-5-80-123".to_string()];
        assert!(protected_sensor_windows_principal_allowed(
            "S-1-5-18",
            &service_sids,
            Some(false)
        ));
        assert!(protected_sensor_windows_principal_allowed(
            "S-1-5-80-123",
            &service_sids,
            Some(false)
        ));
        assert!(protected_sensor_windows_principal_allowed(
            "S-1-5-21-100-200-300-1001",
            &service_sids,
            Some(true)
        ));
        assert!(!protected_sensor_windows_principal_allowed(
            "S-1-5-21-100-200-300-1001",
            &service_sids,
            Some(false)
        ));
        assert!(!protected_sensor_windows_principal_allowed(
            "S-1-5-21-100-200-300-1001",
            &service_sids,
            None
        ));
        assert!(!protected_sensor_windows_principal_allowed(
            "S-1-5-21-100-200-300-500",
            &service_sids,
            Some(false)
        ));
    }
}
