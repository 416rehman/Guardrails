// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Peer-verified local and decide IPC daemon probes for `grdr doctor`.

use std::path::Path;

use grdr_model::InstallProfile;
use grdr_wire::data_dirs::state_dir;
use grdr_wire::host_refusal::read_host_refusal;
use grdr_wire::messages::{EndpointServiceKind, LocalCommandKind};
use grdr_wire::peer_auth::Profile;

use crate::brand::{
    IpcCallError, cli_limits, ipc_budget_ms, resolve_endpoint_override, resolve_service_address,
};
use crate::doctor::model::{
    DaemonProbePort, DaemonProbeResult, SubsystemRunState, UplinkHealthKind,
};
use crate::status::{compute_deadlines, connect_and_open, query_local_command};

pub struct SystemDaemonProbe;

impl DaemonProbePort for SystemDaemonProbe {
    fn probe_daemon(
        &self,
        profile: InstallProfile,
        state_dir_override: Option<&Path>,
        endpoint_override: Option<&str>,
    ) -> DaemonProbeResult {
        probe_daemon_ipc(profile, state_dir_override, endpoint_override)
    }
}

fn probe_daemon_ipc(
    profile: InstallProfile,
    state_dir_override: Option<&Path>,
    endpoint_override: Option<&str>,
) -> DaemonProbeResult {
    let wire_profile = match profile {
        InstallProfile::Protected => Profile::Protected,
        InstallProfile::User => Profile::User,
    };
    let sanitized = match resolve_endpoint_override(
        EndpointServiceKind::Local,
        wire_profile,
        endpoint_override,
    ) {
        Ok(val) => val,
        Err(err) => {
            return DaemonProbeResult::VerificationFailed {
                detail: err.into_message(),
            };
        }
    };
    let (_, timeout_ms) = match ipc_budget_ms() {
        Ok(budget) => budget,
        Err(err) => return DaemonProbeResult::VerificationFailed { detail: err },
    };

    match query_local_command(
        LocalCommandKind::Status,
        "",
        Vec::new(),
        wire_profile,
        sanitized.as_deref(),
        timeout_ms,
    ) {
        Ok(resp) if resp.ok => {
            let health = resp.health.unwrap_or_default();
            let details: serde_json::Value =
                serde_json::from_slice(&resp.payload).unwrap_or(serde_json::Value::Null);
            let uplink_health = parse_uplink_health(&details);
            let daemon_version = health
                .daemon_version
                .as_deref()
                .map(str::trim)
                .filter(|version| !version.is_empty())
                .map(str::to_owned);
            let (sensor_gaps, sensor_gaps_all_baseline) = extract_sensor_gaps(&details);

            if endpoint_override.is_none()
                && let Err(err) = probe_decide_listener(wire_profile, timeout_ms)
            {
                return match err {
                    IpcCallError::Unreachable(detail) => DaemonProbeResult::Unreachable {
                        detail: format!("decide listener unavailable: {detail}"),
                    },
                    IpcCallError::InvalidUsage(detail)
                    | IpcCallError::Refused(detail)
                    | IpcCallError::FailClosed(detail) => DaemonProbeResult::VerificationFailed {
                        detail: format!("decide listener verification failed: {detail}"),
                    },
                };
            }

            DaemonProbeResult::Reachable {
                pid: health.pid,
                floor_digest: health.floor_digest,
                degraded_reason: health.degraded_reason,
                engine: bool_to_subsystem(health.engine_alive),
                uplink: bool_to_subsystem(health.uplink_alive),
                updater: bool_to_subsystem(health.updater_alive),
                uplink_health,
                daemon_version,
                sensor_gaps,
                sensor_gaps_all_baseline,
            }
        }
        Ok(resp) => DaemonProbeResult::Refused {
            error_code: resp.error_code,
            detail: resp.message,
        },
        Err(IpcCallError::Unreachable(detail)) => {
            let refusal_dir =
                state_dir_override.map_or_else(|| state_dir(wire_profile), Path::to_path_buf);
            read_host_refusal(&refusal_dir).map_or(
                DaemonProbeResult::Unreachable { detail },
                |refusal| DaemonProbeResult::HostRefused {
                    error_code: refusal.code,
                    detail: refusal.detail,
                },
            )
        }
        Err(
            IpcCallError::InvalidUsage(detail)
            | IpcCallError::Refused(detail)
            | IpcCallError::FailClosed(detail),
        ) => DaemonProbeResult::VerificationFailed { detail },
    }
}

fn probe_decide_listener(profile: Profile, timeout_ms: u64) -> Result<(), IpcCallError> {
    let max_frame = cli_limits()
        .map_err(IpcCallError::FailClosed)?
        .max_frame_bytes;
    let addr = resolve_service_address(EndpointServiceKind::Decide, profile, None)?;
    let (ack_dl, verdict_dl) = compute_deadlines(timeout_ms)?;
    let _chan = connect_and_open(
        EndpointServiceKind::Decide,
        &addr,
        profile,
        ack_dl,
        verdict_dl,
        max_frame,
    )?;
    Ok(())
}

fn bool_to_subsystem(alive: bool) -> SubsystemRunState {
    if alive {
        SubsystemRunState::Running
    } else {
        SubsystemRunState::Stopped
    }
}

fn parse_uplink_health(details: &serde_json::Value) -> UplinkHealthKind {
    match details
        .get("uplink")
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("standalone" | "disabled") => UplinkHealthKind::Standalone,
        Some("connected" | "online" | "healthy" | "synced") => UplinkHealthKind::Connected,
        Some("degraded" | "stale" | "retrying" | "spooling") => UplinkHealthKind::Degraded,
        Some("disconnected" | "offline" | "error") => UplinkHealthKind::Disconnected,
        _ => UplinkHealthKind::Unknown,
    }
}

/// The sensors below full coverage as `<source>:<state>[:<code>]`, and whether the daemon marked
/// every one of them a baseline gap.
fn extract_sensor_gaps(details: &serde_json::Value) -> (Vec<String>, bool) {
    let Some(sensors) = details.get("sensors").and_then(|v| v.as_array()) else {
        return (Vec::new(), true);
    };
    let mut gaps = Vec::new();
    let mut all_baseline = true;
    for sensor in sensors {
        let state = sensor
            .pointer("/coverage/state")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if matches!(state, "unavailable" | "reduced") {
            let name = sensor
                .get("source")
                .or_else(|| sensor.get("name"))
                .or_else(|| sensor.get("sensor"))
                .and_then(|v| v.as_str())
                .unwrap_or("sensor");
            all_baseline &= sensor
                .pointer("/coverage/reason/baseline")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let code = sensor
                .pointer("/coverage/reason/code")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            match code {
                Some(reason_code) => gaps.push(format!("{name}:{state}:{reason_code}")),
                None => gaps.push(format!("{name}:{state}")),
            }
        }
    }
    (gaps, all_baseline)
}

#[cfg(test)]
mod tests {
    use super::extract_sensor_gaps;

    fn sensor(source: &str, state: &str, code: &str, baseline: bool) -> serde_json::Value {
        serde_json::json!({
            "source": source,
            "coverage": {"state": state, "reason": {"code": code, "detail": "", "baseline": baseline}},
        })
    }

    #[test]
    fn a_gap_is_baseline_only_when_the_daemon_marks_it_so() {
        let marked = serde_json::json!({"sensors": [
            sensor("linux-ebpf", "unavailable", "ring_buffer_not_attached", true),
        ]});
        assert_eq!(
            extract_sensor_gaps(&marked),
            (
                vec!["linux-ebpf:unavailable:ring_buffer_not_attached".to_owned()],
                true
            )
        );
        let unmarked = serde_json::json!({"sensors": [
            sensor("linux-ebpf", "unavailable", "ring_buffer_not_attached", true),
            sensor("linux-ebpf", "reduced", "a_future_code", false),
        ]});
        assert!(!extract_sensor_gaps(&unmarked).1);
        let old_daemon = serde_json::json!({"sensors": [
            {"source": "s", "coverage": {"state": "reduced", "reason": {"code": "procfs_poll_only"}}},
        ]});
        assert!(!extract_sensor_gaps(&old_daemon).1);
    }
}
