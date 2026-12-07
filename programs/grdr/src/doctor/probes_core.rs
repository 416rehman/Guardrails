// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Core local endpoint section evaluators: OS service, peer-verified daemon IPC,
//! install profile & tamper grade, and per-agent hook health.

use grdr_agents::{AgentCatalogue, HookDialectTable, HookFormatState, HookHealthState};
use grdr_model::InstallProfile;
use grdr_wire::messages::{EndpointServiceKind, LocalCommandKind};
use grdr_wire::peer_auth::Profile;

use crate::brand::{IpcCallError, ipc_budget_ms, resolve_endpoint_override};
use crate::doctor::codes::{
    CODE_DOC_DAEMON_DEGRADED, CODE_DOC_DAEMON_REACHABLE, CODE_DOC_DAEMON_UNREACHABLE,
    CODE_DOC_DAEMON_VERIFY_FAILED, CODE_DOC_HOOKS_FORMATS_UNAVAILABLE, CODE_DOC_HOOKS_HEALTHY,
    CODE_DOC_HOOKS_NO_AGENTS, CODE_DOC_HOOKS_NO_FORMAT, CODE_DOC_HOOKS_UNPROTECTED,
    CODE_DOC_PROFILE_MISMATCH, CODE_DOC_PROFILE_VERIFIED, CODE_DOC_SERVICE_NOT_INSTALLED,
    CODE_DOC_SERVICE_RUNNING, CODE_DOC_SERVICE_STOPPED, CODE_DOC_SERVICE_UNAVAILABLE,
};
use crate::doctor::model::{
    AgentHookHealthEntry, AssuranceRequirement, DaemonProbePort, DaemonProbeResult,
    DoctorProbeContext, DoctorSectionDetails, DoctorSectionReport, DoctorSectionState,
    ServiceManagerKind, ServiceProbeResult, SubsystemRunState, UplinkHealthKind,
    tamper_grade_for_profile, tamper_grade_label,
};
use crate::status::query_local_command;

pub struct SystemDaemonProbe;

impl DaemonProbePort for SystemDaemonProbe {
    fn probe_daemon(
        &self,
        profile: InstallProfile,
        endpoint_override: Option<&str>,
    ) -> DaemonProbeResult {
        probe_daemon_ipc(profile, endpoint_override)
    }
}

pub fn probe_service(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let requirement = match ctx.requested_profile {
        InstallProfile::Protected => AssuranceRequirement::Required,
        InstallProfile::User => AssuranceRequirement::RequiredWhenConfigured,
    };
    let daemon_up = matches!(ctx.daemon_result, DaemonProbeResult::Reachable { .. });

    let (state, reason_code, summary, fix) = match ctx.service_result {
        ServiceProbeResult::Running {
            manager,
            service_name,
            pid,
        } => {
            let pid_suffix = pid.map_or_else(String::new, |p| format!(" (pid {p})"));
            (
                DoctorSectionState::Pass,
                CODE_DOC_SERVICE_RUNNING,
                format!(
                    "Service `{service_name}` is running under {}{pid_suffix}.",
                    manager.label()
                ),
                None,
            )
        }
        ServiceProbeResult::Stopped {
            manager,
            service_name,
            detail,
        } => {
            let state = if ctx.requested_profile == InstallProfile::User && daemon_up {
                DoctorSectionState::Advisory
            } else {
                DoctorSectionState::Fail
            };
            (
                state,
                CODE_DOC_SERVICE_STOPPED,
                format!(
                    "Service `{service_name}` is installed in {} but not running ({detail}).",
                    manager.label()
                ),
                Some(service_start_fix(*manager, service_name)),
            )
        }
        ServiceProbeResult::NotInstalled {
            manager,
            service_name,
        } => {
            let (state, fix_line) = if ctx.requested_profile == InstallProfile::User && daemon_up {
                (
                    DoctorSectionState::Advisory,
                    format!(
                        "Register `{service_name}` under {} so protection starts automatically at sign-in.",
                        manager.label()
                    ),
                )
            } else if ctx.requested_profile == InstallProfile::Protected {
                (
                    DoctorSectionState::Fail,
                    "Install the system package or run `grdr protect` to register the protected service."
                        .to_owned(),
                )
            } else {
                (
                    DoctorSectionState::Fail,
                    "Start `grdr-daemon --profile user` or install the user autostart service."
                        .to_owned(),
                )
            };
            (
                state,
                CODE_DOC_SERVICE_NOT_INSTALLED,
                format!(
                    "Service `{service_name}` is not installed in {}.",
                    manager.label()
                ),
                Some(fix_line),
            )
        }
        ServiceProbeResult::Unavailable {
            manager,
            service_name,
            detail,
        } => {
            let state = if ctx.requested_profile == InstallProfile::User && daemon_up {
                DoctorSectionState::Advisory
            } else {
                DoctorSectionState::Fail
            };
            (
                state,
                CODE_DOC_SERVICE_UNAVAILABLE,
                format!(
                    "Unable to query `{service_name}` via {}: {detail}",
                    manager.label()
                ),
                Some(format!(
                    "Check {} permissions and confirm `{service_name}` is installed and running.",
                    manager.label()
                )),
            )
        }
    };

    DoctorSectionReport {
        id: "service".to_owned(),
        title: "OS Service".to_owned(),
        state,
        severity: state.severity(),
        requirement,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Service(ctx.service_result.clone()),
    }
}

pub fn probe_daemon(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let profile_label = profile_word(ctx.requested_profile);
    let (state, reason_code, summary, fix) = match ctx.daemon_result {
        DaemonProbeResult::Reachable {
            pid,
            degraded_reason,
            engine,
            uplink,
            updater,
            sensor_gaps,
            ..
        } => {
            let has_degraded = !degraded_reason.trim().is_empty()
                || *engine == SubsystemRunState::Stopped
                || !sensor_gaps.is_empty();
            if has_degraded {
                if *engine == SubsystemRunState::Running
                    && is_baseline_tier1_sensor_only(degraded_reason, sensor_gaps)
                {
                    let detail = if !sensor_gaps.is_empty() {
                        sensor_gaps.join(", ")
                    } else {
                        degraded_reason.trim().to_owned()
                    };
                    (
                        DoctorSectionState::Advisory,
                        CODE_DOC_DAEMON_DEGRADED,
                        format!(
                            "Daemon (pid {pid}) is reachable over peer-verified {profile_label} IPC (engine: {:?}, uplink: {:?}, updater: {:?}; tier-1 sensor coverage: {detail}).",
                            engine, uplink, updater
                        ),
                        Some(
                            "Attach optional kernel or system-extension telemetry for full coverage, or run `grdr status` to inspect sensors."
                                .to_owned(),
                        ),
                    )
                } else {
                    let mut problems = Vec::new();
                    if *engine == SubsystemRunState::Stopped {
                        problems.push("engine stopped".to_owned());
                    }
                    if !degraded_reason.trim().is_empty() {
                        problems.push(format!("degraded: {}", degraded_reason.trim()));
                    }
                    if !sensor_gaps.is_empty() {
                        problems.push(format!("sensor coverage gaps ({})", sensor_gaps.len()));
                    }
                    (
                        DoctorSectionState::Fail,
                        CODE_DOC_DAEMON_DEGRADED,
                        format!(
                            "Daemon (pid {pid}) is reachable over {profile_label} IPC but degraded: {}.",
                            problems.join("; ")
                        ),
                        Some(
                            "Run `grdr status` and inspect daemon logs to resolve the degraded subsystem."
                                .to_owned(),
                        ),
                    )
                }
            } else {
                (
                    DoctorSectionState::Pass,
                    CODE_DOC_DAEMON_REACHABLE,
                    format!(
                        "Daemon (pid {pid}) is reachable over peer-verified {profile_label} IPC (engine: {:?}, uplink: {:?}, updater: {:?}).",
                        engine, uplink, updater
                    ),
                    None,
                )
            }
        }
        DaemonProbeResult::Unreachable { detail } => {
            let fix = match ctx.requested_profile {
                InstallProfile::Protected => {
                    "Start the protected `grdr-daemon` OS service and re-run `grdr doctor --profile protected`."
                        .to_owned()
                }
                InstallProfile::User => {
                    "Start `grdr-daemon --profile user` and re-run `grdr doctor`.".to_owned()
                }
            };
            (
                DoctorSectionState::Fail,
                CODE_DOC_DAEMON_UNREACHABLE,
                format!("Local daemon is unreachable over {profile_label} OS IPC ({detail})."),
                Some(fix),
            )
        }
        DaemonProbeResult::VerificationFailed { detail } => (
            DoctorSectionState::Fail,
            CODE_DOC_DAEMON_VERIFY_FAILED,
            format!("Daemon IPC peer verification failed closed: {detail}"),
            Some(
                "Verify daemon binary trust, IPC socket or pipe ownership, and active install profile."
                    .to_owned(),
            ),
        ),
        DaemonProbeResult::Refused { error_code, detail } => (
            DoctorSectionState::Fail,
            CODE_DOC_DAEMON_VERIFY_FAILED,
            format!("Daemon refused status query ({error_code}): {detail}"),
            Some("Verify caller permissions and run `grdr status` directly.".to_owned()),
        ),
    };

    DoctorSectionReport {
        id: "daemon".to_owned(),
        title: "Daemon IPC".to_owned(),
        state,
        severity: state.severity(),
        requirement: AssuranceRequirement::Required,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Daemon(ctx.daemon_result.clone()),
    }
}

pub fn probe_profile(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let tamper_grade = tamper_grade_for_profile(ctx.detected_profile);
    let (state, reason_code, summary, fix) = match (ctx.requested_profile, ctx.detected_profile) {
        (InstallProfile::Protected, InstallProfile::User) => (
            DoctorSectionState::Fail,
            CODE_DOC_PROFILE_MISMATCH,
            "Requested Protected profile (admin tamper grade), but this host is currently in User profile (user tamper grade)."
                .to_owned(),
            Some(
                "Install the system package or run `grdr protect` to upgrade to the Protected profile."
                    .to_owned(),
            ),
        ),
        _ => (
            DoctorSectionState::Pass,
            CODE_DOC_PROFILE_VERIFIED,
            format!(
                "Active install profile is {:?} (tamper grade: {}).",
                ctx.detected_profile,
                tamper_grade_label(tamper_grade)
            ),
            None,
        ),
    };

    DoctorSectionReport {
        id: "profile".to_owned(),
        title: "Install Profile & Tamper Grade".to_owned(),
        state,
        severity: state.severity(),
        requirement: AssuranceRequirement::Required,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Profile {
            requested_profile: ctx.requested_profile,
            detected_profile: ctx.detected_profile,
            tamper_grade,
            install_config_path: ctx.install_config.config_path.clone(),
        },
    }
}

pub fn probe_hooks(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let daemon_up = matches!(ctx.daemon_result, DaemonProbeResult::Reachable { .. });
    let tables = AgentCatalogue::embedded()
        .and_then(|catalogue| HookDialectTable::embedded().map(|table| (catalogue, table)));
    let mut entries = Vec::with_capacity(ctx.discovery.agents.len());
    let mut protected_count = 0usize;
    let mut unprotected_ids = Vec::new();
    let mut no_format_ids = Vec::new();

    for agent in &ctx.discovery.agents {
        let hook_format = tables.as_ref().ok().and_then(|(catalogue, table)| {
            catalogue
                .resolve(&agent.kind)
                .map(|manifest| table.format_state(manifest))
        });
        let answerable = !matches!(
            hook_format,
            Some(HookFormatState::NoHookFormat { .. } | HookFormatState::NoNativeHook)
        );
        let hook_health = if agent.hook_installed {
            protected_count = protected_count.saturating_add(1);
            if daemon_up {
                HookHealthState::Effective
            } else {
                HookHealthState::Configured
            }
        } else {
            if answerable {
                unprotected_ids.push(agent.kind.clone());
            } else {
                no_format_ids.push(agent.kind.clone());
            }
            HookHealthState::NotConfigured
        };
        entries.push(AgentHookHealthEntry {
            agent_id: agent.kind.clone(),
            agent_name: agent.name.clone(),
            hook_health,
            assurance_level: agent.assurance_level,
            config_path: agent.config_path.clone(),
            mcp_count: agent.mcp_count,
            hook_format,
        });
    }

    let total = entries.len();
    let unprotected = unprotected_ids.len();
    let (state, reason_code, summary, fix) = if let Err(err) = &tables {
        (
            DoctorSectionState::Fail,
            CODE_DOC_HOOKS_FORMATS_UNAVAILABLE,
            format!(
                "Hook format tables are unavailable ({}): {}",
                err.code, err.message
            ),
            Some("Reinstall Guardrails from a verified package.".to_owned()),
        )
    } else if total == 0 {
        (
            DoctorSectionState::Pass,
            CODE_DOC_HOOKS_NO_AGENTS,
            "No local AI coding agents detected in standard paths.".to_owned(),
            None,
        )
    } else if unprotected > 0 {
        let first_agent = unprotected_ids
            .first()
            .map_or("claude-code", String::as_str);
        (
            DoctorSectionState::Fail,
            CODE_DOC_HOOKS_UNPROTECTED,
            format!(
                "{unprotected} of {total} discovered agent(s) lack protection hooks ({}).",
                unprotected_ids.join(", ")
            ),
            Some(format!(
                "Run `grdr hook install --agent {first_agent} --apply` to install protection hooks."
            )),
        )
    } else if !no_format_ids.is_empty() {
        (
            DoctorSectionState::Advisory,
            CODE_DOC_HOOKS_NO_FORMAT,
            format!(
                "{} discovered agent(s) cannot be protected by hooks because Guardrails has no hook format for them ({}).",
                no_format_ids.len(),
                no_format_ids.join(", ")
            ),
            Some(
                "Run these agents through `grdr run --contain` to bring them under protection."
                    .to_owned(),
            ),
        )
    } else {
        (
            DoctorSectionState::Pass,
            CODE_DOC_HOOKS_HEALTHY,
            format!("All {total} discovered coding agent(s) have protection hooks installed."),
            None,
        )
    };

    DoctorSectionReport {
        id: "hooks".to_owned(),
        title: "Agent Hook Health".to_owned(),
        state,
        severity: state.severity(),
        requirement: AssuranceRequirement::RequiredWhenConfigured,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Hooks {
            discovered_agents: total,
            protected_agents: protected_count,
            unprotected_agents: unprotected,
            agents: entries,
        },
    }
}

fn profile_word(profile: InstallProfile) -> &'static str {
    match profile {
        InstallProfile::Protected => "Protected",
        InstallProfile::User => "User",
    }
}

fn service_start_fix(manager: ServiceManagerKind, service_name: &str) -> String {
    match manager {
        ServiceManagerKind::WindowsScm => {
            format!("Start the service as administrator: `Start-Service {service_name}`.")
        }
        ServiceManagerKind::WindowsScheduledTask => {
            format!("Start the user task or run `grdr-daemon --profile user` ({service_name}).")
        }
        ServiceManagerKind::SystemdSystem => {
            format!("Start the unit: `sudo systemctl start {service_name}`.")
        }
        ServiceManagerKind::SystemdUser => {
            format!("Start the user unit: `systemctl --user start {service_name}`.")
        }
        ServiceManagerKind::LaunchdDaemon => {
            format!("Start the LaunchDaemon: `sudo launchctl kickstart -k system/{service_name}`.")
        }
        ServiceManagerKind::LaunchdAgent => {
            format!("Start the LaunchAgent: `launchctl start {service_name}`.")
        }
    }
}

fn probe_daemon_ipc(profile: InstallProfile, endpoint_override: Option<&str>) -> DaemonProbeResult {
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
            let daemon_version = details
                .get("daemon_version")
                .or_else(|| details.get("version"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let sensor_gaps = extract_sensor_gaps(&details);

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
            }
        }
        Ok(resp) => DaemonProbeResult::Refused {
            error_code: resp.error_code,
            detail: resp.message,
        },
        Err(IpcCallError::Unreachable(detail)) => DaemonProbeResult::Unreachable { detail },
        Err(
            IpcCallError::InvalidUsage(detail)
            | IpcCallError::Refused(detail)
            | IpcCallError::FailClosed(detail),
        ) => DaemonProbeResult::VerificationFailed { detail },
    }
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

const BASELINE_TIER1_SENSOR_CODES: &[&str] = &[
    "ring_buffer_not_attached",
    "procfs_poll_only",
    "endpoint_security_not_attached",
    "etw_session_degraded",
];

fn is_baseline_tier1_code(code: &str) -> bool {
    BASELINE_TIER1_SENSOR_CODES.contains(&code)
}

fn is_baseline_tier1_reason(degraded_reason: &str) -> bool {
    let trimmed = degraded_reason.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some(rest) = trimmed
        .strip_prefix("sensor-reduced:")
        .or_else(|| trimmed.strip_prefix("sensor-unavailable:"))
    else {
        return false;
    };
    let mut parts = rest.split(':');
    let Some(source) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    parts.next().is_none() && !source.is_empty() && is_baseline_tier1_code(code)
}

fn is_baseline_tier1_gap(gap: &str) -> bool {
    let mut parts = gap.split(':');
    let Some(source) = parts.next() else {
        return false;
    };
    let Some(state) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && !source.is_empty()
        && matches!(state, "reduced" | "unavailable")
        && is_baseline_tier1_code(code)
}

fn is_baseline_tier1_sensor_only(degraded_reason: &str, sensor_gaps: &[String]) -> bool {
    is_baseline_tier1_reason(degraded_reason)
        && sensor_gaps.iter().all(|gap| is_baseline_tier1_gap(gap))
}

fn extract_sensor_gaps(details: &serde_json::Value) -> Vec<String> {
    let Some(sensors) = details.get("sensors").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut gaps = Vec::new();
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
    gaps
}
