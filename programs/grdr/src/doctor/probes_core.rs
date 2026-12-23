// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Core local endpoint section evaluators: OS service, peer-verified daemon IPC,
//! install profile & tamper grade, and per-agent hook health.

use grdr_agents::{AgentCatalogue, HookDialectTable, HookFormatState, HookHealthState};
use grdr_model::InstallProfile;
use grdr_ui_model::detect_locale;
use grdr_wire::install_descriptor::InstallMethod;

use crate::doctor::codes::{
    CODE_DOC_DAEMON_DEGRADED, CODE_DOC_DAEMON_HOST_REFUSED, CODE_DOC_DAEMON_REACHABLE,
    CODE_DOC_DAEMON_UNREACHABLE, CODE_DOC_DAEMON_VERIFY_FAILED, CODE_DOC_HOOKS_FORMATS_UNAVAILABLE,
    CODE_DOC_HOOKS_HEALTHY, CODE_DOC_HOOKS_NO_AGENTS, CODE_DOC_HOOKS_NO_FORMAT,
    CODE_DOC_HOOKS_UNPROTECTED, CODE_DOC_PROFILE_MISMATCH, CODE_DOC_PROFILE_VERIFIED,
    CODE_DOC_SERVICE_NOT_INSTALLED, CODE_DOC_SERVICE_RUNNING, CODE_DOC_SERVICE_STOPPED,
    CODE_DOC_SERVICE_UNAVAILABLE,
};
use crate::doctor::model::{
    AgentHookHealthEntry, AssuranceRequirement, DaemonProbeResult, DoctorProbeContext,
    DoctorSectionDetails, DoctorSectionReport, DoctorSectionState, ServiceManagerKind,
    ServiceProbeResult, SubsystemRunState, tamper_grade_for_profile, tamper_grade_label,
};

use crate::sensor_coverage::SensorGap;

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
            let packaged = ctx.install.install_method == InstallMethod::Msix;
            let (state, fix_line) = if packaged && ctx.requested_profile == InstallProfile::User {
                (
                    if daemon_up {
                        DoctorSectionState::Advisory
                    } else {
                        DoctorSectionState::Fail
                    },
                    format!(
                        "Turn on the {} startup task in Windows Settings > Apps > Startup, then sign out and in.",
                        crate::brand::brand_short_name()
                    ),
                )
            } else if ctx.requested_profile == InstallProfile::User && daemon_up {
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
                let locale = detect_locale();
                if *engine == SubsystemRunState::Running
                    && is_baseline_tier1_sensor_only(degraded_reason, sensor_gaps)
                {
                    let detail = if !sensor_gaps.is_empty() {
                        sensor_gaps
                            .iter()
                            .map(|gap| gap.summary(locale))
                            .collect::<Vec<_>>()
                            .join("; ")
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
                    let mut fix = vec![
                        "Run `grdr status` and inspect daemon logs to resolve the degraded subsystem."
                            .to_owned(),
                    ];
                    for gap in sensor_gaps {
                        problems.push(gap.summary(locale));
                        fix.push(gap.fix(locale));
                    }
                    (
                        DoctorSectionState::Fail,
                        CODE_DOC_DAEMON_DEGRADED,
                        format!(
                            "Daemon (pid {pid}) is reachable over {profile_label} IPC but degraded: {}.",
                            problems.join("; ")
                        ),
                        Some(fix.join(" ")),
                    )
                }
            } else {
                (
                    DoctorSectionState::Pass,
                    CODE_DOC_DAEMON_REACHABLE,
                    format!(
                        "Daemon (pid {pid}) is reachable over peer-verified {profile_label} decide and local IPC (engine: {:?}, uplink: {:?}, updater: {:?}).",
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
        DaemonProbeResult::HostRefused { error_code, detail } => (
            DoctorSectionState::Fail,
            CODE_DOC_DAEMON_HOST_REFUSED,
            format!("The daemon declined to start on this host ({error_code}): {detail}"),
            Some(format!(
                "Run {} on a single-session Windows host; enforcement stays off on multi-session hosts.",
                crate::brand::brand_short_name()
            )),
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
        .and_then(|catalogue| HookDialectTable::embedded().map(|_| catalogue));
    let mut entries = Vec::with_capacity(ctx.discovery.agents.len());
    let mut protected_count = 0usize;
    let mut unprotected_ids = Vec::new();
    let mut no_format_ids = Vec::new();

    for agent in &ctx.discovery.agents {
        let hook_format = tables
            .as_ref()
            .ok()
            .and_then(|catalogue| catalogue.resolve(&agent.kind).map(HookFormatState::of));
        let answerable = !matches!(
            hook_format,
            Some(HookFormatState::NoHookFormat | HookFormatState::NoNativeHook)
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
            Some(format!(
                "Reinstall {} from a verified package.",
                crate::brand::brand_short_name()
            )),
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
                "{} discovered agent(s) cannot be protected by hooks because {} has no hook format for them ({}).",
                no_format_ids.len(),
                crate::brand::brand_short_name(),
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

/// The health code prefix of a reason that came from a sensor report.
const SENSOR_REASON_PREFIX: &str = "sensor-";

/// Whether the daemon's degradation is nothing but baseline sensor gaps. The daemon marks each
/// gap `baseline` in its status; a reason that did not come from a sensor is always a fault.
fn is_baseline_tier1_sensor_only(degraded_reason: &str, sensor_gaps: &[SensorGap]) -> bool {
    let reason = degraded_reason.trim();
    let from_sensors =
        reason.is_empty() || (reason.starts_with(SENSOR_REASON_PREFIX) && !sensor_gaps.is_empty());
    from_sensors && sensor_gaps.iter().all(|gap| gap.baseline)
}
