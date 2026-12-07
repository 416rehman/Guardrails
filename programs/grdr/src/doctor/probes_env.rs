// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Environment and fleet probes: enrolment & server TLS reachability, update authority
//! & versions, network mode & proxy/CA diagnostics, Windows telemetry, and grouped processes.

use grdr_agents::{
    WindowsDiscoveryTracker, WindowsOptionalTelemetryState, evaluate_windows_telemetry,
};
use grdr_model::InstallProfile;

use crate::doctor::codes::{
    CODE_DOC_ENROL_CHECKIN_DEGRADED, CODE_DOC_ENROL_CONNECTED, CODE_DOC_ENROL_ISOLATED_BLOCKED,
    CODE_DOC_ENROL_STANDALONE, CODE_DOC_ENROL_STATE_INVALID, CODE_DOC_ENROL_UNREACHABLE,
    CODE_DOC_NET_EGRESS_VIOLATION, CODE_DOC_NET_OK, CODE_DOC_NET_PROXY_ADVISORY,
    CODE_DOC_PROCESSES_OK, CODE_DOC_PROCESSES_UNAVAILABLE, CODE_DOC_TELEMETRY_EXPOSED,
    CODE_DOC_TELEMETRY_OK, CODE_DOC_UPDATES_ADVISORY, CODE_DOC_UPDATES_OK,
};
use crate::doctor::model::{
    AgentProcessGroup, AssuranceRequirement, DaemonProbeResult, DoctorProbeContext,
    DoctorSectionDetails, DoctorSectionReport, DoctorSectionState, EnrolmentLoadResult,
    NetworkEnvSnapshot, ProcessObservationDetails, ProxyEnvIndicator, ServerTlsProbePort,
    ServerTlsProbeResult, SubsystemRunState, UplinkHealthKind,
};
use crate::egress::{
    EgressComponent, EgressEvalOptions, NetworkMode, check_destination_allowed, evaluate_egress,
    parse_endpoint_host_port,
};
use crate::enrol_credential::trust_of;
use crate::enrol_tls::{OriginTrust, https_origin};
use crate::server_preflight::{env_ssl_cert_file, probe_https_endpoint_tls};
use crate::version::ComponentInstallState;
use grdr_model::enrolment::DeviceLifecycleState;

const PROXY_ENV_KEYS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

const CUSTOM_CA_ENV_KEYS: &[&str] = &["SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"];

pub struct SystemServerTlsProbe;

impl ServerTlsProbePort for SystemServerTlsProbe {
    fn probe_server_tls(&self, host: &str, port: u16) -> Result<(), String> {
        let ssl_cert = env_ssl_cert_file();
        probe_https_endpoint_tls(host, port, &[], ssl_cert.as_deref())
    }
}

impl NetworkEnvSnapshot {
    #[must_use]
    pub fn from_system() -> Self {
        let mut proxy_vars = Vec::new();
        for &key in PROXY_ENV_KEYS {
            if let Ok(val) = std::env::var(key)
                && !val.trim().is_empty()
            {
                proxy_vars.push((key.to_owned(), val));
            }
        }
        let mut ca_vars = Vec::new();
        for &key in CUSTOM_CA_ENV_KEYS {
            if let Ok(val) = std::env::var(key)
                && !val.trim().is_empty()
            {
                ca_vars.push(key.to_owned());
            }
        }
        Self {
            proxy_vars,
            ca_vars,
        }
    }
}

pub fn probe_enrolment(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let uplink_health = daemon_uplink_health(ctx.daemon_result);
    match ctx.enrolment_result {
        EnrolmentLoadResult::Invalid { detail } => DoctorSectionReport {
            id: "enrolment".to_owned(),
            title: "Enrolment & Server Reachability".to_owned(),
            state: DoctorSectionState::Fail,
            severity: DoctorSectionState::Fail.severity(),
            requirement: AssuranceRequirement::RequiredWhenConfigured,
            reason_code: CODE_DOC_ENROL_STATE_INVALID.to_owned(),
            summary: format!("Enrolment state is invalid or unreadable: {detail}"),
            fix: Some(
                "Repair or remove the corrupt enrolment-state.json file and re-run `grdr join`."
                    .to_owned(),
            ),
            details: DoctorSectionDetails::Enrolment {
                enrolled: false,
                server_origin: None,
                org_id: None,
                joined_at: None,
                uplink_health,
                tls_probe: ServerTlsProbeResult::NotApplicable,
            },
        },
        EnrolmentLoadResult::Loaded(DeviceLifecycleState::Standalone { local_org_id, .. }) => {
            DoctorSectionReport {
                id: "enrolment".to_owned(),
                title: "Enrolment & Server Reachability".to_owned(),
                state: DoctorSectionState::Pass,
                severity: DoctorSectionState::Pass.severity(),
                requirement: AssuranceRequirement::RequiredWhenConfigured,
                reason_code: CODE_DOC_ENROL_STANDALONE.to_owned(),
                summary: format!(
                    "Standalone mode (local org `{local_org_id}`); no server enrolment configured."
                ),
                fix: None,
                details: DoctorSectionDetails::Enrolment {
                    enrolled: false,
                    server_origin: None,
                    org_id: Some(local_org_id.clone()),
                    joined_at: None,
                    uplink_health: UplinkHealthKind::Standalone,
                    tls_probe: ServerTlsProbeResult::NotApplicable,
                },
            }
        }
        EnrolmentLoadResult::Loaded(DeviceLifecycleState::Enrolling {
            server_url,
            deadline,
            fleet_trust,
            ..
        }) => {
            let safe_origin = sanitize_origin_url(server_url);
            let origin_trust = trust_of(
                fleet_trust.server_tls_anchors.as_deref(),
                &fleet_trust.spki_pins,
            );
            let tls_probe = probe_enrolled_server_tls(
                server_url,
                origin_trust,
                ctx.network_mode,
                ctx.allow_patterns,
                ctx.tls_probe,
            );
            let (state, reason_code, summary, fix) = match &tls_probe {
                ServerTlsProbeResult::BlockedByIsolatedMode { host, reason } => (
                    DoctorSectionState::Fail,
                    CODE_DOC_ENROL_ISOLATED_BLOCKED,
                    format!(
                        "Enrolment to `{safe_origin}` is in progress, but server `{host}` is blocked by isolated network.allow ({reason})."
                    ),
                    Some(format!(
                        "Add `{host}` or its CIDR to network.allow before running in isolated mode."
                    )),
                ),
                ServerTlsProbeResult::Unreachable { host, port, detail } => (
                    DoctorSectionState::Fail,
                    CODE_DOC_ENROL_UNREACHABLE,
                    format!(
                        "Enrolment to `{safe_origin}` is in progress, and server `{host}:{port}` failed TLS reachability ({detail})."
                    ),
                    Some(format!(
                        "Verify firewall egress, DNS, and TLS trust anchors for `{safe_origin}`."
                    )),
                ),
                ServerTlsProbeResult::NotApplicable => (
                    DoctorSectionState::Fail,
                    CODE_DOC_ENROL_UNREACHABLE,
                    format!("Enrolling server origin `{safe_origin}` could not be validated."),
                    Some(
                        "Re-enrol with a valid https:// server origin via `grdr join`.".to_owned(),
                    ),
                ),
                ServerTlsProbeResult::Reachable { host, port } => (
                    DoctorSectionState::Advisory,
                    CODE_DOC_ENROL_CHECKIN_DEGRADED,
                    format!(
                        "Enrolment to `{safe_origin}` is in progress (server `{host}:{port}` reachable over TLS; deadline {deadline})."
                    ),
                    Some(
                        "Wait for server admission or run `grdr status` to check enrolment progress."
                            .to_owned(),
                    ),
                ),
            };
            DoctorSectionReport {
                id: "enrolment".to_owned(),
                title: "Enrolment & Server Reachability".to_owned(),
                state,
                severity: state.severity(),
                requirement: AssuranceRequirement::RequiredWhenConfigured,
                reason_code: reason_code.to_owned(),
                summary,
                fix,
                details: DoctorSectionDetails::Enrolment {
                    enrolled: false,
                    server_origin: Some(safe_origin),
                    org_id: None,
                    joined_at: None,
                    uplink_health,
                    tls_probe,
                },
            }
        }
        EnrolmentLoadResult::Loaded(DeviceLifecycleState::Enrolled {
            server_url,
            server_org_id,
            joined_at,
            fleet_trust,
            ..
        }) => {
            let safe_origin = sanitize_origin_url(server_url);
            let origin_trust = trust_of(
                fleet_trust.server_tls_anchors.as_deref(),
                &fleet_trust.spki_pins,
            );
            let tls_probe = probe_enrolled_server_tls(
                server_url,
                origin_trust,
                ctx.network_mode,
                ctx.allow_patterns,
                ctx.tls_probe,
            );
            let uplink_stopped = matches!(
                ctx.daemon_result,
                DaemonProbeResult::Reachable {
                    uplink: SubsystemRunState::Stopped,
                    ..
                }
            );
            let (state, reason_code, summary, fix) = match &tls_probe {
                ServerTlsProbeResult::BlockedByIsolatedMode { host, reason } => (
                    DoctorSectionState::Fail,
                    CODE_DOC_ENROL_ISOLATED_BLOCKED,
                    format!(
                        "Enrolled in org `{server_org_id}`, but server `{host}` is blocked by isolated network.allow ({reason})."
                    ),
                    Some(format!(
                        "Add `{host}` or its CIDR to network.allow before running in isolated mode."
                    )),
                ),
                ServerTlsProbeResult::Unreachable { host, port, detail } => (
                    DoctorSectionState::Fail,
                    CODE_DOC_ENROL_UNREACHABLE,
                    format!(
                        "Enrolled in org `{server_org_id}`, but server `{host}:{port}` failed TLS reachability ({detail})."
                    ),
                    Some(format!(
                        "Verify firewall egress, DNS, and TLS trust anchors for `{safe_origin}`."
                    )),
                ),
                ServerTlsProbeResult::Reachable { host, port } => {
                    if uplink_stopped
                        || matches!(
                            uplink_health,
                            UplinkHealthKind::Disconnected | UplinkHealthKind::Degraded
                        )
                    {
                        (
                            DoctorSectionState::Fail,
                            CODE_DOC_ENROL_CHECKIN_DEGRADED,
                            format!(
                                "Server `{host}:{port}` is reachable over TLS, but daemon uplink check-in is {:?}.",
                                uplink_health
                            ),
                            Some(
                                "Inspect `grdr-uplink` health and confirm device credentials are active."
                                    .to_owned(),
                            ),
                        )
                    } else {
                        (
                            DoctorSectionState::Pass,
                            CODE_DOC_ENROL_CONNECTED,
                            format!(
                                "Enrolled in org `{server_org_id}`; server `{host}:{port}` verified over TLS (joined {joined_at})."
                            ),
                            None,
                        )
                    }
                }
                ServerTlsProbeResult::NotApplicable => (
                    DoctorSectionState::Fail,
                    CODE_DOC_ENROL_UNREACHABLE,
                    format!("Enrolled server origin `{safe_origin}` could not be validated."),
                    Some(
                        "Re-enrol with a valid https:// server origin via `grdr join`.".to_owned(),
                    ),
                ),
            };
            DoctorSectionReport {
                id: "enrolment".to_owned(),
                title: "Enrolment & Server Reachability".to_owned(),
                state,
                severity: state.severity(),
                requirement: AssuranceRequirement::RequiredWhenConfigured,
                reason_code: reason_code.to_owned(),
                summary,
                fix,
                details: DoctorSectionDetails::Enrolment {
                    enrolled: true,
                    server_origin: Some(safe_origin),
                    org_id: Some(server_org_id.clone()),
                    joined_at: Some(*joined_at),
                    uplink_health,
                    tls_probe,
                },
            }
        }
    }
}

pub fn probe_updates(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let report = ctx.version_report;
    let untrusted: Vec<&str> = report
        .components
        .iter()
        .filter(|c| c.install_state == ComponentInstallState::Untrusted)
        .map(|c| c.name.as_str())
        .collect();
    let missing_core: Vec<&str> = report
        .components
        .iter()
        .filter(|c| c.core && c.install_state == ComponentInstallState::NotInstalled)
        .map(|c| c.name.as_str())
        .collect();
    let installed_count = report
        .components
        .iter()
        .filter(|c| c.install_state == ComponentInstallState::Installed)
        .count();

    let (state, reason_code, summary, fix) = if !untrusted.is_empty() {
        (
            DoctorSectionState::Fail,
            CODE_DOC_UPDATES_ADVISORY,
            format!(
                "Untrusted component binary detected ({}); update authority: {}, CLI {}.",
                untrusted.join(", "),
                report.update_authority.as_str(),
                report.cli_version
            ),
            Some(
                "Reinstall Guardrails from a signed release package to restore binary trust."
                    .to_owned(),
            ),
        )
    } else if ctx.requested_profile == InstallProfile::Protected && !missing_core.is_empty() {
        (
            DoctorSectionState::Advisory,
            CODE_DOC_UPDATES_ADVISORY,
            format!(
                "Update authority: {}, CLI {} ({installed_count} component(s) installed; missing core sibling binaries: {}).",
                report.update_authority.as_str(),
                report.cli_version,
                missing_core.join(", ")
            ),
            Some("Repair or reinstall the Guardrails package so all core binaries live alongside `grdr`.".to_owned()),
        )
    } else {
        (
            DoctorSectionState::Pass,
            CODE_DOC_UPDATES_OK,
            format!(
                "Update authority: {}, CLI {} ({installed_count} of {} component(s) installed).",
                report.update_authority.as_str(),
                report.cli_version,
                report.components.len()
            ),
            None,
        )
    };

    let requirement = match ctx.requested_profile {
        InstallProfile::Protected => AssuranceRequirement::RequiredWhenConfigured,
        InstallProfile::User => AssuranceRequirement::AdvisoryOnly,
    };

    DoctorSectionReport {
        id: "updates".to_owned(),
        title: "Update Authority & Versions".to_owned(),
        state,
        severity: state.severity(),
        requirement,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Updates {
            update_authority: report.update_authority,
            cli_version: report.cli_version.clone(),
            bundle_version: report.bundle_version.clone(),
            active_slot: report.active_slot.clone(),
            security_floor: report.security_floor,
            pack_channels: report.pack_channels.clone(),
            components: report.components.clone(),
        },
    }
}

pub fn probe_net(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let enrolled_server = match ctx.enrolment_result {
        EnrolmentLoadResult::Loaded(
            DeviceLifecycleState::Enrolled {
                server_url,
                fleet_trust,
                ..
            }
            | DeviceLifecycleState::Enrolling {
                server_url,
                fleet_trust,
                ..
            },
        ) => Some((
            server_url.clone(),
            trust_of(
                fleet_trust.server_tls_anchors.as_deref(),
                &fleet_trust.spki_pins,
            ),
        )),
        _ => None,
    };
    let egress_eval = evaluate_egress(&EgressEvalOptions {
        component: EgressComponent::Endpoint,
        network_mode: ctx.network_mode,
        state_dir: None,
        allow_patterns: ctx.allow_patterns.to_vec(),
        mirrors: Vec::new(),
        update_sources: Vec::new(),
        server_origin: enrolled_server.as_ref().map(|(url, _)| url.clone()),
        export_sinks: Vec::new(),
        updates_enabled: ctx.install_config.updates_enabled.unwrap_or(true),
    });

    let proxy_indicators: Vec<ProxyEnvIndicator> = ctx
        .network_env
        .proxy_vars
        .iter()
        .map(|(var, val)| ProxyEnvIndicator {
            variable: var.clone(),
            sanitized_value: sanitize_proxy_env_value(var, val),
        })
        .collect();
    let custom_ca_indicators = ctx.network_env.ca_vars.clone();
    let uplink_health = daemon_uplink_health(ctx.daemon_result);

    let server_tls = match enrolled_server.as_ref() {
        Some((url, origin_trust)) => probe_enrolled_server_tls(
            url,
            *origin_trust,
            ctx.network_mode,
            ctx.allow_patterns,
            ctx.tls_probe,
        ),
        None => ServerTlsProbeResult::NotApplicable,
    };

    let (destinations, egress_err) = match egress_eval {
        Ok(rep) => (rep.destinations, None),
        Err(err) => (Vec::new(), Some(err.to_string())),
    };

    let (state, reason_code, summary, fix) = if let Some(err_msg) = egress_err {
        (
            DoctorSectionState::Fail,
            CODE_DOC_NET_EGRESS_VIOLATION,
            format!("Network egress policy conflict: {err_msg}"),
            Some(
                "Add the required host or CIDR to network.allow or run `grdr egress --json` to inspect effective destinations."
                    .to_owned(),
            ),
        )
    } else if let ServerTlsProbeResult::BlockedByIsolatedMode { host, reason } = &server_tls {
        (
            DoctorSectionState::Fail,
            CODE_DOC_NET_EGRESS_VIOLATION,
            format!("Enrolled server `{host}` is blocked by isolated network mode ({reason})."),
            Some(format!(
                "Add `{host}` to network.allow or switch to standard mode."
            )),
        )
    } else if let ServerTlsProbeResult::Unreachable { host, port, detail } = &server_tls {
        (
            DoctorSectionState::Fail,
            CODE_DOC_ENROL_UNREACHABLE,
            format!("Enrolled server `{host}:{port}` is unreachable over TLS ({detail})."),
            Some(
                "Verify outbound proxy chaining, firewall rules, and custom CA trust anchors."
                    .to_owned(),
            ),
        )
    } else if !proxy_indicators.is_empty() || !custom_ca_indicators.is_empty() {
        (
            DoctorSectionState::Advisory,
            CODE_DOC_NET_PROXY_ADVISORY,
            format!(
                "Network mode is {:?} ({} egress destination(s)); detected {} proxy env var(s) and {} custom CA env var(s).",
                ctx.network_mode,
                destinations.len(),
                proxy_indicators.len(),
                custom_ca_indicators.len()
            ),
            Some(
                "Verify TLS inspection and proxy chaining match your organisation's `tls.trust.anchors` configuration."
                    .to_owned(),
            ),
        )
    } else {
        (
            DoctorSectionState::Pass,
            CODE_DOC_NET_OK,
            format!(
                "Network mode is {:?} with {} configured outbound destination(s) and direct egress.",
                ctx.network_mode,
                destinations.len()
            ),
            None,
        )
    };

    DoctorSectionReport {
        id: "net".to_owned(),
        title: "Network Mode & Egress".to_owned(),
        state,
        severity: state.severity(),
        requirement: AssuranceRequirement::RequiredWhenConfigured,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Net {
            network_mode: ctx.network_mode,
            allow_patterns: ctx.allow_patterns.to_vec(),
            destinations,
            proxy_indicators,
            custom_ca_indicators,
            uplink_health,
            server_tls,
        },
    }
}

pub fn probe_telemetry(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let advisory = evaluate_windows_telemetry(ctx.telemetry_reader);
    let (state, reason_code, fix) = match advisory.state {
        WindowsOptionalTelemetryState::NotApplicable => (
            DoctorSectionState::NotApplicable,
            CODE_DOC_TELEMETRY_OK,
            None,
        ),
        WindowsOptionalTelemetryState::Disabled => {
            (DoctorSectionState::Pass, CODE_DOC_TELEMETRY_OK, None)
        }
        WindowsOptionalTelemetryState::EnabledExposure { .. }
        | WindowsOptionalTelemetryState::Unknown => (
            DoctorSectionState::Advisory,
            CODE_DOC_TELEMETRY_EXPOSED,
            Some(advisory.guidance.clone()),
        ),
    };

    DoctorSectionReport {
        id: "telemetry".to_owned(),
        title: "Platform Telemetry Exposure".to_owned(),
        state,
        severity: state.severity(),
        requirement: AssuranceRequirement::AdvisoryOnly,
        reason_code: reason_code.to_owned(),
        summary: advisory.summary.clone(),
        fix,
        details: DoctorSectionDetails::WindowsTelemetry(Box::new(advisory)),
    }
}

pub fn probe_processes(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    if !ctx.telemetry_reader.is_windows_host() {
        return DoctorSectionReport {
            id: "processes".to_owned(),
            title: "Active Coding-Agent Processes".to_owned(),
            state: DoctorSectionState::NotApplicable,
            severity: DoctorSectionState::NotApplicable.severity(),
            requirement: AssuranceRequirement::AdvisoryOnly,
            reason_code: CODE_DOC_PROCESSES_OK.to_owned(),
            summary: "Windows/WSL process observation is not applicable on this OS.".to_owned(),
            fix: None,
            details: DoctorSectionDetails::Processes(ProcessObservationDetails::NotApplicable),
        };
    }

    let mut tracker = WindowsDiscoveryTracker::new(ctx.process_source);
    match tracker.poll_delta(ctx.now) {
        Ok(_) => {
            let active_agents = tracker.active_agents();
            let wsl_bridge_count = tracker.active_wsl_bridges().len();
            let total_agent_processes = active_agents.len();

            let mut groups: Vec<AgentProcessGroup> = Vec::new();
            for agent in active_agents {
                if let Some(group) = groups.iter_mut().find(|g| {
                    g.agent_kind == agent.agent_kind
                        && g.agent_name == agent.agent_name
                        && g.surface == agent.surface
                }) {
                    group.process_count = group.process_count.saturating_add(1);
                } else {
                    groups.push(AgentProcessGroup {
                        agent_kind: agent.agent_kind.clone(),
                        agent_name: agent.agent_name.clone(),
                        surface: agent.surface.clone(),
                        process_count: 1,
                    });
                }
            }
            groups.sort_by(|a, b| {
                b.process_count
                    .cmp(&a.process_count)
                    .then_with(|| a.agent_kind.cmp(&b.agent_kind))
            });

            let summary = if total_agent_processes == 0 {
                format!(
                    "No active coding-agent processes observed ({wsl_bridge_count} WSL bridge(s))."
                )
            } else {
                let preview: Vec<String> = groups
                    .iter()
                    .map(|g| format!("{} ({})", g.agent_name, g.process_count))
                    .collect();
                format!(
                    "{total_agent_processes} active coding-agent process(es) across {} group(s): {} ({wsl_bridge_count} WSL bridge(s)).",
                    groups.len(),
                    preview.join(", ")
                )
            };

            DoctorSectionReport {
                id: "processes".to_owned(),
                title: "Active Coding-Agent Processes".to_owned(),
                state: DoctorSectionState::Pass,
                severity: DoctorSectionState::Pass.severity(),
                requirement: AssuranceRequirement::AdvisoryOnly,
                reason_code: CODE_DOC_PROCESSES_OK.to_owned(),
                summary,
                fix: None,
                details: DoctorSectionDetails::Processes(ProcessObservationDetails::Observed {
                    total_agent_processes,
                    wsl_bridge_count,
                    groups,
                }),
            }
        }
        Err(err) => DoctorSectionReport {
            id: "processes".to_owned(),
            title: "Active Coding-Agent Processes".to_owned(),
            state: DoctorSectionState::Advisory,
            severity: DoctorSectionState::Advisory.severity(),
            requirement: AssuranceRequirement::AdvisoryOnly,
            reason_code: CODE_DOC_PROCESSES_UNAVAILABLE.to_owned(),
            summary: format!(
                "Process observation unavailable ({}): {}",
                err.code, err.message
            ),
            fix: Some(err.next_step),
            details: DoctorSectionDetails::Processes(ProcessObservationDetails::Unavailable {
                error_code: err.code,
                reason: err.message,
            }),
        },
    }
}

pub fn sanitize_origin_url(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(parsed) => match (parsed.host_str(), parsed.port()) {
            (Some(host), Some(port)) => format!("{}://{host}:{port}", parsed.scheme()),
            (Some(host), None) => format!("{}://{host}", parsed.scheme()),
            _ => "<redacted-url>".to_owned(),
        },
        Err(_) => "<invalid-url>".to_owned(),
    }
}

pub fn sanitize_proxy_env_value(var_name: &str, raw: &str) -> String {
    if var_name.eq_ignore_ascii_case("NO_PROXY") {
        let items: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(16)
            .map(grdr_strings::sanitize_untrusted_text)
            .collect();
        return items.join(", ");
    }
    sanitize_origin_url(raw)
}

fn daemon_uplink_health(daemon: &DaemonProbeResult) -> UplinkHealthKind {
    match daemon {
        DaemonProbeResult::Reachable { uplink_health, .. } => *uplink_health,
        _ => UplinkHealthKind::Unknown,
    }
}

fn probe_enrolled_server_tls(
    server_url: &str,
    origin_trust: OriginTrust,
    network_mode: NetworkMode,
    allow_patterns: &[String],
    tls_probe: &dyn ServerTlsProbePort,
) -> ServerTlsProbeResult {
    if let Err(err) = https_origin(server_url, origin_trust) {
        return ServerTlsProbeResult::Unreachable {
            host: sanitize_origin_url(server_url),
            port: 443,
            detail: err.to_string(),
        };
    }
    let (host, port) = match parse_endpoint_host_port(server_url) {
        Ok(hp) => hp,
        Err(err) => {
            return ServerTlsProbeResult::Unreachable {
                host: sanitize_origin_url(server_url),
                port: 443,
                detail: err.to_string(),
            };
        }
    };
    if let Err(err) =
        check_destination_allowed(network_mode, allow_patterns, &host, "uplink.server_origin")
    {
        return ServerTlsProbeResult::BlockedByIsolatedMode {
            host,
            reason: err.to_string(),
        };
    }
    match tls_probe.probe_server_tls(&host, port) {
        Ok(()) => ServerTlsProbeResult::Reachable { host, port },
        Err(detail) => ServerTlsProbeResult::Unreachable { host, port, detail },
    }
}
