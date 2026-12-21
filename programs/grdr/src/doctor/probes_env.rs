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
    CODE_DOC_ENROL_UNREACHABLE, CODE_DOC_NET_EGRESS_VIOLATION, CODE_DOC_NET_OK,
    CODE_DOC_NET_PROXY_ADVISORY, CODE_DOC_PROCESSES_OK, CODE_DOC_PROCESSES_UNAVAILABLE,
    CODE_DOC_TELEMETRY_EXPOSED, CODE_DOC_TELEMETRY_OK, CODE_DOC_UPDATES_ADVISORY,
    CODE_DOC_UPDATES_OK,
};
use crate::doctor::model::{
    AgentProcessGroup, AssuranceRequirement, DoctorProbeContext, DoctorSectionDetails,
    DoctorSectionReport, DoctorSectionState, EnrolmentLoadResult, NetworkEnvSnapshot,
    ProcessObservationDetails, ProxyEnvIndicator, ServerTlsProbeResult,
};
use crate::doctor::probes_enrolment::{daemon_uplink_health, probe_enrolled_server_tls};
use crate::egress::{EgressComponent, EgressEvalOptions, evaluate_egress};
use crate::enrol_credential::trust_of;
use crate::version::{ComponentInstallState, UpdateAuthorityKind};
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
            Some(format!(
                "Reinstall {} from a signed release package to restore binary trust.",
                crate::brand::brand_short_name()
            )),
        )
    } else if report.update_authority != UpdateAuthorityKind::Managed
        && !report.project_root_present
    {
        let state = match ctx.requested_profile {
            InstallProfile::Protected => DoctorSectionState::Fail,
            InstallProfile::User => DoctorSectionState::Advisory,
        };
        let reason = report
            .missing_project_root_reason
            .as_deref()
            .unwrap_or("pinned release project root `project-root.json` not found");
        (
            state,
            CODE_DOC_UPDATES_ADVISORY,
            format!(
                "Pinned release TUF project root missing ({reason}); update authority: {}, CLI {}.",
                report.update_authority.as_str(),
                report.cli_version
            ),
            Some(format!(
                "Install signed `project-root.json` into the {} data or system config directory so update verification can anchor trust.",
                crate::brand::brand_short_name()
            )),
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
            Some(format!(
                "Repair or reinstall the {} package so all core binaries live alongside `grdr`.",
                crate::brand::brand_short_name()
            )),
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
        endpoints: grdr_wire::install_settings::InstallEndpoints::default(),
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
