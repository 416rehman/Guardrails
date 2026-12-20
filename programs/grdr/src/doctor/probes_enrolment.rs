// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Enrolment and server TLS reachability probes for `grdr doctor`.

use grdr_model::enrolment::DeviceLifecycleState;

use crate::doctor::codes::{
    CODE_DOC_ENROL_CHECKIN_DEGRADED, CODE_DOC_ENROL_CONNECTED, CODE_DOC_ENROL_ISOLATED_BLOCKED,
    CODE_DOC_ENROL_STANDALONE, CODE_DOC_ENROL_STATE_INVALID, CODE_DOC_ENROL_UNREACHABLE,
};
use crate::doctor::model::{
    AssuranceRequirement, DaemonProbeResult, DoctorProbeContext, DoctorSectionDetails,
    DoctorSectionReport, DoctorSectionState, EnrolmentLoadResult, ServerTlsProbePort,
    ServerTlsProbeResult, SubsystemRunState, UplinkHealthKind,
};
use crate::doctor::probes_env::sanitize_origin_url;
use crate::egress::{NetworkMode, check_destination_allowed, parse_endpoint_host_port};
use crate::enrol_credential::trust_of;
use crate::enrol_install_status::InstallApplyRecord;
use crate::enrol_tls::{OriginTrust, https_origin};
use crate::server_preflight::{env_ssl_cert_file, probe_https_endpoint_tls};

pub struct SystemServerTlsProbe;

impl ServerTlsProbePort for SystemServerTlsProbe {
    fn probe_server_tls(&self, host: &str, port: u16) -> Result<(), String> {
        let ssl_cert = env_ssl_cert_file();
        probe_https_endpoint_tls(host, port, &[], ssl_cert.as_deref())
    }
}

pub fn probe_enrolment(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let report = probe_enrolment_state(ctx);
    match (ctx.install_apply, ctx.enrolment_result) {
        (
            Some(InstallApplyRecord::Failed { code, reason, .. }),
            EnrolmentLoadResult::Loaded(DeviceLifecycleState::Standalone { .. }),
        ) => DoctorSectionReport {
            state: DoctorSectionState::Fail,
            severity: DoctorSectionState::Fail.severity(),
            reason_code: code.clone(),
            summary: format!(
                "The install settings file could not be applied, so this machine stays standalone: {reason}"
            ),
            fix: Some(
                "Correct the install settings file and run `grdr install apply`, or enrol with `grdr join`."
                    .to_owned(),
            ),
            ..report
        },
        _ => report,
    }
}

fn probe_enrolment_state(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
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

pub(super) fn daemon_uplink_health(daemon: &DaemonProbeResult) -> UplinkHealthKind {
    match daemon {
        DaemonProbeResult::Reachable { uplink_health, .. } => *uplink_health,
        _ => UplinkHealthKind::Unknown,
    }
}

pub(super) fn probe_enrolled_server_tls(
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
