// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Data model, probe traits, and versioned JSON contract types for `grdr doctor`.

use std::path::{Path, PathBuf};

use grdr_agents::{
    AgentExecutionSurface, DoctorSeverity, HookFormatState, HookHealthState, ProcessSnapshotSource,
    WindowsTelemetryAdvisory, WindowsTelemetryRegistryReader,
};
use grdr_model::{AssuranceLevel, DiscoveryReport, InstallProfile, TamperGrade};
use grdr_wire::install_descriptor::{DescriptorState, InstallMethod};
use jiff::Timestamp;
use serde::Serialize;

use crate::egress::{EgressDestination, NetworkMode};
use crate::enrol_install_status::InstallApplyRecord;
use crate::version::{
    ComponentVersionEntry, LocalInstallConfig, PackDigestSummary, UpdateAuthorityKind,
    VersionReport,
};
use grdr_model::enrolment::DeviceLifecycleState;

pub const DOCTOR_SCHEMA_VERSION: &str = "grdr.doctor.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorVerdict {
    Ready,
    Degraded,
    NotProtected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSectionState {
    Pass,
    Advisory,
    Fail,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceRequirement {
    Required,
    RequiredWhenConfigured,
    AdvisoryOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    dead_code,
    reason = "each OS constructs only its own service-manager variants"
)]
pub enum ServiceManagerKind {
    WindowsScm,
    WindowsScheduledTask,
    SystemdSystem,
    SystemdUser,
    LaunchdDaemon,
    LaunchdAgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubsystemRunState {
    Running,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UplinkHealthKind {
    Standalone,
    Connected,
    Degraded,
    Disconnected,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceProbeResult {
    Running {
        manager: ServiceManagerKind,
        service_name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
    Stopped {
        manager: ServiceManagerKind,
        service_name: String,
        detail: String,
    },
    NotInstalled {
        manager: ServiceManagerKind,
        service_name: String,
    },
    Unavailable {
        manager: ServiceManagerKind,
        service_name: String,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonProbeResult {
    Reachable {
        pid: u32,
        floor_digest: String,
        degraded_reason: String,
        engine: SubsystemRunState,
        uplink: SubsystemRunState,
        updater: SubsystemRunState,
        uplink_health: UplinkHealthKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        daemon_version: Option<String>,
        sensor_gaps: Vec<String>,
        /// Every gap in `sensor_gaps` is marked baseline in the daemon's status.
        sensor_gaps_all_baseline: bool,
    },
    Unreachable {
        detail: String,
    },
    VerificationFailed {
        detail: String,
    },
    Refused {
        error_code: String,
        detail: String,
    },
    /// The daemon declined to run on this host and left its reason in the state directory.
    HostRefused {
        error_code: String,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(
    clippy::large_enum_variant,
    reason = "built once per doctor run and matched by reference"
)]
pub enum EnrolmentLoadResult {
    Loaded(DeviceLifecycleState),
    Invalid { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerTlsProbeResult {
    NotApplicable,
    Reachable {
        host: String,
        port: u16,
    },
    BlockedByIsolatedMode {
        host: String,
        reason: String,
    },
    Unreachable {
        host: String,
        port: u16,
        detail: String,
    },
}

/// The A/B slot state of an install: none under `managed` authority, else the active slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstallSlotState {
    None,
    Active { slot: String },
}

/// What this machine says about how the programs were installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallFacts {
    pub install_method: InstallMethod,
    pub descriptor: DescriptorState,
    pub package_full_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentHookHealthEntry {
    pub agent_id: String,
    pub agent_name: String,
    pub hook_health: HookHealthState,
    pub assurance_level: AssuranceLevel,
    pub config_path: String,
    pub mcp_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_format: Option<HookFormatState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentProcessGroup {
    pub agent_kind: String,
    pub agent_name: String,
    pub surface: AgentExecutionSurface,
    pub process_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProcessObservationDetails {
    NotApplicable,
    Observed {
        total_agent_processes: usize,
        wsl_bridge_count: usize,
        groups: Vec<AgentProcessGroup>,
    },
    Unavailable {
        error_code: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyEnvIndicator {
    pub variable: String,
    pub sanitized_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DoctorSectionDetails {
    Service(ServiceProbeResult),
    Daemon(DaemonProbeResult),
    Profile {
        requested_profile: InstallProfile,
        detected_profile: InstallProfile,
        tamper_grade: TamperGrade,
        #[serde(skip_serializing_if = "Option::is_none")]
        install_config_path: Option<String>,
    },
    Enrolment {
        enrolled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_origin: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        org_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        joined_at: Option<Timestamp>,
        uplink_health: UplinkHealthKind,
        tls_probe: ServerTlsProbeResult,
    },
    Hooks {
        discovered_agents: usize,
        protected_agents: usize,
        unprotected_agents: usize,
        agents: Vec<AgentHookHealthEntry>,
    },
    Updates {
        update_authority: UpdateAuthorityKind,
        cli_version: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_version: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        active_slot: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        security_floor: Option<u64>,
        pack_channels: Vec<PackDigestSummary>,
        components: Vec<ComponentVersionEntry>,
    },
    Install {
        install_method: InstallMethod,
        #[serde(skip_serializing_if = "Option::is_none")]
        package_full_name: Option<String>,
        update_authority: UpdateAuthorityKind,
        slot_state: InstallSlotState,
    },
    Net {
        network_mode: NetworkMode,
        allow_patterns: Vec<String>,
        destinations: Vec<EgressDestination>,
        proxy_indicators: Vec<ProxyEnvIndicator>,
        custom_ca_indicators: Vec<String>,
        uplink_health: UplinkHealthKind,
        server_tls: ServerTlsProbeResult,
    },
    Crypto(Box<crate::doctor::probes_crypto::CryptoDetails>),
    WindowsTelemetry(Box<WindowsTelemetryAdvisory>),
    Processes(ProcessObservationDetails),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorSectionReport {
    pub id: String,
    pub title: String,
    pub state: DoctorSectionState,
    pub severity: DoctorSeverity,
    pub requirement: AssuranceRequirement,
    pub reason_code: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    pub details: DoctorSectionDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub schema_version: String,
    pub device_name: String,
    pub os: String,
    pub arch: String,
    pub install_profile: InstallProfile,
    pub tamper_grade: TamperGrade,
    pub verdict: DoctorVerdict,
    pub verdict_line: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    pub worst_severity: DoctorSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section_filter: Option<String>,
    pub sections: Vec<DoctorSectionReport>,
    pub discovered_agent_count: usize,
    pub discovered_mcp_count: usize,
    pub checked_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct DoctorProbeOptions {
    pub profile: InstallProfile,
    pub section_filter: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub network_mode_override: Option<NetworkMode>,
    pub allow_patterns_override: Vec<String>,
    pub endpoint_override: Option<String>,
}

pub struct DoctorSectionSpec {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub title: &'static str,
    pub protected_requirement: AssuranceRequirement,
    pub user_requirement: AssuranceRequirement,
    pub probe: fn(&DoctorProbeContext<'_>) -> DoctorSectionReport,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkEnvSnapshot {
    pub proxy_vars: Vec<(String, String)>,
    pub ca_vars: Vec<String>,
}

pub trait ServiceProbePort {
    fn probe_service(&self, profile: InstallProfile) -> ServiceProbeResult;
}

pub trait DaemonProbePort {
    fn probe_daemon(
        &self,
        profile: InstallProfile,
        state_dir_override: Option<&Path>,
        endpoint_override: Option<&str>,
    ) -> DaemonProbeResult;
}

pub trait ServerTlsProbePort {
    fn probe_server_tls(&self, host: &str, port: u16) -> Result<(), String>;
}

pub struct DoctorProbeContext<'a> {
    pub requested_profile: InstallProfile,
    pub detected_profile: InstallProfile,
    pub install_config: &'a LocalInstallConfig,
    pub network_mode: NetworkMode,
    pub allow_patterns: &'a [String],
    pub service_result: &'a ServiceProbeResult,
    pub daemon_result: &'a DaemonProbeResult,
    pub enrolment_result: &'a EnrolmentLoadResult,
    pub install_apply: Option<&'a InstallApplyRecord>,
    pub discovery: &'a DiscoveryReport,
    pub version_report: &'a VersionReport,
    pub install: &'a InstallFacts,
    pub network_env: &'a NetworkEnvSnapshot,
    pub tls_probe: &'a dyn ServerTlsProbePort,
    pub telemetry_reader: &'a dyn WindowsTelemetryRegistryReader,
    pub process_source: &'a dyn ProcessSnapshotSource,
    pub now: Timestamp,
}

impl DoctorSectionSpec {
    #[must_use]
    pub const fn requirement_for(&self, profile: InstallProfile) -> AssuranceRequirement {
        match profile {
            InstallProfile::Protected => self.protected_requirement,
            InstallProfile::User => self.user_requirement,
        }
    }
}

impl DoctorSectionState {
    #[must_use]
    pub const fn severity(self) -> DoctorSeverity {
        match self {
            Self::Pass | Self::NotApplicable => DoctorSeverity::Info,
            Self::Advisory => DoctorSeverity::Advisory,
            Self::Fail => DoctorSeverity::Error,
        }
    }
}

impl ServiceManagerKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::WindowsScm => "Windows SCM",
            Self::WindowsScheduledTask => "Windows Scheduled Task",
            Self::SystemdSystem => "systemd (system)",
            Self::SystemdUser => "systemd (user)",
            Self::LaunchdDaemon => "launchd (LaunchDaemon)",
            Self::LaunchdAgent => "launchd (LaunchAgent)",
        }
    }
}

#[must_use]
pub const fn tamper_grade_for_profile(profile: InstallProfile) -> TamperGrade {
    match profile {
        InstallProfile::Protected => TamperGrade::Admin,
        InstallProfile::User => TamperGrade::User,
    }
}

#[must_use]
pub const fn tamper_grade_label(grade: TamperGrade) -> &'static str {
    match grade {
        TamperGrade::Platform => "platform",
        TamperGrade::Admin => "admin",
        TamperGrade::User => "user",
    }
}
