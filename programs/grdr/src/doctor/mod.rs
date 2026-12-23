// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Modular `grdr doctor` entrypoint, report assembly over the declarative section table,
//! exit-code policy, and read-only probe orchestration (`D-59`).

pub mod codes;
mod daemon_probe;
pub mod model;
mod probes_core;
mod probes_crypto;
mod probes_enrolment;
mod probes_env;
mod probes_install;
pub mod render;
mod service_probe;
pub mod table;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use grdr_agents::{
    CODE_WIN_SNAPSHOT_UNAVAILABLE, DoctorSeverity, ProcessSnapshotSource, WindowsProcessEntry,
    detect_hostname, discover_local_agents,
};
use grdr_model::{CodedError, InstallProfile};
use jiff::Timestamp;

use crate::brand::brand_paths;
use crate::cli_contract::{CliErrorDetail, emit_json_error, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_term::{ExitStatusCode, detect_install_profile};
use crate::doctor::codes::{CODE_DOC_SERIALIZE, CODE_DOC_UNKNOWN_SECTION};
use crate::doctor::daemon_probe::SystemDaemonProbe;
use crate::doctor::model::{
    DOCTOR_SCHEMA_VERSION, DaemonProbePort, DaemonProbeResult, DoctorProbeContext,
    DoctorProbeOptions, DoctorReport, DoctorSectionReport, DoctorSectionState, EnrolmentLoadResult,
    InstallFacts, NetworkEnvSnapshot, ServiceProbePort, tamper_grade_for_profile,
};
use crate::doctor::probes_enrolment::SystemServerTlsProbe;
use crate::doctor::render::{compute_verdict, print_human_report, validate_doctor_report_json};
use crate::doctor::service_probe::SystemServiceProbe;
use crate::doctor::table::{DOCTOR_SECTIONS, resolve_section_spec, supported_section_ids};
use crate::egress::NetworkMode;
use crate::enrol_install_status::InstallApplyRecord;
use crate::fs_safe::read_bounded_utf8;
use crate::version::{collect_version_report, load_local_install_config};
use grdr_model::enrolment::{
    CaptureLevel, DeviceLifecycleState, ENROLMENT_RECORD_FILE, LOCAL_ORG_ID,
};
use grdr_model::enrolment_seal::SignedEnrolmentRecord;

const MAX_ENROL_STATE_BYTES: u64 = 1024 * 1024;
const STATE_FILE_NAME: &str = ENROLMENT_RECORD_FILE;

#[derive(Debug, Args)]
pub struct DoctorCliArgs {
    /// Optional section filter (`service`, `daemon`, `profile`, `enrolment`, `hooks`, `updates`, `install`, `net`, `telemetry`, `processes`).
    pub section: Option<String>,

    #[command(flatten)]
    pub output: OutputFlags,

    #[arg(long, value_enum)]
    pub profile: Option<crate::ProfileArg>,

    #[arg(long, default_value_t = false)]
    pub strict: bool,

    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    #[arg(long, value_enum)]
    pub network_mode: Option<NetworkMode>,

    #[arg(long = "allow")]
    pub allow: Vec<String>,

    #[arg(long)]
    pub endpoint: Option<String>,
}

struct PeerOsWindowsProcessSource;

impl ProcessSnapshotSource for PeerOsWindowsProcessSource {
    fn source_name(&self) -> &'static str {
        grdr_agents::SYSTEM_SNAPSHOT_SOURCE_NAME
    }

    fn snapshot_processes(&self) -> Result<Vec<WindowsProcessEntry>, CodedError> {
        let entries = grdr_peer_os::enumerate_windows_processes().map_err(|err| {
            CodedError::new(
                CODE_WIN_SNAPSHOT_UNAVAILABLE,
                err.to_string(),
                "Inspect OS permissions for native ToolHelp32 process enumeration.",
            )
        })?;
        Ok(entries
            .into_iter()
            .map(|e| WindowsProcessEntry {
                pid: e.pid,
                parent_pid: e.parent_pid,
                image_name: e.image_name,
                executable_path: e.executable_path,
                command_line: None,
                session_id: e.session_id,
            })
            .collect())
    }
}

pub fn handle_doctor_args(args: DoctorCliArgs) -> ExitCode {
    if let Some(ref raw_sec) = args.section
        && resolve_section_spec(raw_sec).is_none()
    {
        let valid = supported_section_ids().join(", ");
        let msg = format!("Unknown doctor section `{raw_sec}`. Valid sections: {valid}");
        if args.output.json {
            return emit_json_error(
                "doctor.run",
                CliErrorDetail {
                    code: CODE_DOC_UNKNOWN_SECTION,
                    reason: "UNKNOWN_DOCTOR_SECTION",
                    class: "INVALID_ARGUMENT",
                    message: msg,
                    message_id: "UNKNOWN_DOCTOR_SECTION",
                    fix: "Run `grdr doctor` for all sections or pass one of the documented section names.",
                },
                None,
                ExitStatusCode::Usage,
            );
        }
        eprintln!("{CODE_DOC_UNKNOWN_SECTION}: {msg}");
        return ExitStatusCode::Usage.into_exit_code();
    }

    let detected = detect_install_profile();
    let cfg_hint = load_local_install_config(detected, args.state_dir.as_deref());
    let profile = match args.profile {
        Some(crate::ProfileArg::User) => InstallProfile::User,
        Some(crate::ProfileArg::Protected) => InstallProfile::Protected,
        None => cfg_hint.profile.unwrap_or(detected),
    };

    let report = collect_doctor_report_with_options(&DoctorProbeOptions {
        profile,
        section_filter: args.section,
        state_dir: args.state_dir,
        network_mode_override: args.network_mode,
        allow_patterns_override: args.allow,
        endpoint_override: args.endpoint,
    });
    let code = exit_code_for_report(&report, args.strict);

    if args.output.json {
        let status = if code == ExitCode::SUCCESS {
            ExitStatusCode::Success
        } else {
            ExitStatusCode::NegativeAnswer
        };
        match serde_json::to_value(&report)
            .map_err(|e| format!("{CODE_DOC_SERIALIZE}: failed serializing doctor report: {e}"))
            .and_then(|val| validate_doctor_report_json(&val).map(|()| val))
        {
            Ok(validated) => {
                return emit_json_success("doctor.run", &validated, None, status);
            }
            Err(err) => {
                return emit_json_error(
                    "doctor.run",
                    CliErrorDetail {
                        code: CODE_DOC_SERIALIZE,
                        reason: "DOCTOR_CONTRACT_ERROR",
                        class: "INTERNAL",
                        message: err,
                        message_id: "DOCTOR_CONTRACT_ERROR",
                        fix: "Report this diagnostic schema mismatch to the package maintainers.",
                    },
                    None,
                    ExitStatusCode::Usage,
                );
            }
        }
    }

    print_human_report(&report, args.output.plain);
    code
}

pub fn collect_doctor_report(profile: InstallProfile) -> DoctorReport {
    collect_doctor_report_with_options(&DoctorProbeOptions {
        profile,
        section_filter: None,
        state_dir: None,
        network_mode_override: None,
        allow_patterns_override: Vec::new(),
        endpoint_override: None,
    })
}

pub fn collect_doctor_report_with_options(opts: &DoctorProbeOptions) -> DoctorReport {
    let device_name = detect_hostname();
    let detected_profile = detect_install_profile();
    let install_config = load_local_install_config(opts.profile, opts.state_dir.as_deref());
    let network_mode = opts
        .network_mode_override
        .or(install_config.network_mode)
        .unwrap_or(NetworkMode::Standard);
    let allow_patterns = if opts.allow_patterns_override.is_empty() {
        install_config.network_allow.clone()
    } else {
        opts.allow_patterns_override.clone()
    };

    let service_probe = SystemServiceProbe;
    let daemon_probe = SystemDaemonProbe;
    let tls_probe = SystemServerTlsProbe;
    let telemetry_reader = grdr_agents::windows_telemetry::SystemWindowsTelemetryReader;
    let process_source = PeerOsWindowsProcessSource;

    let service_result = service_probe.probe_service(opts.profile);
    let daemon_result = daemon_probe.probe_daemon(
        opts.profile,
        opts.state_dir.as_deref(),
        opts.endpoint_override.as_deref(),
    );
    let daemon_version = match &daemon_result {
        DaemonProbeResult::Reachable { daemon_version, .. } => daemon_version.as_deref(),
        _ => None,
    };
    let enrolment_result = load_enrolment_readonly(opts.profile, opts.state_dir.as_deref());
    let install_apply = load_install_apply_readonly(opts.profile, opts.state_dir.as_deref());
    let discovery = discover_local_agents(opts.profile, "grdr-hook", &grdr_peer_os::OsLocalFs);
    let version_report =
        collect_version_report(opts.profile, opts.state_dir.as_deref(), daemon_version);
    let install = InstallFacts::from_system();
    let network_env = NetworkEnvSnapshot::from_system();
    let now = Timestamp::now();

    let ctx = DoctorProbeContext {
        requested_profile: opts.profile,
        detected_profile,
        install_config: &install_config,
        network_mode,
        allow_patterns: &allow_patterns,
        service_result: &service_result,
        daemon_result: &daemon_result,
        enrolment_result: &enrolment_result,
        install_apply: install_apply.as_ref(),
        discovery: &discovery,
        version_report: &version_report,
        install: &install,
        network_env: &network_env,
        tls_probe: &tls_probe,
        telemetry_reader: &telemetry_reader,
        process_source: &process_source,
        now,
    };

    build_doctor_report_from_context(&device_name, opts.section_filter.as_deref(), &ctx)
}

#[must_use]
pub fn build_doctor_report_from_context(
    device_name: &str,
    section_filter: Option<&str>,
    ctx: &DoctorProbeContext<'_>,
) -> DoctorReport {
    let selected_specs: Vec<&crate::doctor::model::DoctorSectionSpec> = match section_filter {
        Some(raw) => resolve_section_spec(raw).into_iter().collect(),
        None => DOCTOR_SECTIONS.iter().collect(),
    };
    let canonical_filter =
        section_filter.and_then(|raw| resolve_section_spec(raw).map(|spec| spec.id.to_owned()));

    let sections: Vec<DoctorSectionReport> = selected_specs
        .into_iter()
        .map(|spec| {
            let mut rep = (spec.probe)(ctx);
            rep.id = spec.id.to_owned();
            rep.title = spec.title.to_owned();
            rep.requirement = spec.requirement_for(ctx.requested_profile);
            rep
        })
        .collect();

    let worst_severity = sections
        .iter()
        .map(|s| s.severity)
        .max()
        .unwrap_or(DoctorSeverity::Info);
    let (verdict, verdict_line, next_step) = compute_verdict(ctx.requested_profile, &sections);

    DoctorReport {
        schema_version: DOCTOR_SCHEMA_VERSION.to_owned(),
        device_name: device_name.to_owned(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        install_profile: ctx.requested_profile,
        tamper_grade: tamper_grade_for_profile(ctx.detected_profile),
        verdict,
        verdict_line,
        next_step,
        worst_severity,
        section_filter: canonical_filter,
        sections,
        discovered_agent_count: ctx.discovery.agents.len(),
        discovered_mcp_count: ctx.discovery.mcp_servers.len(),
        checked_at: ctx.now,
    }
}

#[must_use]
pub fn exit_code_for_report(report: &DoctorReport, strict: bool) -> ExitCode {
    if report
        .sections
        .iter()
        .any(|s| s.state == DoctorSectionState::Fail)
    {
        return ExitStatusCode::NegativeAnswer.into_exit_code();
    }
    if strict
        && report
            .sections
            .iter()
            .any(|s| s.state == DoctorSectionState::Advisory)
    {
        return ExitStatusCode::NegativeAnswer.into_exit_code();
    }
    ExitStatusCode::Success.into_exit_code()
}

/// Read-only enrolment loader that never creates directories on disk.
pub fn load_enrolment_readonly(
    profile: InstallProfile,
    override_dir: Option<&Path>,
) -> EnrolmentLoadResult {
    let dir = match override_dir {
        Some(d) => d.to_path_buf(),
        None => default_readonly_state_dir(profile),
    };
    let path = dir.join(STATE_FILE_NAME);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return EnrolmentLoadResult::Invalid {
                    detail: "enrolment state file must be a regular non-symlink file".to_owned(),
                };
            }
            match read_bounded_utf8(&path, MAX_ENROL_STATE_BYTES) {
                Ok(raw) => match SignedEnrolmentRecord::extract_record(raw.as_bytes()) {
                    Ok(state) => EnrolmentLoadResult::Loaded(state),
                    Err(err) => EnrolmentLoadResult::Invalid {
                        detail: format!("invalid enrolment state: {err}"),
                    },
                },
                Err(err) => EnrolmentLoadResult::Invalid {
                    detail: err.to_string(),
                },
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let local_org_id = grdr_wire::defaults::load_effective_defaults()
                .map(|d| d.config.install.local_org_id)
                .unwrap_or_else(|_| LOCAL_ORG_ID.to_owned());
            let capture_level = grdr_wire::defaults::load_effective_defaults()
                .ok()
                .and_then(|d| {
                    grdr_wire::defaults::parse_endpoint_capture_level(
                        &d.config.capture.endpoint_level,
                    )
                    .ok()
                })
                .unwrap_or(CaptureLevel::Metadata);
            EnrolmentLoadResult::Loaded(DeviceLifecycleState::Standalone {
                profile,
                capture_level,
                local_org_id,
                history_preserved_entries: 0,
                updated_at: Timestamp::now(),
            })
        }
        Err(err) => EnrolmentLoadResult::Invalid {
            detail: format!("cannot inspect {}: {err}", path.display()),
        },
    }
}

/// The last `grdr install apply` result, read without creating any folder.
fn load_install_apply_readonly(
    profile: InstallProfile,
    override_dir: Option<&Path>,
) -> Option<InstallApplyRecord> {
    let dir = override_dir.map_or_else(|| default_readonly_state_dir(profile), Path::to_path_buf);
    InstallApplyRecord::read(&dir, MAX_ENROL_STATE_BYTES)
}

fn default_readonly_state_dir(profile: InstallProfile) -> PathBuf {
    let wire_profile = match profile {
        InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
        InstallProfile::User => grdr_wire::peer_auth::Profile::User,
    };
    if let Some(dirs) = grdr_wire::data_dirs::data_dirs(wire_profile) {
        return dirs.state_dir;
    }
    let ns = brand_paths().map_or("grdr", |p| p.namespace);
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".local").join("share").join(ns).join("state")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::model::{
        DoctorSectionDetails, DoctorVerdict, ProcessObservationDetails, ServerTlsProbePort,
        ServiceManagerKind, ServiceProbeResult, SubsystemRunState, UplinkHealthKind,
    };
    use crate::doctor::probes_env::sanitize_proxy_env_value;
    use crate::doctor::render::validate_doctor_report_json;
    use crate::version::{
        ComponentInstallState, LocalInstallConfig, UpdateAuthorityKind, VersionReport,
        VersionSource, build_version_report_from_parts,
    };
    use grdr_agents::{
        WindowsTelemetryRegistryReader, WindowsTelemetryRegistrySnapshot,
        evaluate_windows_telemetry,
    };
    use grdr_model::enrolment::{DeviceAdmission, FleetTrust};
    use grdr_model::{
        AssuranceLevel, AssuranceRecord, ControlStrength, DiscoveredAgent, DiscoveryReport,
        OnFailure, TamperGrade, Visibility,
    };
    use grdr_wire::install_descriptor::{DescriptorState, InstallMethod};

    struct MockTelemetry {
        windows: bool,
        snapshot: WindowsTelemetryRegistrySnapshot,
    }

    impl WindowsTelemetryRegistryReader for MockTelemetry {
        fn is_windows_host(&self) -> bool {
            self.windows
        }

        fn read_telemetry_snapshot(&self) -> WindowsTelemetryRegistrySnapshot {
            self.snapshot.clone()
        }
    }

    struct MockProcesses(Vec<WindowsProcessEntry>);

    impl ProcessSnapshotSource for MockProcesses {
        fn source_name(&self) -> &'static str {
            "mock"
        }

        fn snapshot_processes(&self) -> Result<Vec<WindowsProcessEntry>, CodedError> {
            Ok(self.0.clone())
        }
    }

    struct MockTls(Result<(), String>);

    impl ServerTlsProbePort for MockTls {
        fn probe_server_tls(&self, _host: &str, _port: u16) -> Result<(), String> {
            self.0.clone()
        }
    }

    fn plain_install() -> InstallFacts {
        InstallFacts {
            install_method: InstallMethod::Archive,
            descriptor: DescriptorState::Absent,
            package_full_name: None,
        }
    }

    fn healthy_version_report(profile: InstallProfile) -> VersionReport {
        let mut rep = build_version_report_from_parts(
            profile,
            &LocalInstallConfig::default(),
            None,
            None,
            None,
            Some("0.1.0"),
        );
        for comp in &mut rep.components {
            if comp.core {
                comp.install_state = ComponentInstallState::Installed;
                comp.version = Some("0.1.0".to_owned());
                comp.version_source = VersionSource::ReleaseManifest;
            }
        }
        rep.project_root_present = true;
        rep.missing_project_root_reason = None;
        rep
    }

    fn sample_discovery(profile: InstallProfile, hook_installed: bool) -> DiscoveryReport {
        DiscoveryReport {
            device_name: "workstation".into(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            install_profile: profile,
            agents: vec![DiscoveredAgent {
                id: "agent-claude-code".into(),
                name: "Claude Code".into(),
                kind: "claude-code".into(),
                config_path: "~/.claude/settings.json".into(),
                hook_installed,
                mcp_count: 1,
                assurance: AssuranceRecord {
                    visibility: Visibility::Observed,
                    control: ControlStrength::Request,
                    on_failure: OnFailure::Open,
                    tamper: TamperGrade::User,
                },
                assurance_level: AssuranceLevel::Al2Guided,
                sponsor: None,
                detected_at: Timestamp::UNIX_EPOCH,
            }],
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            scanned_paths: Vec::new(),
            warnings: Vec::new(),
            scanned_at: Timestamp::UNIX_EPOCH,
        }
    }

    #[test]
    fn a_failed_install_apply_fails_the_enrolment_section_of_a_standalone_machine_only() {
        let now = Timestamp::now();
        let cfg = LocalInstallConfig::default();
        let service = ServiceProbeResult::Running {
            manager: ServiceManagerKind::SystemdSystem,
            service_name: "grdr-daemon.service".into(),
            pid: Some(4242),
        };
        let daemon = DaemonProbeResult::Unreachable {
            detail: "not asked".into(),
        };
        let standalone = EnrolmentLoadResult::Loaded(DeviceLifecycleState::Standalone {
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_id: "org_local_standalone".into(),
            history_preserved_entries: 0,
            updated_at: now,
        });
        let discovery = sample_discovery(InstallProfile::Protected, true);
        let versions = healthy_version_report(InstallProfile::Protected);
        let net_env = NetworkEnvSnapshot::default();
        let tls = MockTls(Ok(()));
        let telemetry = MockTelemetry {
            windows: false,
            snapshot: WindowsTelemetryRegistrySnapshot::default(),
        };
        let processes = MockProcesses(Vec::new());
        let install = plain_install();
        let failed = InstallApplyRecord::Failed {
            code: "GRDR-INST-0001".into(),
            reason: "GRDR-INST-0001: line 3: unknown field `key`".into(),
            source: "/etc/grdr/install.toml".into(),
            failed_at: now,
        };
        let ctx = DoctorProbeContext {
            requested_profile: InstallProfile::Protected,
            detected_profile: InstallProfile::Protected,
            install_config: &cfg,
            network_mode: NetworkMode::Standard,
            allow_patterns: &[],
            service_result: &service,
            daemon_result: &daemon,
            enrolment_result: &standalone,
            install_apply: Some(&failed),
            discovery: &discovery,
            version_report: &versions,
            install: &install,
            network_env: &net_env,
            tls_probe: &tls,
            telemetry_reader: &telemetry,
            process_source: &processes,
            now,
        };
        let enrolment_of = |ctx: &DoctorProbeContext<'_>| {
            build_doctor_report_from_context("host", Some("enrolment"), ctx)
                .sections
                .remove(0)
        };
        let section = enrolment_of(&ctx);
        assert_eq!(section.state, DoctorSectionState::Fail);
        assert_eq!(section.reason_code, "GRDR-INST-0001");
        assert!(
            section.summary.contains("stays standalone"),
            "{}",
            section.summary
        );
        assert!(section.fix.is_some());

        let applied = InstallApplyRecord::Applied {
            source: "/etc/grdr/install.toml".into(),
            enrolled: false,
            applied_at: now,
        };
        let healthy_again = DoctorProbeContext {
            install_apply: Some(&applied),
            ..ctx
        };
        assert_eq!(
            enrolment_of(&healthy_again).reason_code,
            codes::CODE_DOC_ENROL_STANDALONE
        );
    }

    #[test]
    fn protected_profile_fails_and_names_service_when_daemon_and_service_missing() {
        let now = Timestamp::now();
        let cfg = LocalInstallConfig::default();
        let service = ServiceProbeResult::NotInstalled {
            manager: ServiceManagerKind::WindowsScm,
            service_name: "grdr-daemon".into(),
        };
        let daemon = DaemonProbeResult::Unreachable {
            detail: "pipe missing".into(),
        };
        let enrolment = EnrolmentLoadResult::Loaded(DeviceLifecycleState::Standalone {
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_id: "org_local_standalone".into(),
            history_preserved_entries: 0,
            updated_at: now,
        });
        let discovery = sample_discovery(InstallProfile::Protected, false);
        let versions = healthy_version_report(InstallProfile::Protected);
        let net_env = NetworkEnvSnapshot::default();
        let tls = MockTls(Ok(()));
        let telemetry = MockTelemetry {
            windows: true,
            snapshot: WindowsTelemetryRegistrySnapshot {
                os_allow_telemetry: Some(3),
                ..Default::default()
            },
        };
        let processes = MockProcesses(vec![
            WindowsProcessEntry {
                pid: 101,
                parent_pid: 1,
                image_name: "claude.exe".into(),
                executable_path: None,
                command_line: Some("claude.exe".into()),
                session_id: Some(1),
            },
            WindowsProcessEntry {
                pid: 102,
                parent_pid: 1,
                image_name: "claude.exe".into(),
                executable_path: None,
                command_line: Some("claude.exe".into()),
                session_id: Some(1),
            },
        ]);

        let install = plain_install();
        let ctx = DoctorProbeContext {
            requested_profile: InstallProfile::Protected,
            detected_profile: InstallProfile::User,
            install_config: &cfg,
            network_mode: NetworkMode::Standard,
            allow_patterns: &[],
            service_result: &service,
            daemon_result: &daemon,
            enrolment_result: &enrolment,
            install_apply: None,
            discovery: &discovery,
            version_report: &versions,
            install: &install,
            network_env: &net_env,
            tls_probe: &tls,
            telemetry_reader: &telemetry,
            process_source: &processes,
            now,
        };

        let report = build_doctor_report_from_context("win-dev", None, &ctx);
        assert_eq!(report.verdict, DoctorVerdict::NotProtected);
        assert!(
            report
                .verdict_line
                .starts_with("Protection is not running:")
        );
        assert_eq!(exit_code_for_report(&report, false), ExitCode::from(1));
        assert_eq!(exit_code_for_report(&report, true), ExitCode::from(1));

        let svc = report
            .sections
            .iter()
            .find(|s| s.id == "service")
            .expect("service section");
        assert_eq!(svc.state, DoctorSectionState::Fail);
        assert_eq!(svc.reason_code, codes::CODE_DOC_SERVICE_NOT_INSTALLED);
        assert!(svc.fix.is_some());

        let hooks = report
            .sections
            .iter()
            .find(|s| s.id == "hooks")
            .expect("hooks section");
        assert_eq!(hooks.state, DoctorSectionState::Fail);
        assert_eq!(hooks.reason_code, codes::CODE_DOC_HOOKS_UNPROTECTED);

        let proc_sec = report
            .sections
            .iter()
            .find(|s| s.id == "processes")
            .expect("processes section");
        assert!(matches!(
            proc_sec.details,
            DoctorSectionDetails::Processes(ProcessObservationDetails::Observed {
                total_agent_processes: 2,
                ref groups,
                ..
            }) if groups.len() == 1 && groups[0].process_count == 2
        ));

        let json_val = serde_json::to_value(&report).expect("serialize report");
        assert!(
            validate_doctor_report_json(&json_val).is_ok(),
            "doctor JSON must satisfy grdr.doctor.v1 schema"
        );
    }

    #[test]
    fn healthy_protected_install_passes_strict_and_advisory_fails_only_under_strict() {
        let now = Timestamp::now();
        let cfg = LocalInstallConfig::default();
        let service = ServiceProbeResult::Running {
            manager: ServiceManagerKind::SystemdSystem,
            service_name: "grdr-daemon.service".into(),
            pid: Some(4242),
        };
        let daemon = DaemonProbeResult::Reachable {
            pid: 4242,
            floor_digest: "abcd".into(),
            degraded_reason: String::new(),
            engine: SubsystemRunState::Running,
            uplink: SubsystemRunState::Running,
            updater: SubsystemRunState::Running,
            uplink_health: UplinkHealthKind::Connected,
            daemon_version: Some("0.1.0".into()),
            sensor_gaps: Vec::new(),
        };
        let enrolment = EnrolmentLoadResult::Loaded(DeviceLifecycleState::Enrolled {
            server_url: "https://server.airgap.test:8443".into(),
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: "org_local".into(),
            server_org_id: "org_acme".into(),
            readers: vec!["secops".into()],
            locked_rules: vec!["rule-1".into()],
            admission: DeviceAdmission::Admitted,
            backfill_audit: false,
            history_preserved_entries: 1,
            joined_at: now,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: Box::default(),
        });
        let discovery = sample_discovery(InstallProfile::Protected, true);
        let versions = healthy_version_report(InstallProfile::Protected);
        let net_env = NetworkEnvSnapshot::default();
        let tls = MockTls(Ok(()));
        let non_win = MockTelemetry {
            windows: false,
            snapshot: WindowsTelemetryRegistrySnapshot::default(),
        };
        let processes = MockProcesses(Vec::new());

        let install = plain_install();
        let ctx = DoctorProbeContext {
            requested_profile: InstallProfile::Protected,
            detected_profile: InstallProfile::Protected,
            install_config: &cfg,
            network_mode: NetworkMode::Standard,
            allow_patterns: &[],
            service_result: &service,
            daemon_result: &daemon,
            enrolment_result: &enrolment,
            install_apply: None,
            discovery: &discovery,
            version_report: &versions,
            install: &install,
            network_env: &net_env,
            tls_probe: &tls,
            telemetry_reader: &non_win,
            process_source: &processes,
            now,
        };

        let healthy = build_doctor_report_from_context("linux-prod", None, &ctx);
        let advisory_ids: Vec<&str> = healthy
            .sections
            .iter()
            .filter(|s| s.state == DoctorSectionState::Advisory)
            .map(|s| s.id.as_str())
            .collect();
        // The crypto self-test reads the real build: a `fips` build without an
        // active validated module is a legitimate advisory.
        assert!(
            advisory_ids.is_empty() || advisory_ids == ["crypto"],
            "unexpected advisory sections: {advisory_ids:?}"
        );
        let strict_exit = if advisory_ids.is_empty() {
            assert_eq!(healthy.verdict, DoctorVerdict::Ready);
            ExitCode::SUCCESS
        } else {
            assert_eq!(healthy.verdict, DoctorVerdict::Degraded);
            ExitCode::from(1)
        };
        assert_eq!(exit_code_for_report(&healthy, false), ExitCode::SUCCESS);
        assert_eq!(exit_code_for_report(&healthy, true), strict_exit);
        assert!(validate_doctor_report_json(&serde_json::to_value(&healthy).unwrap()).is_ok());

        let proxy_env = NetworkEnvSnapshot {
            proxy_vars: vec![(
                "HTTPS_PROXY".into(),
                "http://alice:supersecret@proxy.corp.test:8080/path".into(),
            )],
            ca_vars: vec!["SSL_CERT_FILE".into()],
        };
        let advisory_ctx = DoctorProbeContext {
            network_env: &proxy_env,
            ..ctx
        };
        let net_only = build_doctor_report_from_context("linux-prod", Some("net"), &advisory_ctx);
        assert_eq!(net_only.section_filter.as_deref(), Some("net"));
        assert_eq!(net_only.sections.len(), 1);
        assert_eq!(net_only.sections[0].state, DoctorSectionState::Advisory);
        assert_eq!(exit_code_for_report(&net_only, false), ExitCode::SUCCESS);
        assert_eq!(exit_code_for_report(&net_only, true), ExitCode::from(1));

        let serialized = serde_json::to_string(&net_only).unwrap();
        assert!(
            !serialized.contains("supersecret"),
            "proxy password must never leak"
        );
        assert!(serialized.contains("http://proxy.corp.test:8080"));

        let gaps = crate::sensor_coverage::gaps_from_details(&serde_json::json!({ "sensors": [{
            "source": "linux-ebpf",
            "coverage": { "state": "unavailable", "reason": {
                "code": "ring_buffer_not_attached", "detail": "private detail"
            } }
        }] }));
        let gapped = DaemonProbeResult::Reachable {
            pid: 4242,
            floor_digest: "abcd".into(),
            degraded_reason: String::new(),
            engine: SubsystemRunState::Running,
            uplink: SubsystemRunState::Running,
            updater: SubsystemRunState::Running,
            uplink_health: UplinkHealthKind::Connected,
            daemon_version: Some("0.1.0".into()),
            sensor_gaps: gaps.clone(),
        };
        let gapped_ctx = DoctorProbeContext {
            daemon_result: &gapped,
            ..ctx
        };
        let section = crate::doctor::probes_core::probe_daemon(&gapped_ctx);
        let locale = grdr_ui_model::detect_locale();
        assert_eq!(section.state, DoctorSectionState::Fail);
        assert!(section.summary.contains(&gaps[0].summary(locale)));
        assert!(!section.summary.contains("private detail"));
        assert!(
            section
                .fix
                .is_some_and(|fix| fix.contains(&gaps[0].fix(locale)))
        );
        let json = serde_json::to_value(gapped_ctx.daemon_result).unwrap();
        assert_eq!(
            json["sensor_gaps"][0],
            serde_json::json!({
                "source": "linux-ebpf",
                "condition": "sensor-unavailable",
                "reason": "ring_buffer_not_attached"
            })
        );
    }

    #[test]
    fn enrolled_server_tls_failure_and_isolated_block_fail_both_enrolment_and_net() {
        let now = Timestamp::now();
        let cfg = LocalInstallConfig::default();
        let service = ServiceProbeResult::Running {
            manager: ServiceManagerKind::SystemdSystem,
            service_name: "grdr-daemon.service".into(),
            pid: Some(10),
        };
        let daemon = DaemonProbeResult::Reachable {
            pid: 10,
            floor_digest: "abcd".into(),
            degraded_reason: String::new(),
            engine: SubsystemRunState::Running,
            uplink: SubsystemRunState::Running,
            updater: SubsystemRunState::Running,
            uplink_health: UplinkHealthKind::Connected,
            daemon_version: Some("0.1.0".into()),
            sensor_gaps: Vec::new(),
        };
        let enrolment = EnrolmentLoadResult::Loaded(DeviceLifecycleState::Enrolled {
            server_url: "https://server.outside.example:8443".into(),
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: "org_local".into(),
            server_org_id: "org_acme".into(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            admission: DeviceAdmission::Admitted,
            backfill_audit: false,
            history_preserved_entries: 0,
            joined_at: now,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: Box::default(),
        });
        let discovery = sample_discovery(InstallProfile::Protected, true);
        let versions = healthy_version_report(InstallProfile::Protected);
        let net_env = NetworkEnvSnapshot::default();
        let failing_tls = MockTls(Err("certificate unknown".into()));
        let non_win = MockTelemetry {
            windows: false,
            snapshot: WindowsTelemetryRegistrySnapshot::default(),
        };
        let processes = MockProcesses(Vec::new());

        let install = plain_install();
        let tls_fail_ctx = DoctorProbeContext {
            requested_profile: InstallProfile::Protected,
            detected_profile: InstallProfile::Protected,
            install_config: &cfg,
            network_mode: NetworkMode::Standard,
            allow_patterns: &[],
            service_result: &service,
            daemon_result: &daemon,
            enrolment_result: &enrolment,
            install_apply: None,
            discovery: &discovery,
            version_report: &versions,
            install: &install,
            network_env: &net_env,
            tls_probe: &failing_tls,
            telemetry_reader: &non_win,
            process_source: &processes,
            now,
        };
        let tls_report = build_doctor_report_from_context("host", Some("net"), &tls_fail_ctx);
        assert_eq!(tls_report.sections[0].state, DoctorSectionState::Fail);
        assert_eq!(exit_code_for_report(&tls_report, false), ExitCode::from(1));

        let allow = vec![".airgap.test".to_owned()];
        let isolated_ctx = DoctorProbeContext {
            network_mode: NetworkMode::Isolated,
            allow_patterns: &allow,
            ..tls_fail_ctx
        };
        let iso_report = build_doctor_report_from_context("host", Some("enrolment"), &isolated_ctx);
        assert_eq!(iso_report.sections[0].state, DoctorSectionState::Fail);
        assert_eq!(
            iso_report.sections[0].reason_code,
            codes::CODE_DOC_ENROL_ISOLATED_BLOCKED
        );
        assert_eq!(exit_code_for_report(&iso_report, false), ExitCode::from(1));
    }

    #[test]
    fn baseline_tier1_sensor_gaps_yield_degraded_advisory_while_real_faults_fail() {
        let now = Timestamp::now();
        let cfg = LocalInstallConfig::default();
        let service = ServiceProbeResult::Running {
            manager: ServiceManagerKind::SystemdSystem,
            service_name: "grdr-daemon.service".into(),
            pid: Some(4242),
        };
        let tier1_daemon = DaemonProbeResult::Reachable {
            pid: 4242,
            floor_digest: "abcd".into(),
            degraded_reason: "sensor-unavailable:linux-ebpf:ring_buffer_not_attached".into(),
            engine: SubsystemRunState::Running,
            uplink: SubsystemRunState::Stopped,
            updater: SubsystemRunState::Stopped,
            uplink_health: UplinkHealthKind::Standalone,
            daemon_version: Some("0.1.0".into()),
            sensor_gaps: vec![
                crate::sensor_coverage::SensorGap {
                    source: "linux-ebpf".into(),
                    condition: grdr_schema::health::SENSOR_UNAVAILABLE,
                    reason: "ring_buffer_not_attached".into(),
                    baseline: true,
                },
                crate::sensor_coverage::SensorGap {
                    source: "linux-procfs".into(),
                    condition: grdr_schema::health::SENSOR_REDUCED,
                    reason: "procfs_poll_only".into(),
                    baseline: true,
                },
            ],
        };
        let enrolment = EnrolmentLoadResult::Loaded(DeviceLifecycleState::Standalone {
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_id: "org_local_standalone".into(),
            history_preserved_entries: 0,
            updated_at: now,
        });
        let discovery = sample_discovery(InstallProfile::Protected, true);
        let versions = healthy_version_report(InstallProfile::Protected);
        let net_env = NetworkEnvSnapshot::default();
        let tls = MockTls(Ok(()));
        let non_win = MockTelemetry {
            windows: false,
            snapshot: WindowsTelemetryRegistrySnapshot::default(),
        };
        let processes = MockProcesses(Vec::new());

        let install = plain_install();
        let tier1_ctx = DoctorProbeContext {
            requested_profile: InstallProfile::Protected,
            detected_profile: InstallProfile::Protected,
            install_config: &cfg,
            network_mode: NetworkMode::Standard,
            allow_patterns: &[],
            service_result: &service,
            daemon_result: &tier1_daemon,
            enrolment_result: &enrolment,
            install_apply: None,
            discovery: &discovery,
            version_report: &versions,
            install: &install,
            network_env: &net_env,
            tls_probe: &tls,
            telemetry_reader: &non_win,
            process_source: &processes,
            now,
        };
        let tier1_report =
            build_doctor_report_from_context("linux-tier1", Some("daemon"), &tier1_ctx);
        assert_eq!(tier1_report.sections[0].state, DoctorSectionState::Advisory);
        assert_eq!(tier1_report.verdict, DoctorVerdict::Degraded);
        assert_eq!(
            exit_code_for_report(&tier1_report, false),
            ExitCode::SUCCESS
        );
        assert_eq!(exit_code_for_report(&tier1_report, true), ExitCode::from(1));

        let stopped_engine = DaemonProbeResult::Reachable {
            pid: 4242,
            floor_digest: "abcd".into(),
            degraded_reason: "sensor-reduced:macos-tier1:endpoint_security_not_attached".into(),
            engine: SubsystemRunState::Stopped,
            uplink: SubsystemRunState::Stopped,
            updater: SubsystemRunState::Stopped,
            uplink_health: UplinkHealthKind::Standalone,
            daemon_version: Some("0.1.0".into()),
            sensor_gaps: vec![crate::sensor_coverage::SensorGap {
                source: "macos-tier1".into(),
                condition: grdr_schema::health::SENSOR_REDUCED,
                reason: "endpoint_security_not_attached".into(),
                baseline: true,
            }],
        };
        let stopped_ctx = DoctorProbeContext {
            daemon_result: &stopped_engine,
            ..tier1_ctx
        };
        let stopped_report =
            build_doctor_report_from_context("mac-bad", Some("daemon"), &stopped_ctx);
        assert_eq!(stopped_report.sections[0].state, DoctorSectionState::Fail);
        assert_eq!(stopped_report.verdict, DoctorVerdict::NotProtected);
        assert_eq!(
            exit_code_for_report(&stopped_report, false),
            ExitCode::from(1)
        );

        let kernel_fail = DaemonProbeResult::Reachable {
            pid: 4242,
            floor_digest: "abcd".into(),
            degraded_reason: "sensor-unavailable:linux-ebpf:kernel_object_failed".into(),
            engine: SubsystemRunState::Running,
            uplink: SubsystemRunState::Stopped,
            updater: SubsystemRunState::Stopped,
            uplink_health: UplinkHealthKind::Standalone,
            daemon_version: Some("0.1.0".into()),
            sensor_gaps: vec![crate::sensor_coverage::SensorGap {
                source: "linux-ebpf".into(),
                condition: grdr_schema::health::SENSOR_UNAVAILABLE,
                reason: "kernel_object_failed".into(),
                baseline: false,
            }],
        };
        let fault_ctx = DoctorProbeContext {
            daemon_result: &kernel_fail,
            ..tier1_ctx
        };
        let fault_report =
            build_doctor_report_from_context("linux-fault", Some("daemon"), &fault_ctx);
        assert_eq!(fault_report.sections[0].state, DoctorSectionState::Fail);
        assert_eq!(
            exit_code_for_report(&fault_report, false),
            ExitCode::from(1)
        );
    }

    #[test]
    fn proxy_sanitizer_strips_credentials_and_schema_rejects_bad_docs() {
        assert_eq!(
            sanitize_proxy_env_value("HTTPS_PROXY", "https://u:p@proxy.example:3128/secret?a=1"),
            "https://proxy.example:3128"
        );
        assert_eq!(
            sanitize_proxy_env_value("HTTPS_PROXY", "not a url with secret=123"),
            "<invalid-url>"
        );
        assert!(validate_doctor_report_json(&serde_json::json!({})).is_err());
        let _ = evaluate_windows_telemetry(&MockTelemetry {
            windows: false,
            snapshot: WindowsTelemetryRegistrySnapshot::default(),
        });
    }

    #[test]
    fn load_enrolment_readonly_accepts_signed_record_and_rejects_unsigned_json() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-doctor-enrol-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = DeviceLifecycleState::Enrolled {
            server_url: "https://server.airgap.test:8443".into(),
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: LOCAL_ORG_ID.into(),
            server_org_id: "org_acme".into(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            admission: DeviceAdmission::Admitted,
            backfill_audit: false,
            history_preserved_entries: 0,
            joined_at: Timestamp::now(),
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: Box::default(),
        };
        let key = grdr_crypto::SigningKeypair::generate().unwrap();
        let signed = SignedEnrolmentRecord::sign(state.clone(), &key).unwrap();
        let state_path = dir.join(ENROLMENT_RECORD_FILE);
        std::fs::write(&state_path, serde_json::to_vec(&signed).unwrap()).unwrap();
        assert!(matches!(
            load_enrolment_readonly(InstallProfile::Protected, Some(&dir)),
            EnrolmentLoadResult::Loaded(DeviceLifecycleState::Enrolled { .. })
        ));

        std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(matches!(
            load_enrolment_readonly(InstallProfile::Protected, Some(&dir)),
            EnrolmentLoadResult::Invalid { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrolling_state_reports_advisory_and_admits_pinned_loopback() {
        let now = Timestamp::now();
        let cfg = LocalInstallConfig::default();
        let service = ServiceProbeResult::Running {
            manager: ServiceManagerKind::SystemdSystem,
            service_name: "grdr-daemon.service".into(),
            pid: Some(10),
        };
        let daemon = DaemonProbeResult::Reachable {
            pid: 10,
            floor_digest: "abcd".into(),
            degraded_reason: String::new(),
            engine: SubsystemRunState::Running,
            uplink: SubsystemRunState::Stopped,
            updater: SubsystemRunState::Running,
            uplink_health: UplinkHealthKind::Standalone,
            daemon_version: Some("0.1.0".into()),
            sensor_gaps: Vec::new(),
        };
        let enrolment = EnrolmentLoadResult::Loaded(DeviceLifecycleState::Enrolling {
            server_url: "https://127.0.0.1:8443".into(),
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: LOCAL_ORG_ID.into(),
            backfill_audit: false,
            history_preserved_entries: 0,
            started_at: now,
            deadline: now,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            previous: None,
            fleet_trust: Box::new(FleetTrust {
                spki_pins: vec!["a".repeat(64)],
                ..FleetTrust::default()
            }),
        });
        let discovery = sample_discovery(InstallProfile::Protected, true);
        let versions = healthy_version_report(InstallProfile::Protected);
        let net_env = NetworkEnvSnapshot::default();
        let tls = MockTls(Ok(()));
        let non_win = MockTelemetry {
            windows: false,
            snapshot: WindowsTelemetryRegistrySnapshot::default(),
        };
        let processes = MockProcesses(Vec::new());
        let install = plain_install();
        let ctx = DoctorProbeContext {
            requested_profile: InstallProfile::Protected,
            detected_profile: InstallProfile::Protected,
            install_config: &cfg,
            network_mode: NetworkMode::Standard,
            allow_patterns: &[],
            service_result: &service,
            daemon_result: &daemon,
            enrolment_result: &enrolment,
            install_apply: None,
            discovery: &discovery,
            version_report: &versions,
            install: &install,
            network_env: &net_env,
            tls_probe: &tls,
            telemetry_reader: &non_win,
            process_source: &processes,
            now,
        };
        let enrol_report = build_doctor_report_from_context("host", Some("enrolment"), &ctx);
        assert_eq!(enrol_report.sections[0].state, DoctorSectionState::Advisory);
        assert_eq!(
            enrol_report.sections[0].reason_code,
            codes::CODE_DOC_ENROL_CHECKIN_DEGRADED
        );
        assert!(validate_doctor_report_json(&serde_json::to_value(&enrol_report).unwrap()).is_ok());

        let net_report = build_doctor_report_from_context("host", Some("net"), &ctx);
        assert_eq!(net_report.sections[0].state, DoctorSectionState::Pass);
        assert_eq!(net_report.sections[0].reason_code, codes::CODE_DOC_NET_OK);
    }

    #[test]
    fn missing_project_root_fails_protected_updates_and_warns_user_profile() {
        let mut versions = healthy_version_report(InstallProfile::Protected);
        versions.update_authority = UpdateAuthorityKind::SelfManaged;
        versions.project_root_present = false;
        versions.missing_project_root_reason =
            Some("pinned release project root `project-root.json` not found".to_owned());

        let cfg = LocalInstallConfig::default();
        let service = ServiceProbeResult::NotInstalled {
            manager: ServiceManagerKind::SystemdSystem,
            service_name: "grdr-daemon.service".into(),
        };
        let daemon = DaemonProbeResult::Unreachable {
            detail: "stopped".into(),
        };
        let enrolment = EnrolmentLoadResult::Loaded(DeviceLifecycleState::Enrolled {
            server_url: "https://server.airgap.test:8443".into(),
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: "org_local".into(),
            server_org_id: "org_acme".into(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            admission: DeviceAdmission::Admitted,
            backfill_audit: false,
            history_preserved_entries: 0,
            joined_at: Timestamp::UNIX_EPOCH,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: Box::default(),
        });
        let discovery = sample_discovery(InstallProfile::Protected, false);
        let net_env = NetworkEnvSnapshot::default();
        let tls = MockTls(Ok(()));
        let non_win = MockTelemetry {
            windows: false,
            snapshot: WindowsTelemetryRegistrySnapshot::default(),
        };
        let processes = MockProcesses(Vec::new());
        let install = plain_install();
        let ctx = DoctorProbeContext {
            requested_profile: InstallProfile::Protected,
            detected_profile: InstallProfile::Protected,
            install_config: &cfg,
            network_mode: NetworkMode::Standard,
            allow_patterns: &[],
            service_result: &service,
            daemon_result: &daemon,
            enrolment_result: &enrolment,
            install_apply: None,
            discovery: &discovery,
            version_report: &versions,
            install: &install,
            network_env: &net_env,
            tls_probe: &tls,
            telemetry_reader: &non_win,
            process_source: &processes,
            now: Timestamp::UNIX_EPOCH,
        };
        let protected_sec = probes_env::probe_updates(&ctx);
        assert_eq!(protected_sec.state, DoctorSectionState::Fail);

        let user_ctx = DoctorProbeContext {
            requested_profile: InstallProfile::User,
            detected_profile: InstallProfile::User,
            ..ctx
        };
        let user_sec = probes_env::probe_updates(&user_ctx);
        assert_eq!(user_sec.state, DoctorSectionState::Advisory);

        let mut managed_versions = versions.clone();
        managed_versions.update_authority = UpdateAuthorityKind::Managed;
        let managed_ctx = DoctorProbeContext {
            version_report: &managed_versions,
            ..ctx
        };
        assert_eq!(
            probes_env::probe_updates(&managed_ctx).state,
            DoctorSectionState::Pass
        );
    }
}
