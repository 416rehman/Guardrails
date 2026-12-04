// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::process::ExitCode;

use jiff::Timestamp;
use serde::Serialize;

use grdr_agents::{
    AgentCatalogue, CODE_WIN_SNAPSHOT_UNAVAILABLE, DoctorSeverity, HookDialectTable,
    HookFormatState, ObservedWindowsAgent, ProcessSnapshotSource, WindowsDiscoveryTracker,
    WindowsOptionalTelemetryState, WindowsProcessEntry, WindowsTelemetryAdvisory,
    WindowsTelemetryRegistryReader, WslBridgeProcess, detect_hostname, discover_local_agents,
    evaluate_windows_telemetry,
};
use grdr_model::{CodedError, InstallProfile};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WindowsProcessDoctorSection {
    NotApplicable,
    Observed {
        active_agents: Vec<ObservedWindowsAgent>,
        active_wsl_bridges: Vec<WslBridgeProcess>,
    },
    Unavailable {
        error_code: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorFipsProfile {
    Standard,
    Fips,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorFipsValidationState {
    ValidatedModuleActive,
    SelfTestPassedNonFipsModule,
    UnsupportedPlatform,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorFipsSection {
    pub profile: DoctorFipsProfile,
    pub validation_state: DoctorFipsValidationState,
    pub fips_runtime_mode: bool,
    pub awslc_version: Option<String>,
    pub fips_module_version: Option<u32>,
    pub passed_kats: Vec<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorHookFormat {
    pub agent: String,
    pub format: HookFormatState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HookFormatSection {
    Checked { agents: Vec<DoctorHookFormat> },
    Unavailable { error_code: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub device_name: String,
    pub os: String,
    pub arch: String,
    pub install_profile: InstallProfile,
    pub worst_severity: DoctorSeverity,
    pub crypto_fips: DoctorFipsSection,
    pub windows_telemetry: WindowsTelemetryAdvisory,
    pub windows_process_observation: WindowsProcessDoctorSection,
    pub hook_formats: HookFormatSection,
    pub discovered_agent_count: usize,
    pub discovered_mcp_count: usize,
    pub checked_at: Timestamp,
}

/// What device discovery found, as the doctor report consumes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorInventory {
    pub hook_formats: HookFormatSection,
    pub agent_count: usize,
    pub mcp_count: usize,
}

struct PeerOsWindowsProcessSource;

pub fn run_doctor(json: bool, profile: InstallProfile, strict: bool) -> ExitCode {
    let report = collect_doctor_report(profile);
    let code = exit_code_for_report(&report, strict);

    if json {
        let status = if code == ExitCode::SUCCESS {
            crate::cli_term::ExitStatusCode::Success
        } else {
            crate::cli_term::ExitStatusCode::NegativeAnswer
        };
        return crate::cli_contract::emit_json_success("doctor.run", &report, None, status);
    }

    print_human_report(&report);
    code
}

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

pub fn collect_doctor_report(profile: InstallProfile) -> DoctorReport {
    let device_name = detect_hostname();
    let telemetry_reader = grdr_agents::windows_telemetry::SystemWindowsTelemetryReader;
    let process_source = PeerOsWindowsProcessSource;
    let discovery = discover_local_agents(profile, "grdr-hook", &grdr_peer_os::OsLocalFs);
    let hook_formats = hook_formats_for(discovery.agents.iter().map(|a| a.kind.as_str()));
    build_doctor_report_with(
        &device_name,
        profile,
        DoctorInventory {
            hook_formats,
            agent_count: discovery.agents.len(),
            mcp_count: discovery.mcp_servers.len(),
        },
        &telemetry_reader,
        &process_source,
        Timestamp::now(),
    )
}

pub fn hook_formats_for<'a>(agent_kinds: impl Iterator<Item = &'a str>) -> HookFormatSection {
    let loaded = AgentCatalogue::embedded()
        .and_then(|cat| HookDialectTable::embedded().map(|table| (cat, table)));
    let (catalogue, table) = match loaded {
        Ok(pair) => pair,
        Err(err) => {
            return HookFormatSection::Unavailable {
                error_code: err.code,
                reason: err.message,
            };
        }
    };
    let kinds: BTreeSet<&str> = agent_kinds.collect();
    let agents = kinds
        .into_iter()
        .filter_map(|kind| catalogue.resolve(kind))
        .map(|manifest| DoctorHookFormat {
            agent: manifest.id.clone(),
            format: table.format_state(manifest),
        })
        .collect();
    HookFormatSection::Checked { agents }
}

pub fn build_doctor_report_with(
    device_name: &str,
    profile: InstallProfile,
    inventory: DoctorInventory,
    telemetry_reader: &dyn WindowsTelemetryRegistryReader,
    process_source: &dyn ProcessSnapshotSource,
    now: Timestamp,
) -> DoctorReport {
    let windows_telemetry = evaluate_windows_telemetry(telemetry_reader);
    let windows_process_observation = if telemetry_reader.is_windows_host() {
        let mut tracker = WindowsDiscoveryTracker::new(process_source);
        match tracker.poll_delta(now) {
            Ok(_) => WindowsProcessDoctorSection::Observed {
                active_agents: tracker.active_agents().into_iter().cloned().collect(),
                active_wsl_bridges: tracker.active_wsl_bridges().into_iter().cloned().collect(),
            },
            Err(err) => WindowsProcessDoctorSection::Unavailable {
                error_code: err.code,
                reason: err.message,
            },
        }
    } else {
        WindowsProcessDoctorSection::NotApplicable
    };

    let (crypto_fips, fips_failed) = match grdr_crypto::startup_crypto_self_test_from_env() {
        Ok(report) => {
            let unvalidated_fips_build = report.profile == grdr_crypto::FipsBuildProfile::Fips
                && report.state != grdr_crypto::FipsValidationState::ValidatedModuleActive;
            let detail = if unvalidated_fips_build {
                Some(
                    "FIPS build profile compiled without an active CMVP-validated cryptographic module (SP-24-2 pending)"
                        .to_string(),
                )
            } else {
                None
            };
            (
                DoctorFipsSection {
                    profile: match report.profile {
                        grdr_crypto::FipsBuildProfile::Standard => DoctorFipsProfile::Standard,
                        grdr_crypto::FipsBuildProfile::Fips => DoctorFipsProfile::Fips,
                    },
                    validation_state: match report.state {
                        grdr_crypto::FipsValidationState::ValidatedModuleActive => {
                            DoctorFipsValidationState::ValidatedModuleActive
                        }
                        grdr_crypto::FipsValidationState::SelfTestPassedNonFipsModule => {
                            DoctorFipsValidationState::SelfTestPassedNonFipsModule
                        }
                        grdr_crypto::FipsValidationState::UnsupportedPlatform => {
                            DoctorFipsValidationState::UnsupportedPlatform
                        }
                        grdr_crypto::FipsValidationState::Failed => {
                            DoctorFipsValidationState::Failed
                        }
                    },
                    fips_runtime_mode: report.fips_runtime_mode,
                    awslc_version: report.awslc_version.map(ToOwned::to_owned),
                    fips_module_version: report.fips_module_version,
                    passed_kats: report
                        .passed_kats
                        .into_iter()
                        .map(ToOwned::to_owned)
                        .collect(),
                    detail,
                },
                false,
            )
        }
        Err(err) => (
            DoctorFipsSection {
                profile: match grdr_crypto::compiled_fips_profile() {
                    grdr_crypto::FipsBuildProfile::Standard => DoctorFipsProfile::Standard,
                    grdr_crypto::FipsBuildProfile::Fips => DoctorFipsProfile::Fips,
                },
                validation_state: DoctorFipsValidationState::Failed,
                fips_runtime_mode: false,
                awslc_version: None,
                fips_module_version: None,
                passed_kats: Vec::new(),
                detail: Some(err.to_string()),
            },
            true,
        ),
    };

    let unvalidated_fips_build = !fips_failed
        && crypto_fips.profile == DoctorFipsProfile::Fips
        && crypto_fips.validation_state != DoctorFipsValidationState::ValidatedModuleActive;
    let fips_severity = if fips_failed {
        DoctorSeverity::Error
    } else if unvalidated_fips_build {
        DoctorSeverity::Advisory
    } else {
        DoctorSeverity::Info
    };
    let worst_severity = windows_telemetry
        .severity
        .max(hook_format_severity(&inventory.hook_formats))
        .max(fips_severity);

    DoctorReport {
        device_name: device_name.into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        install_profile: profile,
        worst_severity,
        crypto_fips,
        windows_telemetry,
        windows_process_observation,
        hook_formats: inventory.hook_formats,
        discovered_agent_count: inventory.agent_count,
        discovered_mcp_count: inventory.mcp_count,
        checked_at: now,
    }
}

pub fn exit_code_for_report(report: &DoctorReport, strict: bool) -> ExitCode {
    match report.worst_severity {
        DoctorSeverity::Error => ExitCode::FAILURE,
        DoctorSeverity::Advisory if strict => ExitCode::FAILURE,
        DoctorSeverity::Info | DoctorSeverity::Advisory => ExitCode::SUCCESS,
    }
}

fn hook_format_severity(section: &HookFormatSection) -> DoctorSeverity {
    match section {
        HookFormatSection::Unavailable { .. } => DoctorSeverity::Error,
        HookFormatSection::Checked { agents }
            if agents
                .iter()
                .any(|a| matches!(a.format, HookFormatState::NoHookFormat { .. })) =>
        {
            DoctorSeverity::Advisory
        }
        HookFormatSection::Checked { .. } => DoctorSeverity::Info,
    }
}

fn print_hook_formats(section: &HookFormatSection) {
    let agents = match section {
        HookFormatSection::Unavailable { error_code, reason } => {
            println!("Hook formats unavailable ({error_code}): {reason}");
            return;
        }
        HookFormatSection::Checked { agents } => agents,
    };
    for entry in agents {
        match &entry.format {
            HookFormatState::Declared { .. } => {}
            HookFormatState::NoHookFormat { .. } => println!(
                "Hook format: none for `{}`. Guardrails cannot answer this agent's hook calls, so it is not protected by hooks.",
                entry.agent
            ),
            HookFormatState::NoNativeHook => println!(
                "Hook format: `{}` has no hook support, so it is not protected by hooks.",
                entry.agent
            ),
        }
    }
}

fn print_human_report(report: &DoctorReport) {
    let term = crate::cli_term::TermKit::new(false);
    println!(
        "{}",
        term.kv(
            "Device",
            &format!(
                "{} ({} / {}, {:?})",
                report.device_name, report.os, report.arch, report.install_profile
            )
        )
    );
    println!(
        "{}",
        term.kv(
            "Severity",
            &term.badge(&format!("{:?}", report.worst_severity))
        )
    );
    let agent_unit = if report.discovered_agent_count == 1 {
        "agent"
    } else {
        "agents"
    };
    let mcp_unit = if report.discovered_mcp_count == 1 {
        "MCP server"
    } else {
        "MCP servers"
    };
    println!(
        "{}",
        term.kv(
            "Inventory",
            &format!(
                "{} {agent_unit}, {} {mcp_unit}",
                report.discovered_agent_count, report.discovered_mcp_count
            )
        )
    );
    println!(
        "Crypto profile: {:?} (state: {:?}, fips_runtime_mode: {}, fips_module_version: {:?})",
        report.crypto_fips.profile,
        report.crypto_fips.validation_state,
        report.crypto_fips.fips_runtime_mode,
        report.crypto_fips.fips_module_version
    );

    let state_label = match report.windows_telemetry.state {
        WindowsOptionalTelemetryState::NotApplicable => "not-applicable".to_string(),
        WindowsOptionalTelemetryState::Disabled => "disabled".to_string(),
        WindowsOptionalTelemetryState::EnabledExposure { feature_id } => {
            format!("enabled-exposure (feature {feature_id})")
        }
        WindowsOptionalTelemetryState::Unknown => "unknown".to_string(),
    };
    println!(
        "Windows telemetry ({}): {}",
        state_label, report.windows_telemetry.summary
    );
    println!("Guidance: {}", report.windows_telemetry.guidance);
    print_hook_formats(&report.hook_formats);

    match &report.windows_process_observation {
        WindowsProcessDoctorSection::NotApplicable => {
            println!("Windows/WSL process observation: not applicable on this OS.");
        }
        WindowsProcessDoctorSection::Observed {
            active_agents,
            active_wsl_bridges,
        } => {
            println!(
                "Windows/WSL process observation: {} active coding-agent process(es), {} WSL bridge process(es)",
                active_agents.len(),
                active_wsl_bridges.len()
            );
            for agent in active_agents {
                println!(
                    "  - {} [{}] pid={} surface={:?}",
                    agent.agent_name, agent.agent_kind, agent.key.pid, agent.surface
                );
            }
        }
        WindowsProcessDoctorSection::Unavailable { error_code, reason } => {
            println!("Windows/WSL process observation unavailable ({error_code}): {reason}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_agents::{
        CLI_CODING_AGENT_USAGE_FEATURE_ID, WindowsProcessEntry, WindowsTelemetryRegistrySnapshot,
    };
    use grdr_model::CodedError;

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

    #[test]
    fn doctor_report_passes_on_non_windows_and_guides_on_windows_exposure() {
        let now = Timestamp::now();
        let linux_report = build_doctor_report_with(
            "linux-ci",
            InstallProfile::User,
            DoctorInventory {
                hook_formats: hook_formats_for(["claude-code"].into_iter()),
                agent_count: 1,
                mcp_count: 2,
            },
            &MockTelemetry {
                windows: false,
                snapshot: WindowsTelemetryRegistrySnapshot::default(),
            },
            &MockProcesses(Vec::new()),
            now,
        );
        assert_eq!(
            linux_report.windows_telemetry.state,
            WindowsOptionalTelemetryState::NotApplicable
        );
        #[cfg(feature = "fips")]
        {
            assert_eq!(linux_report.worst_severity, DoctorSeverity::Advisory);
            assert_eq!(
                exit_code_for_report(&linux_report, false),
                ExitCode::SUCCESS
            );
            assert_eq!(exit_code_for_report(&linux_report, true), ExitCode::FAILURE);
        }
        #[cfg(not(feature = "fips"))]
        {
            assert_eq!(linux_report.worst_severity, DoctorSeverity::Info);
            assert_eq!(exit_code_for_report(&linux_report, true), ExitCode::SUCCESS);
        }

        let win_exposed = build_doctor_report_with(
            "win-endpoint",
            InstallProfile::Protected,
            DoctorInventory {
                hook_formats: hook_formats_for(std::iter::empty()),
                agent_count: 2,
                mcp_count: 1,
            },
            &MockTelemetry {
                windows: true,
                snapshot: WindowsTelemetryRegistrySnapshot {
                    os_allow_telemetry: Some(3),
                    ..Default::default()
                },
            },
            &MockProcesses(vec![WindowsProcessEntry {
                pid: 700,
                parent_pid: 100,
                image_name: "claude.exe".into(),
                executable_path: None,
                command_line: Some("claude.exe".into()),
                session_id: Some(1),
            }]),
            now,
        );
        assert_eq!(
            win_exposed.windows_telemetry.state,
            WindowsOptionalTelemetryState::EnabledExposure {
                feature_id: CLI_CODING_AGENT_USAGE_FEATURE_ID
            }
        );
        assert_eq!(win_exposed.worst_severity, DoctorSeverity::Advisory);
        assert_eq!(exit_code_for_report(&win_exposed, false), ExitCode::SUCCESS);
        assert_eq!(exit_code_for_report(&win_exposed, true), ExitCode::FAILURE);
        assert!(matches!(
            win_exposed.windows_process_observation,
            WindowsProcessDoctorSection::Observed { ref active_agents, .. } if active_agents.len() == 1
        ));
    }

    #[test]
    fn doctor_reports_an_agent_with_no_hook_format_as_advisory() {
        let section = hook_formats_for(["roo-code", "claude-code", "roo-code"].into_iter());
        let HookFormatSection::Checked { agents } = &section else {
            panic!("embedded tables load");
        };
        assert_eq!(agents.len(), 2);
        let roo = agents.iter().find(|a| a.agent == "roo-code").unwrap();
        assert!(matches!(roo.format, HookFormatState::NoHookFormat { .. }));
        let report = build_doctor_report_with(
            "linux-ci",
            InstallProfile::User,
            DoctorInventory {
                hook_formats: section,
                agent_count: 2,
                mcp_count: 0,
            },
            &MockTelemetry {
                windows: false,
                snapshot: WindowsTelemetryRegistrySnapshot::default(),
            },
            &MockProcesses(Vec::new()),
            Timestamp::now(),
        );
        assert_eq!(report.worst_severity, DoctorSeverity::Advisory);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["hook_formats"]["agents"][1]["format"]["state"],
            "no-hook-format"
        );
    }
}
