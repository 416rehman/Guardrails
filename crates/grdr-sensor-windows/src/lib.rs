// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod brand_config;
pub mod containment;
pub mod dev_drive;
pub mod driver_seam;
pub mod etw;
mod etw_manifest;
mod etw_tamper;
pub mod eventlog;
pub mod powershell;
mod sensor_limits;
pub mod sysmon;
pub mod wfp;
pub mod wfp_conditions;
pub mod wfp_fences;
pub mod win_amsi_host;
pub mod win_attribution;
pub mod win_containment;
pub mod win_dev_drive;
pub mod win_etw;
pub mod win_odr;
pub mod win_process;
pub mod win_wfp;
pub mod win_wsl_host;
mod wsl_enroll;
#[cfg(any(windows, test))]
mod wsl_event_decode;
#[cfg(any(windows, test))]
mod wsl_event_queue;
#[cfg(any(windows, test))]
mod wsl_guest_session;
#[cfg(any(windows, test))]
mod wsl_registry;
#[cfg(any(windows, test))]
mod wsl_stream;
mod wsl_tokens;

#[cfg(windows)]
mod win_acl_sys;
#[cfg(windows)]
mod win_amsi_lineage;
#[cfg(windows)]
mod win_amsi_sys;
#[cfg(windows)]
mod win_containment_lowil;
#[cfg(windows)]
mod win_containment_sys;
#[cfg(windows)]
mod win_dev_drive_sys;
#[cfg(windows)]
mod win_driver_sys;
mod win_etw_clock;
#[cfg(windows)]
mod win_etw_events;
mod win_etw_exits;
mod win_etw_handles;
mod win_etw_lineage;
mod win_etw_rebuild;
mod win_etw_state;
#[cfg(windows)]
mod win_etw_sys;
#[cfg(windows)]
mod win_etw_tdh;
#[cfg(any(windows, test))]
mod win_etw_tdh_mof;
#[cfg(windows)]
mod win_eventlog_sys;
#[cfg(windows)]
mod win_odr_accounts;
#[cfg(windows)]
mod win_odr_sys;
#[cfg(windows)]
mod win_odr_trust;
#[cfg(windows)]
mod win_pipe_client;
#[cfg(windows)]
mod win_pipe_io;
#[cfg(windows)]
mod win_process_probe;
#[cfg(windows)]
mod win_thread_sys;
#[cfg(windows)]
mod win_wfp_bfe;
#[cfg(windows)]
mod win_wfp_filters;
#[cfg(windows)]
mod win_wfp_sys;
#[cfg(windows)]
mod win_wfp_tier;
#[cfg(windows)]
mod win_wsl_listener;
#[cfg(windows)]
mod wsl_guest_host;

use std::collections::VecDeque;

use grdr_model::error::CODE_STORE_IO;
use grdr_model::{
    ActionAttempt, ActionClass, AssuranceRecord, CodedError, ControlStrength, Finding,
    InstallProfile, OnFailure, TamperGrade, Visibility,
};
use grdr_ports::{SensorEvent, SensorPort};
use jiff::Timestamp;

pub use brand_config::{
    WfpRuntimeConfig, WindowsBrandConfig, WslGuestLayout, load_windows_brand_config,
    resolve_runtime_proxy_port,
};
pub use containment::{
    DenyAcePlan, JobObjectPlan, LaunchRoute, SandboxPrincipalKind, ToolContainmentPlan,
    WriteRestrictedTokenPlan, plan_tool_containment,
};
pub use dev_drive::{
    DevDriveAttachPolicy, DevDriveCoverageProbe, DevDriveFilterPolicy, DevDriveTrust,
    DevDriveVolume, VolumeQueryError, assess_volume, dev_drive_trust_from_flags,
    probe_dev_drive_coverage,
};
pub use driver_seam::{
    BootGuardPhase, BootLoadAction, DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX,
    DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN, DRIVER_FLOOR_TABLE_MAGIC, DRIVER_FLOOR_TABLE_VERSION,
    DRIVER_PROTOCOL_MAGIC, DRIVER_PROTOCOL_VERSION, DriverAttachmentKind, DriverBootGuard,
    DriverConnectionState, DriverEventMessage, DriverFileSetInfoOp, DriverFloorVerdict,
    DriverMessageKind, DriverProcessKey, DriverProtocolHeader, DriverTrackedPidOp,
    DriverVerdictReply, DriverWireVerdict, FloorPatternWire, FloorTableSyncMessage, IpcFaultPolicy,
    LiveOptionalDriverSeam, TrackedPidSyncMessage, WindowsDriverBackend, new_driver_header,
    validate_driver_altitude, validate_driver_header,
};
pub use etw::{
    ClaimedPid, EtwDecoderId, EtwDegradation, EtwLossMetrics, EtwNormalizationOutcome,
    EtwProvenanceGrade, EtwSource, LineageStanding, RawEtwRecord, etw_degradation_finding,
    evaluate_etw_loss, normalize_etw_record, normalize_etw_record_with_meta,
};
pub use etw_manifest::{EtwProviderSpec, EtwSessionDescriptor, default_etw_session_descriptor};
pub use eventlog::{
    CapturedWindowsEvent, ChannelProbeStatus, EventLogChannelKind, EventLogSubscriptionState,
    LiveWindowsEventLogCollector, WinAiChannelRecord, parse_win_ai_event_xml,
};
pub use powershell::{
    CaptureLevel, NormalizedScriptBlock, RawScriptBlockEvent, normalize_script_block_4104,
    parse_ps4104_event_xml,
};
pub use sensor_limits::windows_sensor_limits;
pub use sysmon::{ParsedWindowsEventXml, SysmonNormalizationOutcome, parse_sysmon_event_xml};
pub use wfp::{
    WfpFilterAction, WfpFilterRule, WfpLayer, WfpPrincipalKey, WfpPrincipalMatch, WfpProtocol,
    WfpRemoteAddress, WfpSublayerPlan, WfpTraffic, plan_daemon_child_egress_permit,
    plan_daemon_child_egress_permit_for_model, plan_service_wfp_filters, plan_session_wfp_filters,
    plan_session_wfp_filters_from_runtime, principal_match, validate_sid_syntax,
};
pub use wfp_fences::{
    BfeTransition, WfpFenceEngine, WfpFenceRegistry, WfpReconcilePlan, WfpReconcileReport,
    bfe_transition, plan_reconciliation,
};
pub use win_amsi_host::{
    AMSI_FAULT_MAGIC, AMSI_FORWARD_MAGIC, AmsiChunkPosition, AmsiForwardRequest, AmsiFrameHeader,
    AmsiTamperState, ProcessInstance, amsi_fault_report_finding, probe_amsi_tamper_state,
    tamper_state_to_finding,
};
#[cfg(windows)]
pub use win_amsi_host::{AmsiLineageWriter, AmsiPipeServer};
#[cfg(windows)]
pub use win_amsi_sys::{AmsiAccept, AmsiClientOutcome};
pub use win_containment::{
    AclJournalEntry, AppContainerProvisioned, TokenIntegrityLevel, WinJobObjectHandle,
    WinRestrictedTokenHandle, WinSecurityCapabilitiesHandle, apply_deny_aces,
    provision_app_container, remove_app_container, restore_deny_aces, resume_suspended_process,
};
pub use win_dev_drive::{EnumeratedVolume, WindowsDriveKind, enumerate_windows_volumes};
pub use win_etw::{
    EtwSessionState, LiveEtwSessionStatus, LiveWindowsEtwSource, ParsedGuid, filetime_to_timestamp,
    parse_guid_str,
};
pub use win_etw_exits::ExitTime;
pub use win_etw_lineage::{LineageAdmission, LineageMember, ProcessLineage, ProcessStart};
pub use win_etw_rebuild::{LineageRebuild, SnapshotProcess};
pub use win_odr::{
    AgentOsPrincipal, OdrMcpServerRecord, OdrProbeOutcome, OdrRegistrationRoute,
    enumerate_agent_os_principals, is_dollar_agent_account, parse_odr_mcp_list_output,
    probe_odr_mcp_inventory,
};
#[cfg(windows)]
pub use win_pipe_client::{PipeAccess, PipeClientError, VerifiedPipeClient};
pub use win_process::{
    NativeProcessSnapshot, ProcessTreeDelta, WindowsProcessKey, WindowsProcessTree,
    inspect_process_by_pid, snapshot_native_processes,
};
pub use win_wfp::{
    AppliedWfpRules, WfpCoexistenceReport, WfpEngineAccess, WfpProviderInfo,
    apply_wfp_sublayer_plan, probe_wfp_coexistence, remove_applied_wfp_filters,
    sync_persistent_service_wfp_plan,
};
#[cfg(windows)]
pub use win_wfp_bfe::{BfeWfpEngine, WfpBfeWatch};
#[cfg(windows)]
pub use win_wfp_tier::ChildPermitWfpEngine;
#[cfg(windows)]
pub use win_wsl_host::WslEnrollPipeServer;
pub use win_wsl_host::{WslGuestStreamRecord, brand_wsl_guest_path, decode_wsl_guest_vsock_frame};
#[cfg(windows)]
pub use win_wsl_listener::{WslGuestListener, register_guest_service, vsock_service_guid};
pub use wsl_enroll::{accept_enrollment, read_enrollment_frame};
#[cfg(windows)]
pub use wsl_guest_host::{WslGuestHost, WslHostStart};
#[cfg(windows)]
pub use wsl_guest_session::WslEnrollmentEvent;
#[cfg(windows)]
pub use wsl_registry::{StreamEnd, WslGuestCoverage, WslGuestGap, WslGuestHealth};
#[cfg(windows)]
pub use wsl_stream::DeviceStamp;
pub use wsl_tokens::{SingleUseWslToken, TokenRedemption, WslEnrollmentTokenStore};

pub const CODE_WINSENS_ETW: &str = "GRDR-WINSENS-0001";
pub const CODE_WINSENS_WFP: &str = "GRDR-WINSENS-0002";
pub const CODE_WINSENS_CONTAINMENT: &str = "GRDR-WINSENS-0003";
pub const CODE_WINSENS_DEV_DRIVE: &str = "GRDR-WINSENS-0004";
pub const CODE_WINSENS_DRIVER: &str = "GRDR-WINSENS-0005";
pub const CODE_WINSENS_SYSMON: &str = "GRDR-WINSENS-0006";
pub const CODE_WINSENS_LIMITS: &str = "GRDR-WINSENS-0007";
pub const CODE_WINSENS_ENROLL: &str = "GRDR-WINSENS-0008";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WindowsSensorError {
    #[error("GRDR-WINSENS-0001: ETW collector fault: {0}")]
    Etw(String),
    #[error("GRDR-WINSENS-0002: WFP filter planner fault: {0}")]
    Wfp(String),
    #[error("GRDR-WINSENS-0003: Windows containment planner fault: {0}")]
    Containment(String),
    #[error("GRDR-WINSENS-0004: Dev Drive probe fault: {0}")]
    DevDrive(String),
    #[error("GRDR-WINSENS-0005: Windows kernel driver seam fault: {0}")]
    Driver(String),
    #[error("GRDR-WINSENS-0006: Sysmon event XML fault: {0}")]
    Sysmon(String),
    #[error("GRDR-WINSENS-0007: Windows sensor limits fault: {0}")]
    Limits(String),
    #[error("GRDR-WINSENS-0008: WSL enrollment fault: {0}")]
    Enroll(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsTier {
    W0Observe,
    W1Contain,
    W2Driver,
    W3HostPlatform,
}

#[derive(Debug)]
pub struct WindowsSensor<S> {
    source: S,
    device_id: String,
    device_name: String,
    tamper_findings: VecDeque<Finding>,
    dropped_findings_count: u64,
    max_buffered_findings: usize,
    hash_cache: win_attribution::WinFileHashCache,
}

impl From<WindowsSensorError> for CodedError {
    fn from(err: WindowsSensorError) -> Self {
        let code = match &err {
            WindowsSensorError::Etw(_) => CODE_WINSENS_ETW,
            WindowsSensorError::Wfp(_) => CODE_WINSENS_WFP,
            WindowsSensorError::Containment(_) => CODE_WINSENS_CONTAINMENT,
            WindowsSensorError::DevDrive(_) => CODE_WINSENS_DEV_DRIVE,
            WindowsSensorError::Driver(_) => CODE_WINSENS_DRIVER,
            WindowsSensorError::Sysmon(_) => CODE_WINSENS_SYSMON,
            WindowsSensorError::Limits(_) => CODE_WINSENS_LIMITS,
            WindowsSensorError::Enroll(_) => CODE_WINSENS_ENROLL,
        };
        CodedError::new(
            code,
            err.to_string(),
            "Verify Windows sensor privileges and collector configuration.",
        )
    }
}

impl<S: EtwSource> WindowsSensor<S> {
    pub fn new(
        source: S,
        device_id: impl Into<String>,
        device_name: impl Into<String>,
    ) -> Result<Self, WindowsSensorError> {
        Ok(Self {
            source,
            device_id: device_id.into(),
            device_name: device_name.into(),
            tamper_findings: VecDeque::new(),
            dropped_findings_count: 0,
            max_buffered_findings: windows_sensor_limits()?.max_buffered_findings,
            hash_cache: win_attribution::WinFileHashCache::default(),
        })
    }

    pub fn drain_tamper_findings(&mut self) -> Vec<Finding> {
        self.tamper_findings.drain(..).collect()
    }

    pub fn dropped_findings_count(&self) -> u64 {
        self.dropped_findings_count
    }

    fn push_finding(&mut self, finding: Finding) {
        if self.tamper_findings.len() >= self.max_buffered_findings {
            self.tamper_findings.pop_front();
            self.dropped_findings_count = self.dropped_findings_count.saturating_add(1);
        }
        self.tamper_findings.push_back(finding);
    }
}

impl<S: EtwSource> SensorPort for WindowsSensor<S> {
    fn sensor_name(&self) -> &'static str {
        "windows-etw"
    }

    fn poll_events(&mut self, max_events: usize) -> Result<Vec<ActionAttempt>, CodedError> {
        Ok(self
            .poll_observations(max_events)?
            .into_iter()
            .map(|ev| ev.attempt)
            .collect())
    }

    fn poll_observations(&mut self, max_events: usize) -> Result<Vec<SensorEvent>, CodedError> {
        if max_events == 0 {
            return Ok(Vec::new());
        }
        let records = self.source.poll_records(max_events).map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Windows ETW source failed: {e}"),
                "Verify Windows ETW session state and permissions.",
            )
        })?;
        let degradation = self.source.take_degradation();
        if degradation.is_degraded() {
            let finding = etw_degradation_finding(
                &degradation,
                &self.device_id,
                &self.device_name,
                self.source.session_name(),
                Timestamp::now(),
            );
            self.push_finding(finding);
        }
        let mut events = Vec::new();
        for record in records {
            if events.len() >= max_events {
                break;
            }
            let (outcome, maybe_meta) =
                normalize_etw_record_with_meta(&record, &self.device_id, &self.device_name);
            let mut meta = maybe_meta.unwrap_or_default();
            match outcome {
                EtwNormalizationOutcome::Attempt(attempt) => {
                    self.hash_cache.enrich_sensor_meta(&mut meta);
                    events.push(SensorEvent::from_attempt(attempt).with_meta(meta));
                }
                EtwNormalizationOutcome::AttemptWithTamper(attempt, finding) => {
                    self.hash_cache.enrich_sensor_meta(&mut meta);
                    events.push(SensorEvent::from_attempt(attempt).with_meta(meta));
                    self.push_finding(*finding);
                }
                EtwNormalizationOutcome::TamperFinding(finding) => {
                    self.push_finding(finding);
                }
                EtwNormalizationOutcome::DroppedOutOfInterest => {}
            }
        }
        Ok(events)
    }
}

pub fn compute_windows_assurance(
    tier: WindowsTier,
    profile: InstallProfile,
    route: LaunchRoute,
    action_class: ActionClass,
    dev_drive_gap: bool,
) -> AssuranceRecord {
    if profile == InstallProfile::User {
        return AssuranceRecord {
            visibility: if action_class == ActionClass::Exec {
                Visibility::Observed
            } else {
                Visibility::Claimed
            },
            control: ControlStrength::Request,
            on_failure: OnFailure::Open,
            tamper: TamperGrade::User,
        };
    }

    let tamper = match tier {
        WindowsTier::W3HostPlatform => TamperGrade::Platform,
        _ => TamperGrade::Admin,
    };

    let os_core_class = is_windows_os_core_class(action_class);

    match tier {
        WindowsTier::W0Observe => AssuranceRecord {
            visibility: match action_class {
                ActionClass::Exec => Visibility::CrossChecked,
                ActionClass::NetConnect
                | ActionClass::FileWrite
                | ActionClass::FileDelete
                | ActionClass::ConfigChange => Visibility::Observed,
                _ => Visibility::Claimed,
            },
            control: ControlStrength::Request,
            on_failure: OnFailure::Open,
            tamper,
        },
        WindowsTier::W1Contain => {
            let contained = route.provides_scoped_boundary_for(action_class);
            let visibility = match action_class {
                ActionClass::Exec => Visibility::CrossChecked,
                ActionClass::NetConnect
                | ActionClass::FileWrite
                | ActionClass::FileDelete
                | ActionClass::ConfigChange
                | ActionClass::Elevate => Visibility::Observed,
                _ => Visibility::Claimed,
            };
            AssuranceRecord {
                visibility,
                control: if contained {
                    ControlStrength::ScopedBoundary
                } else {
                    ControlStrength::Request
                },
                on_failure: if contained {
                    OnFailure::Closed
                } else {
                    OnFailure::Open
                },
                tamper,
            }
        }
        WindowsTier::W2Driver => {
            if !os_core_class {
                return AssuranceRecord {
                    visibility: Visibility::Claimed,
                    control: ControlStrength::Request,
                    on_failure: OnFailure::Open,
                    tamper,
                };
            }
            let file_dev_drive_loss = dev_drive_gap
                && matches!(
                    action_class,
                    ActionClass::FileRead | ActionClass::FileWrite | ActionClass::FileDelete
                );
            AssuranceRecord {
                visibility: if file_dev_drive_loss {
                    Visibility::Observed
                } else {
                    Visibility::CrossChecked
                },
                control: if file_dev_drive_loss {
                    ControlStrength::ScopedBoundary
                } else {
                    ControlStrength::MandatoryBoundary
                },
                on_failure: if file_dev_drive_loss {
                    OnFailure::Open
                } else {
                    OnFailure::Closed
                },
                tamper,
            }
        }
        WindowsTier::W3HostPlatform => {
            if !os_core_class {
                return AssuranceRecord {
                    visibility: Visibility::Claimed,
                    control: ControlStrength::Request,
                    on_failure: OnFailure::Open,
                    tamper,
                };
            }
            AssuranceRecord {
                visibility: Visibility::CrossChecked,
                control: ControlStrength::MandatoryBoundary,
                on_failure: OnFailure::Closed,
                tamper,
            }
        }
    }
}

const fn is_windows_os_core_class(class: ActionClass) -> bool {
    matches!(
        class,
        ActionClass::Exec
            | ActionClass::FileRead
            | ActionClass::FileWrite
            | ActionClass::FileDelete
            | ActionClass::NetConnect
            | ActionClass::ConfigChange
            | ActionClass::Elevate
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ScriptedEtwSource {
        queue: VecDeque<RawEtwRecord>,
    }

    impl EtwSource for ScriptedEtwSource {
        fn session_name(&self) -> &str {
            "test-session"
        }

        fn poll_records(
            &mut self,
            max_records: usize,
        ) -> Result<Vec<RawEtwRecord>, WindowsSensorError> {
            let mut out = Vec::new();
            for _ in 0..max_records {
                let Some(item) = self.queue.pop_front() else {
                    break;
                };
                out.push(item);
            }
            Ok(out)
        }
    }

    #[test]
    fn windows_sensor_satisfies_port_contract_and_computes_honest_assurance() {
        let mut queue = VecDeque::new();
        queue.push_back(RawEtwRecord {
            provider: EtwDecoderId::KernelProcess,
            grade: EtwProvenanceGrade::ObservedKernel,
            agent_lineage_only: false,
            event_id: 1,
            kernel_header_pid: 4200,
            claimed_pid: ClaimedPid::Claimed(4200),
            parent_pid: 1000,
            process_image: "claude.exe".into(),
            lineage: LineageStanding::Member,
            target: "git status".into(),
            session_id: "sess-win-1".into(),
            agent_name: "claude-code".into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
            user_sid: None,
            cwd: None,
            image_sha256: None,
            contained: None,
        });

        let mut sensor = WindowsSensor::new(
            ScriptedEtwSource { queue },
            "dev-win-1",
            "win11-workstation",
        )
        .expect("sensor limits");
        assert!(grdr_ports_testkit::assert_sensor_port_contract(&mut sensor).is_ok());

        let user_rec = compute_windows_assurance(
            WindowsTier::W1Contain,
            InstallProfile::User,
            LaunchRoute::GrdrRun,
            ActionClass::Exec,
            false,
        );
        assert_eq!(user_rec.control, ControlStrength::Request);
        assert_eq!(user_rec.level(), grdr_model::AssuranceLevel::Al2Guided);

        for class in [ActionClass::FileRead, ActionClass::FileWrite] {
            let w2_dev_drive = compute_windows_assurance(
                WindowsTier::W2Driver,
                InstallProfile::Protected,
                LaunchRoute::Delegate,
                class,
                true,
            );
            assert_eq!(w2_dev_drive.visibility, Visibility::Observed);
            assert_eq!(w2_dev_drive.control, ControlStrength::ScopedBoundary);
            assert_eq!(w2_dev_drive.on_failure, OnFailure::Open);
            assert_eq!(
                w2_dev_drive.level(),
                grdr_model::AssuranceLevel::Al3Contained
            );
        }

        let w2_non_os = compute_windows_assurance(
            WindowsTier::W2Driver,
            InstallProfile::Protected,
            LaunchRoute::Delegate,
            ActionClass::LlmRequest,
            false,
        );
        assert_eq!(w2_non_os.visibility, Visibility::Claimed);
        assert_eq!(w2_non_os.level(), grdr_model::AssuranceLevel::Al2Guided);
    }

    #[test]
    fn poll_observations_preserves_sid_cwd_and_hashes_executable() {
        let dir = std::env::temp_dir().join(format!("grdr-win-obs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let exe = dir.join("agent-child.exe");
        std::fs::write(&exe, b"windows-child-binary").expect("write exe");
        let expected_sha = grdr_crypto::sha256_hex(b"windows-child-binary");

        let mut queue = VecDeque::new();
        queue.push_back(RawEtwRecord {
            provider: EtwDecoderId::KernelProcess,
            grade: EtwProvenanceGrade::ObservedKernel,
            agent_lineage_only: false,
            event_id: 1,
            kernel_header_pid: 9876,
            claimed_pid: ClaimedPid::Claimed(9876),
            parent_pid: 4200,
            process_image: exe.to_string_lossy().into_owned(),
            lineage: LineageStanding::Member,
            target: "curl https://example.invalid".into(),
            session_id: "sess-win-job".into(),
            agent_name: "claude-code".into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
            user_sid: Some("S-1-5-21-100-200-300-1001".into()),
            cwd: Some(r"C:\Users\dev\repo".into()),
            image_sha256: None,
            contained: Some(true),
        });

        let mut sensor = WindowsSensor::new(
            ScriptedEtwSource { queue },
            "dev-win-obs",
            "win11-workstation",
        )
        .expect("sensor limits");
        let obs = sensor.poll_observations(4).expect("poll observations");
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].meta.pid, Some(9876));
        assert_eq!(
            obs[0].meta.windows_sid.as_deref(),
            Some("S-1-5-21-100-200-300-1001")
        );
        assert_eq!(obs[0].meta.cwd.as_deref(), Some(r"C:\Users\dev\repo"));
        assert_eq!(obs[0].meta.sha256.as_deref(), Some(expected_sha.as_str()));
        assert_eq!(obs[0].meta.contained, Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
