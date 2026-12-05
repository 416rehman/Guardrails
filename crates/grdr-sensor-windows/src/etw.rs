// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, Finding, FindingClass, FindingLifecycle,
    FindingSeverity,
};

use crate::WindowsSensorError;
use crate::etw_tamper::{lineage_event_finding, user_mode_identity_finding};

pub const ETW_SESSION_NAME: &str = "Grdr-Sensor-Trace";
pub const MAX_OS_ETW_SESSIONS: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtwProviderKind {
    KernelProcess,
    KernelNetwork,
    KernelFile,
    KernelRegistry,
    DnsClient,
    PowerShellScriptBlock,
    WfpDrop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtwProvenanceGrade {
    ObservedKernel,
    ObservedUser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtwProviderSpec {
    pub kind: EtwProviderKind,
    pub provider_name: String,
    pub provider_guid: String,
    pub grade: EtwProvenanceGrade,
    pub agent_lineage_only: bool,
    /// The payload carries the emitting process id, which must equal the header's.
    pub carries_claimed_pid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtwSessionDescriptor {
    pub session_name: String,
    pub max_os_sessions_limit: u32,
    pub providers: Vec<EtwProviderSpec>,
}

/// What an event says about the process that emitted it. `Missing` means the provider is
/// declared to carry a process id in its payload and this event has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimedPid {
    NotCarried,
    Missing,
    Claimed(u32),
}

/// Where a process stands against the agent lineage. `MemberWithForeignParent` is a process
/// start that joined while its payload parent differed from the creator the kernel stamped
/// on the event header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageStanding {
    Outside,
    Member,
    MemberWithForeignParent,
    /// A start or stop that contradicts the live process it names, so the event was ignored.
    ForgedEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawEtwRecord {
    pub provider: EtwProviderKind,
    pub event_id: u16,
    pub kernel_header_pid: u32,
    pub claimed_pid: ClaimedPid,
    pub parent_pid: u32,
    pub process_image: String,
    pub lineage: LineageStanding,
    pub target: String,
    pub session_id: String,
    pub agent_name: String,
    pub timestamp: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwNormalizationOutcome {
    Attempt(ActionAttempt),
    AttemptWithTamper(ActionAttempt, Box<Finding>),
    TamperFinding(Finding),
    DroppedOutOfInterest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EtwDegradation {
    pub queue_evictions: u64,
    pub callback_panics: u64,
    pub lineage_saturations: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EtwLossMetrics {
    pub events_lost: u64,
    pub buffers_lost: u64,
    pub prior_rate_per_sec: u64,
    pub current_rate_per_sec: u64,
    pub degradation: EtwDegradation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "signal", rename_all = "snake_case")]
pub enum CoverageLossSignal {
    Healthy,
    LossReported { events_lost: u64, buffers_lost: u64 },
    SpikeThenSilenceDetected,
    Degraded { degradation: EtwDegradation },
}

pub trait EtwSource: Send {
    fn session_name(&self) -> &str;
    fn poll_records(&mut self, max_records: usize)
    -> Result<Vec<RawEtwRecord>, WindowsSensorError>;

    /// Counters that grew since the previous call.
    fn take_degradation(&mut self) -> EtwDegradation {
        EtwDegradation::default()
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopEtwSource;

impl EtwProviderKind {
    pub const fn grade(self) -> EtwProvenanceGrade {
        match self {
            Self::KernelProcess
            | Self::KernelNetwork
            | Self::KernelFile
            | Self::KernelRegistry
            | Self::WfpDrop => EtwProvenanceGrade::ObservedKernel,
            Self::DnsClient | Self::PowerShellScriptBlock => EtwProvenanceGrade::ObservedUser,
        }
    }

    pub const fn agent_lineage_only(self) -> bool {
        !matches!(self, Self::KernelProcess | Self::KernelRegistry)
    }

    pub const fn action_class(self) -> ActionClass {
        match self {
            Self::KernelProcess => ActionClass::Exec,
            Self::KernelNetwork | Self::DnsClient | Self::WfpDrop => ActionClass::NetConnect,
            Self::KernelFile => ActionClass::FileWrite,
            Self::KernelRegistry => ActionClass::ConfigChange,
            Self::PowerShellScriptBlock => ActionClass::Exec,
        }
    }
}

impl ClaimedPid {
    pub const fn from_payload(claimed: Option<u32>, provider_carries_one: bool) -> Self {
        match (claimed, provider_carries_one) {
            (Some(pid), _) => Self::Claimed(pid),
            (None, true) => Self::Missing,
            (None, false) => Self::NotCarried,
        }
    }
}

impl LineageStanding {
    pub const fn is_member(self) -> bool {
        !matches!(self, Self::Outside)
    }
}

impl EtwDegradation {
    pub const fn is_degraded(&self) -> bool {
        self.queue_evictions > 0 || self.callback_panics > 0 || self.lineage_saturations > 0
    }

    pub const fn since(&self, earlier: &Self) -> Self {
        Self {
            queue_evictions: self.queue_evictions.saturating_sub(earlier.queue_evictions),
            callback_panics: self.callback_panics.saturating_sub(earlier.callback_panics),
            lineage_saturations: self
                .lineage_saturations
                .saturating_sub(earlier.lineage_saturations),
        }
    }
}

impl EtwSource for NoopEtwSource {
    fn session_name(&self) -> &str {
        ETW_SESSION_NAME
    }

    fn poll_records(
        &mut self,
        _max_records: usize,
    ) -> Result<Vec<RawEtwRecord>, WindowsSensorError> {
        Ok(Vec::new())
    }
}

pub fn default_etw_session_descriptor() -> EtwSessionDescriptor {
    EtwSessionDescriptor {
        session_name: ETW_SESSION_NAME.into(),
        max_os_sessions_limit: MAX_OS_ETW_SESSIONS,
        providers: vec![
            EtwProviderSpec {
                kind: EtwProviderKind::KernelProcess,
                provider_name: "Microsoft-Windows-Kernel-Process".into(),
                provider_guid: "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716".into(),
                grade: EtwProvenanceGrade::ObservedKernel,
                agent_lineage_only: false,
                carries_claimed_pid: true,
            },
            EtwProviderSpec {
                kind: EtwProviderKind::KernelNetwork,
                provider_name: "Microsoft-Windows-Kernel-Network".into(),
                provider_guid: "7dd42a49-5329-4832-8dfd-43d979153a88".into(),
                grade: EtwProvenanceGrade::ObservedKernel,
                agent_lineage_only: true,
                carries_claimed_pid: false,
            },
            EtwProviderSpec {
                kind: EtwProviderKind::KernelFile,
                provider_name: "Microsoft-Windows-Kernel-File".into(),
                provider_guid: "edd08927-9cc4-4e65-b970-c2560fb5c289".into(),
                grade: EtwProvenanceGrade::ObservedKernel,
                agent_lineage_only: true,
                carries_claimed_pid: false,
            },
            EtwProviderSpec {
                kind: EtwProviderKind::KernelRegistry,
                provider_name: "Microsoft-Windows-Kernel-Registry".into(),
                provider_guid: "70eb4f03-c1de-4f73-a051-33d13d5413bd".into(),
                grade: EtwProvenanceGrade::ObservedKernel,
                agent_lineage_only: false,
                carries_claimed_pid: false,
            },
            EtwProviderSpec {
                kind: EtwProviderKind::DnsClient,
                provider_name: "Microsoft-Windows-DNS-Client".into(),
                provider_guid: "1c95126e-7eea-49a9-a3fe-a378b03ddb4d".into(),
                grade: EtwProvenanceGrade::ObservedUser,
                agent_lineage_only: true,
                carries_claimed_pid: false,
            },
            EtwProviderSpec {
                kind: EtwProviderKind::PowerShellScriptBlock,
                provider_name: "Microsoft-Windows-PowerShell".into(),
                provider_guid: "a0c1853b-5c40-4b15-8766-3cf1c58f985a".into(),
                grade: EtwProvenanceGrade::ObservedUser,
                agent_lineage_only: true,
                carries_claimed_pid: false,
            },
            EtwProviderSpec {
                kind: EtwProviderKind::WfpDrop,
                provider_name: "Microsoft-Windows-WFP".into(),
                provider_guid: "0c478c5b-0351-41b1-8c58-4a6737da3203".into(),
                grade: EtwProvenanceGrade::ObservedKernel,
                agent_lineage_only: true,
                carries_claimed_pid: false,
            },
        ],
    }
}

pub fn normalize_etw_record(
    record: &RawEtwRecord,
    device_id: &str,
    device_name: &str,
) -> EtwNormalizationOutcome {
    if record.provider.agent_lineage_only() && !record.lineage.is_member() {
        return EtwNormalizationOutcome::DroppedOutOfInterest;
    }
    if let Some(finding) = user_mode_identity_finding(record, device_id, device_name) {
        return EtwNormalizationOutcome::TamperFinding(finding);
    }

    let attempt = ActionAttempt {
        id: format!(
            "att-etw-{}-{}-{}",
            record.kernel_header_pid,
            record.event_id,
            record.timestamp.as_nanosecond()
        ),
        session_id: record.session_id.clone(),
        device_id: device_id.into(),
        device_name: device_name.into(),
        agent_name: record.agent_name.clone(),
        action_class: record.provider.action_class(),
        control_point: ControlPoint::Sensor,
        target: record.target.clone(),
        summary: format!(
            "ETW {:?} ({:?}) pid={} ppid={}",
            record.provider,
            record.provider.grade(),
            record.kernel_header_pid,
            record.parent_pid
        ),
        timestamp: record.timestamp,
        ..Default::default()
    };
    match lineage_event_finding(record, device_id, device_name) {
        Some(finding) => EtwNormalizationOutcome::AttemptWithTamper(attempt, Box::new(finding)),
        None => EtwNormalizationOutcome::Attempt(attempt),
    }
}

pub fn evaluate_etw_loss(metrics: EtwLossMetrics) -> CoverageLossSignal {
    if metrics.prior_rate_per_sec >= 100 && metrics.current_rate_per_sec == 0 {
        return CoverageLossSignal::SpikeThenSilenceDetected;
    }
    if metrics.events_lost > 0 || metrics.buffers_lost > 0 {
        return CoverageLossSignal::LossReported {
            events_lost: metrics.events_lost,
            buffers_lost: metrics.buffers_lost,
        };
    }
    if metrics.degradation.is_degraded() {
        return CoverageLossSignal::Degraded {
            degradation: metrics.degradation,
        };
    }
    CoverageLossSignal::Healthy
}

pub fn etw_degradation_finding(
    degradation: &EtwDegradation,
    device_id: &str,
    device_name: &str,
    session_id: &str,
    detected_at: Timestamp,
) -> Finding {
    Finding {
        organisation: None,
        id: format!("fnd-etw-degraded-{}", detected_at.as_nanosecond()),
        title: "ETW collection degraded".into(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: FindingSeverity::Medium,
        lifecycle: FindingLifecycle::Open,
        device_id: device_id.into(),
        device_name: device_name.into(),
        session_id: session_id.into(),
        agent_name: String::new(),
        rule_id: Some("windows.etw.degraded".into()),
        summary: format!(
            "ETW collection degraded: queue_evictions={} callback_panics={} lineage_saturations={}",
            degradation.queue_evictions,
            degradation.callback_panics,
            degradation.lineage_saturations
        ),
        target: ETW_SESSION_NAME.into(),
        detected_at,
    }
}

pub fn is_powershell_host(image: &str) -> bool {
    let base = image
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(image)
        .to_ascii_lowercase();
    matches!(base.as_str(), "powershell.exe" | "pwsh.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_spoofed_powershell_and_dns_client_etw_events_with_tamper_finding() {
        let ts = Timestamp::from_second(1_700_000_000).unwrap();
        let spoof_ps = RawEtwRecord {
            provider: EtwProviderKind::PowerShellScriptBlock,
            event_id: 4104,
            kernel_header_pid: 9999,
            claimed_pid: ClaimedPid::Claimed(4100),
            parent_pid: 100,
            process_image: "notepad.exe".into(),
            lineage: LineageStanding::Member,
            target: "Invoke-Expression".into(),
            session_id: "sess-1".into(),
            agent_name: "claude-code".into(),
            timestamp: ts,
        };
        assert!(matches!(
            normalize_etw_record(&spoof_ps, "dev-1", "win"),
            EtwNormalizationOutcome::TamperFinding(f) if f.class == FindingClass::Tamper
        ));

        let spoof_dns = RawEtwRecord {
            provider: EtwProviderKind::DnsClient,
            event_id: 3008,
            kernel_header_pid: 9999,
            claimed_pid: ClaimedPid::Claimed(4100),
            parent_pid: 100,
            process_image: "node.exe".into(),
            lineage: LineageStanding::Member,
            target: "exfil.example".into(),
            session_id: "sess-1".into(),
            agent_name: "claude-code".into(),
            timestamp: ts,
        };
        assert!(matches!(
            normalize_etw_record(&spoof_dns, "dev-1", "win"),
            EtwNormalizationOutcome::TamperFinding(f) if f.class == FindingClass::Tamper
        ));

        let reg_non_lineage = RawEtwRecord {
            provider: EtwProviderKind::KernelRegistry,
            event_id: 1,
            kernel_header_pid: 555,
            claimed_pid: ClaimedPid::NotCarried,
            parent_pid: 100,
            process_image: "reg.exe".into(),
            lineage: LineageStanding::Outside,
            target: r"HKLM\SOFTWARE\Policies\ClaudeCode".into(),
            session_id: "sess-sys".into(),
            agent_name: "system".into(),
            timestamp: ts,
        };
        assert!(matches!(
            normalize_etw_record(&reg_non_lineage, "dev-1", "win"),
            EtwNormalizationOutcome::Attempt(_)
        ));
    }

    fn dns_record(claimed_pid: ClaimedPid) -> RawEtwRecord {
        RawEtwRecord {
            provider: EtwProviderKind::DnsClient,
            event_id: 3008,
            kernel_header_pid: 4100,
            claimed_pid,
            parent_pid: 0,
            process_image: "node.exe".into(),
            lineage: LineageStanding::Member,
            target: "example.test".into(),
            session_id: "sess-1".into(),
            agent_name: "claude-code".into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
        }
    }

    #[test]
    fn missing_claimed_pid_is_a_tamper_finding_only_for_a_provider_that_carries_one() {
        assert!(matches!(
            normalize_etw_record(&dns_record(ClaimedPid::Missing), "dev-1", "win"),
            EtwNormalizationOutcome::TamperFinding(f) if f.summary.contains("claimed_pid=missing")
        ));
        assert!(matches!(
            normalize_etw_record(&dns_record(ClaimedPid::NotCarried), "dev-1", "win"),
            EtwNormalizationOutcome::Attempt(_)
        ));
    }

    #[test]
    fn claimed_pid_is_derived_from_the_payload_and_the_provider_declaration() {
        assert_eq!(
            ClaimedPid::from_payload(Some(7), false),
            ClaimedPid::Claimed(7)
        );
        assert_eq!(
            ClaimedPid::from_payload(Some(7), true),
            ClaimedPid::Claimed(7)
        );
        assert_eq!(ClaimedPid::from_payload(None, true), ClaimedPid::Missing);
        assert_eq!(
            ClaimedPid::from_payload(None, false),
            ClaimedPid::NotCarried
        );
    }

    #[test]
    fn user_mode_event_outside_the_lineage_is_dropped_before_any_identity_check() {
        let mut record = dns_record(ClaimedPid::Missing);
        record.lineage = LineageStanding::Outside;
        assert_eq!(
            normalize_etw_record(&record, "dev-1", "win"),
            EtwNormalizationOutcome::DroppedOutOfInterest
        );
    }

    #[test]
    fn parent_spoofed_process_start_keeps_the_attempt_and_raises_a_finding() {
        let mut record = dns_record(ClaimedPid::Claimed(4100));
        record.provider = EtwProviderKind::KernelProcess;
        record.event_id = 1;
        record.lineage = LineageStanding::MemberWithForeignParent;
        assert!(matches!(
            normalize_etw_record(&record, "dev-1", "win"),
            EtwNormalizationOutcome::AttemptWithTamper(_, f)
                if f.class == FindingClass::Tamper
                    && f.rule_id.as_deref() == Some("windows.etw.parent_spoof")
        ));
    }

    #[test]
    fn default_providers_declare_a_claimed_pid_only_where_the_payload_has_one() {
        let descriptor = default_etw_session_descriptor();
        for spec in &descriptor.providers {
            assert_eq!(
                spec.carries_claimed_pid,
                spec.kind == EtwProviderKind::KernelProcess,
                "{:?}",
                spec.kind
            );
        }
    }

    #[test]
    fn degradation_counters_raise_a_degraded_signal() {
        let degraded = EtwLossMetrics {
            degradation: EtwDegradation {
                queue_evictions: 2,
                ..EtwDegradation::default()
            },
            ..EtwLossMetrics::default()
        };
        assert!(matches!(
            evaluate_etw_loss(degraded),
            CoverageLossSignal::Degraded { .. }
        ));
        let finding = etw_degradation_finding(
            &degraded.degradation,
            "dev-1",
            "win",
            "sess-1",
            Timestamp::from_second(1_700_000_000).unwrap(),
        );
        assert_eq!(finding.class, FindingClass::CoverageGap);
    }

    #[test]
    fn detects_etw_spike_then_silence_and_buffer_loss() {
        assert_eq!(
            evaluate_etw_loss(EtwLossMetrics {
                prior_rate_per_sec: 250,
                ..EtwLossMetrics::default()
            }),
            CoverageLossSignal::SpikeThenSilenceDetected
        );
        assert_eq!(
            evaluate_etw_loss(EtwLossMetrics {
                events_lost: 4,
                buffers_lost: 1,
                prior_rate_per_sec: 10,
                current_rate_per_sec: 10,
                ..EtwLossMetrics::default()
            }),
            CoverageLossSignal::LossReported {
                events_lost: 4,
                buffers_lost: 1,
            }
        );
    }
}
