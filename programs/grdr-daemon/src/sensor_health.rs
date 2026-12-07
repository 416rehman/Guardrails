// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! How much of the host each OS sensor can see, reported in `Status`, in the daemon health
//! summary and as a `CoverageGap` finding, so a dead sensor never looks like a quiet host.
//! The daemon carries a stable reason code plus a scrubbed detail; clients render the words.

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};
use jiff::Timestamp;
use serde::Serialize;

use crate::p8_scrub::scrub_p8_text;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SensorReasonCode {
    #[cfg(target_os = "linux")]
    RingBufferNotAttached,
    #[cfg(target_os = "linux")]
    ProcfsPollOnly,
    #[cfg(target_os = "linux")]
    LimitsUnavailable,
    #[cfg(target_os = "linux")]
    KernelObjectFailed,
    #[cfg(target_os = "linux")]
    KernelProgramsSkipped,
    #[cfg(target_os = "linux")]
    BpfLsmInactive,
    #[cfg(target_os = "linux")]
    RingBufferDrops,
    #[cfg(target_os = "linux")]
    SelfProtectionUnavailable,
    #[cfg(target_os = "linux")]
    FanotifyFailed,
    #[cfg(target_os = "linux")]
    FanotifyPidsUnmapped,
    #[cfg(target_os = "linux")]
    DnsFrontFailed,
    #[cfg(target_os = "linux")]
    CriListingFailed,
    #[cfg(target_os = "linux")]
    SessionCgroupMarkFailed,
    #[cfg(target_os = "linux")]
    SeccheckFrontFailed,
    #[cfg(target_os = "linux")]
    SeccheckDrops,
    #[cfg(target_os = "linux")]
    SeccheckUnattributed,
    #[cfg(target_os = "linux")]
    SeccheckUnconnected,
    #[cfg(target_os = "macos")]
    EndpointSecurityNotAttached,
    #[cfg(target_os = "windows")]
    EtwProvidersFailed,
    #[cfg(target_os = "windows")]
    EtwSessionDegraded,
    #[cfg(target_os = "windows")]
    EtwSessionNotRunning,
    #[cfg(target_os = "windows")]
    EtwStartFailed,
    PollFailed,
    DispatchFailed,
    #[cfg(unix)]
    AdoptedListenerPathMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SensorReason {
    pub(crate) code: SensorReasonCode,
    pub(crate) detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
pub(crate) enum SensorCoverage {
    Full,
    Reduced(SensorReason),
    Unavailable(SensorReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SensorReport {
    pub(crate) source: String,
    pub(crate) coverage: SensorCoverage,
}

impl SensorReasonCode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            Self::RingBufferNotAttached => "ring_buffer_not_attached",
            #[cfg(target_os = "linux")]
            Self::ProcfsPollOnly => "procfs_poll_only",
            #[cfg(target_os = "linux")]
            Self::LimitsUnavailable => "limits_unavailable",
            #[cfg(target_os = "linux")]
            Self::KernelObjectFailed => "kernel_object_failed",
            #[cfg(target_os = "linux")]
            Self::KernelProgramsSkipped => "kernel_programs_skipped",
            #[cfg(target_os = "linux")]
            Self::BpfLsmInactive => "bpf_lsm_inactive",
            #[cfg(target_os = "linux")]
            Self::RingBufferDrops => "ring_buffer_drops",
            #[cfg(target_os = "linux")]
            Self::SelfProtectionUnavailable => "self_protection_unavailable",
            #[cfg(target_os = "linux")]
            Self::FanotifyFailed => "fanotify_failed",
            #[cfg(target_os = "linux")]
            Self::FanotifyPidsUnmapped => "fanotify_pids_unmapped",
            #[cfg(target_os = "linux")]
            Self::DnsFrontFailed => "dns_front_failed",
            #[cfg(target_os = "linux")]
            Self::CriListingFailed => "cri_listing_failed",
            #[cfg(target_os = "linux")]
            Self::SessionCgroupMarkFailed => "session_cgroup_mark_failed",
            #[cfg(target_os = "linux")]
            Self::SeccheckFrontFailed => "seccheck_front_failed",
            #[cfg(target_os = "linux")]
            Self::SeccheckDrops => "seccheck_drops",
            #[cfg(target_os = "linux")]
            Self::SeccheckUnattributed => "seccheck_unattributed",
            #[cfg(target_os = "linux")]
            Self::SeccheckUnconnected => "seccheck_unconnected",
            #[cfg(target_os = "macos")]
            Self::EndpointSecurityNotAttached => "endpoint_security_not_attached",
            #[cfg(target_os = "windows")]
            Self::EtwProvidersFailed => "etw_providers_failed",
            #[cfg(target_os = "windows")]
            Self::EtwSessionDegraded => "etw_session_degraded",
            #[cfg(target_os = "windows")]
            Self::EtwSessionNotRunning => "etw_session_not_running",
            #[cfg(target_os = "windows")]
            Self::EtwStartFailed => "etw_start_failed",
            Self::PollFailed => "poll_failed",
            Self::DispatchFailed => "dispatch_failed",
            #[cfg(unix)]
            Self::AdoptedListenerPathMismatch => "adopted_listener_path_mismatch",
        }
    }
}

impl SensorReason {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn new(code: SensorReasonCode) -> Self {
        Self {
            code,
            detail: String::new(),
        }
    }

    /// `detail` is raw error text; it is scrubbed here so no caller can forget to.
    pub(crate) fn with_detail(code: SensorReasonCode, detail: &str) -> Self {
        Self {
            code,
            detail: scrub_p8_text(detail),
        }
    }
}

impl SensorCoverage {
    fn reason(&self) -> Option<&SensorReason> {
        match self {
            Self::Full => None,
            Self::Reduced(reason) | Self::Unavailable(reason) => Some(reason),
        }
    }

    const fn label(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Reduced(_) => "reduced",
            Self::Unavailable(_) => "unavailable",
        }
    }

    const fn severity(&self) -> FindingSeverity {
        match self {
            Self::Full | Self::Reduced(_) => FindingSeverity::Medium,
            Self::Unavailable(_) => FindingSeverity::High,
        }
    }
}

impl SensorReport {
    pub(crate) fn new(source: &str, coverage: SensorCoverage) -> Self {
        Self {
            source: source.to_owned(),
            coverage,
        }
    }

    /// Same source, state and reason code. The free-text detail is ignored, so a failure whose
    /// error text varies is one condition, not a new finding on every tick.
    pub(crate) fn same_condition(&self, other: &Self) -> bool {
        self.source == other.source
            && self.coverage.label() == other.coverage.label()
            && self.coverage.reason().map(|r| r.code) == other.coverage.reason().map(|r| r.code)
    }

    /// The stable health code for this report, for example `sensor-unavailable`.
    fn health_code(&self) -> String {
        format!("sensor-{}", self.coverage.label())
    }

    pub(crate) fn coverage_finding(
        &self,
        device_id: &str,
        device_name: &str,
        detected_at: Timestamp,
    ) -> Option<Finding> {
        let reason = self.coverage.reason()?;
        Some(Finding {
            id: format!(
                "find-sensor-{}-{}",
                self.source,
                uuid::Uuid::now_v7().simple()
            ),
            session_id: String::new(),
            device_id: device_id.to_owned(),
            device_name: device_name.to_owned(),
            agent_name: String::new(),
            class: FindingClass::CoverageGap,
            finding_class_other: None,
            severity: self.coverage.severity(),
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: self.health_code(),
            summary: format!("{}:{}", reason.code.as_str(), reason.detail),
            target: self.source.clone(),
            detected_at,
        })
    }
}

/// The first sensor that is not at full coverage, as a health code with its source and reason code.
pub(crate) fn degraded_reason(reports: &[SensorReport]) -> Option<String> {
    reports.iter().find_map(|report| {
        report.coverage.reason().map(|reason| {
            format!(
                "{}:{}:{}",
                report.health_code(),
                report.source,
                reason.code.as_str()
            )
        })
    })
}

/// Reports that are not at full coverage and are absent from `recorded`, which holds the reports
/// whose findings were written.
pub(crate) fn unrecorded_gaps<'a>(
    recorded: &[SensorReport],
    current: &'a [SensorReport],
) -> Vec<&'a SensorReport> {
    current
        .iter()
        .filter(|report| {
            report.coverage != SensorCoverage::Full
                && !recorded.iter().any(|done| done.same_condition(report))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gap(source: &str, code: SensorReasonCode) -> SensorReport {
        SensorReport::new(
            source,
            SensorCoverage::Unavailable(SensorReason::with_detail(code, "")),
        )
    }

    fn reduced(source: &str, code: SensorReasonCode) -> SensorReport {
        SensorReport::new(
            source,
            SensorCoverage::Reduced(SensorReason::with_detail(code, "")),
        )
    }

    #[test]
    fn only_unrecorded_gaps_are_listed_and_full_coverage_is_quiet() {
        let ebpf = gap("linux-ebpf", SensorReasonCode::DispatchFailed);
        let procfs = reduced("linux-procfs", SensorReasonCode::PollFailed);
        let full = SensorReport::new("etw", SensorCoverage::Full);

        let current = [ebpf.clone(), procfs.clone(), full.clone()];
        assert_eq!(unrecorded_gaps(&[], &current).len(), 2);
        assert!(unrecorded_gaps(&current, &current).is_empty());

        let worse = [
            ebpf.clone(),
            gap("linux-procfs", SensorReasonCode::DispatchFailed),
            full,
        ];
        let pending = unrecorded_gaps(&[ebpf, procfs], &worse);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].source, "linux-procfs");
    }

    #[test]
    fn a_varying_detail_with_the_same_code_is_one_condition() {
        let report = |detail: &str| {
            SensorReport::new(
                "kernel-events",
                SensorCoverage::Unavailable(SensorReason::with_detail(
                    SensorReasonCode::PollFailed,
                    detail,
                )),
            )
        };
        let first = report("os error 5");
        let second = report("os error 13");
        assert!(first.same_condition(&second));
        assert!(
            unrecorded_gaps(std::slice::from_ref(&first), std::slice::from_ref(&second)).is_empty()
        );
        assert!(!first.same_condition(&gap("kernel-events", SensorReasonCode::DispatchFailed)));
        assert!(!first.same_condition(&reduced("kernel-events", SensorReasonCode::PollFailed)));
    }

    #[test]
    fn degraded_reason_is_a_code_and_findings_are_coverage_gaps_with_scrubbed_detail() {
        assert_eq!(
            degraded_reason(&[SensorReport::new("etw", SensorCoverage::Full)]),
            None
        );
        let report = SensorReport::new(
            "linux-ebpf",
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::PollFailed,
                "read /home/alice/.ssh/id_rsa failed",
            )),
        );
        assert_eq!(
            degraded_reason(std::slice::from_ref(&report)).as_deref(),
            Some("sensor-unavailable:linux-ebpf:poll_failed")
        );
        let finding = report
            .coverage_finding("dev-1", "host", Timestamp::UNIX_EPOCH)
            .expect("gap yields a finding");
        assert_eq!(finding.class, FindingClass::CoverageGap);
        assert_eq!(finding.severity, FindingSeverity::High);
        assert_eq!(finding.title, "sensor-unavailable");
        assert!(finding.summary.starts_with("poll_failed:"));
        assert!(!finding.summary.contains("alice"), "{}", finding.summary);
        assert!(
            SensorReport::new("etw", SensorCoverage::Full)
                .coverage_finding("dev-1", "host", Timestamp::UNIX_EPOCH)
                .is_none()
        );
    }
}
