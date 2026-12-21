// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How much of the host each OS sensor can see, reported with stable reason codes so a degraded
//! or unattached sensor never looks like a quiet host.

use grdr_model::FindingSeverity;
use grdr_model::log_safe::sanitize_log_fragment;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorReasonCode {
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
    #[cfg(target_os = "linux")]
    NotStartedObserveMode,
    #[cfg(any(target_os = "macos", test))]
    EndpointSecurityNotAttached,
    #[cfg(any(target_os = "macos", test))]
    EndpointSecurityAbiMismatch,
    #[cfg(any(target_os = "macos", test))]
    EndpointSecurityDegraded,
    #[cfg(target_os = "windows")]
    EtwProvidersFailed,
    #[cfg(target_os = "windows")]
    EtwSessionDegraded,
    #[cfg(target_os = "windows")]
    EtwSessionNotRunning,
    #[cfg(target_os = "windows")]
    EtwStartFailed,
    #[cfg(target_os = "windows")]
    WslHostStartFailed,
    #[cfg(target_os = "windows")]
    WslGuestMissing,
    #[cfg(target_os = "windows")]
    WslGuestEventsDropped,
    #[cfg(target_os = "windows")]
    WslGuestRefused,
    PollFailed,
    DispatchFailed,
    #[cfg(unix)]
    AdoptedListenerPathMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorReason {
    pub code: SensorReasonCode,
    pub detail: String,
}

/// Status carries `baseline` beside the code, so a reader decides from the field and never from
/// the code's name.
impl Serialize for SensorReason {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let mut out = serializer.serialize_struct("SensorReason", 3)?;
        out.serialize_field("code", &self.code)?;
        out.serialize_field("detail", &self.detail)?;
        out.serialize_field("baseline", &self.code.is_baseline_gap())?;
        out.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
pub enum SensorCoverage {
    Full,
    Reduced(SensorReason),
    Unavailable(SensorReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SensorReport {
    pub source: String,
    pub coverage: SensorCoverage,
}

impl SensorReasonCode {
    /// Whether this gap is expected on a healthy machine without the optional tier-1 sensor
    /// path, so `grdr doctor` reports it as an advisory instead of a failure. Every code is
    /// classified here, so adding one is a compile error until it is.
    #[must_use]
    pub const fn is_baseline_gap(self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::RingBufferNotAttached | Self::ProcfsPollOnly => true,
            #[cfg(any(target_os = "macos", test))]
            Self::EndpointSecurityNotAttached => true,
            #[cfg(any(target_os = "macos", test))]
            Self::EndpointSecurityAbiMismatch | Self::EndpointSecurityDegraded => false,
            #[cfg(target_os = "windows")]
            Self::EtwSessionDegraded => true,
            #[cfg(target_os = "linux")]
            Self::LimitsUnavailable
            | Self::KernelObjectFailed
            | Self::KernelProgramsSkipped
            | Self::BpfLsmInactive
            | Self::RingBufferDrops
            | Self::SelfProtectionUnavailable
            | Self::FanotifyFailed
            | Self::FanotifyPidsUnmapped
            | Self::DnsFrontFailed
            | Self::CriListingFailed
            | Self::SessionCgroupMarkFailed
            | Self::SeccheckFrontFailed
            | Self::SeccheckDrops
            | Self::SeccheckUnattributed
            | Self::SeccheckUnconnected
            | Self::NotStartedObserveMode => false,
            #[cfg(target_os = "windows")]
            Self::EtwProvidersFailed
            | Self::EtwSessionNotRunning
            | Self::EtwStartFailed
            | Self::WslHostStartFailed
            | Self::WslGuestMissing
            | Self::WslGuestEventsDropped
            | Self::WslGuestRefused => false,
            Self::PollFailed | Self::DispatchFailed => false,
            #[cfg(unix)]
            Self::AdoptedListenerPathMismatch => false,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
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
            #[cfg(target_os = "linux")]
            Self::NotStartedObserveMode => "not_started_observe_mode",
            #[cfg(any(target_os = "macos", test))]
            Self::EndpointSecurityNotAttached => "endpoint_security_not_attached",
            #[cfg(any(target_os = "macos", test))]
            Self::EndpointSecurityAbiMismatch => "endpoint_security_abi_mismatch",
            #[cfg(any(target_os = "macos", test))]
            Self::EndpointSecurityDegraded => "endpoint_security_degraded",
            #[cfg(target_os = "windows")]
            Self::EtwProvidersFailed => "etw_providers_failed",
            #[cfg(target_os = "windows")]
            Self::EtwSessionDegraded => "etw_session_degraded",
            #[cfg(target_os = "windows")]
            Self::EtwSessionNotRunning => "etw_session_not_running",
            #[cfg(target_os = "windows")]
            Self::EtwStartFailed => "etw_start_failed",
            #[cfg(target_os = "windows")]
            Self::WslHostStartFailed => "wsl_host_start_failed",
            #[cfg(target_os = "windows")]
            Self::WslGuestMissing => "wsl_guest_missing",
            #[cfg(target_os = "windows")]
            Self::WslGuestEventsDropped => "wsl_guest_events_dropped",
            #[cfg(target_os = "windows")]
            Self::WslGuestRefused => "wsl_guest_refused",
            Self::PollFailed => "poll_failed",
            Self::DispatchFailed => "dispatch_failed",
            #[cfg(unix)]
            Self::AdoptedListenerPathMismatch => "adopted_listener_path_mismatch",
        }
    }
}

impl SensorReason {
    #[must_use]
    pub fn new(code: SensorReasonCode) -> Self {
        Self {
            code,
            detail: String::new(),
        }
    }

    #[must_use]
    pub fn with_detail(code: SensorReasonCode, detail: &str) -> Self {
        let max_len = detail
            .len()
            .min(grdr_sensor_macos::MAX_DEGRADED_REASON_BYTES);
        Self {
            code,
            detail: sanitize_log_fragment(detail, max_len),
        }
    }
}

impl SensorCoverage {
    #[must_use]
    pub const fn reason(&self) -> Option<&SensorReason> {
        match self {
            Self::Full => None,
            Self::Reduced(reason) | Self::Unavailable(reason) => Some(reason),
        }
    }

    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Reduced(_) => "reduced",
            Self::Unavailable(_) => "unavailable",
        }
    }

    #[must_use]
    pub const fn severity(&self) -> FindingSeverity {
        match self {
            Self::Full | Self::Reduced(_) => FindingSeverity::Medium,
            Self::Unavailable(_) => FindingSeverity::High,
        }
    }
}

impl SensorReport {
    #[must_use]
    pub fn new(source: &str, coverage: SensorCoverage) -> Self {
        Self {
            source: source.to_owned(),
            coverage,
        }
    }

    /// Same source, state and reason code. Free-text detail is ignored so a failure whose error text
    /// varies stays a single condition across polls.
    #[must_use]
    pub fn same_condition(&self, other: &Self) -> bool {
        self.source == other.source
            && self.coverage.label() == other.coverage.label()
            && self.coverage.reason().map(|r| r.code) == other.coverage.reason().map(|r| r.code)
    }

    /// Stable health code for this report, for example `sensor-unavailable`.
    #[must_use]
    pub fn health_code(&self) -> String {
        format!("sensor-{}", self.coverage.label())
    }
}

/// First sensor not at full coverage, formatted as `<health_code>:<source>:<reason_code>`.
#[must_use]
pub fn degraded_reason(reports: &[SensorReport]) -> Option<String> {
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

/// Reports below full coverage absent from `recorded`.
#[must_use]
pub fn unrecorded_gaps<'a>(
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
    fn status_marks_baseline_gaps_by_field() {
        let reason = SensorReason::new(SensorReasonCode::PollFailed);
        let json = serde_json::to_value(&reason).expect("serialize");
        assert_eq!(json["baseline"], false);
        assert!(!SensorReasonCode::DispatchFailed.is_baseline_gap());
        #[cfg(target_os = "linux")]
        assert!(SensorReasonCode::RingBufferNotAttached.is_baseline_gap());
        assert!(SensorReasonCode::EndpointSecurityNotAttached.is_baseline_gap());
        assert!(!SensorReasonCode::EndpointSecurityAbiMismatch.is_baseline_gap());
        assert!(!SensorReasonCode::EndpointSecurityDegraded.is_baseline_gap());
        #[cfg(target_os = "windows")]
        assert!(SensorReasonCode::EtwSessionDegraded.is_baseline_gap());
    }
}
