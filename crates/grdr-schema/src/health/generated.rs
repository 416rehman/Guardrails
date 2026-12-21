// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// @generated from schema/health.toml. Regenerate with
// `cargo test -p grdr-schema --locked -- --ignored regenerate_health_registry`.

use super::{HealthCode, HealthCondition, HealthScope, HealthSeverity};

pub const SENSOR_REDUCED: HealthCode = HealthCode("sensor-reduced");
pub const SENSOR_UNAVAILABLE: HealthCode = HealthCode("sensor-unavailable");

pub const ALL: &[HealthCondition] = &[
    HealthCondition {
        code: SENSOR_REDUCED,
        severity: HealthSeverity::Warn,
        scopes: &[HealthScope::Collector],
        owner: "design/11",
    },
    HealthCondition {
        code: SENSOR_UNAVAILABLE,
        severity: HealthSeverity::Degraded,
        scopes: &[HealthScope::Collector],
        owner: "design/11",
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorReasonCode {
    AdoptedListenerPathMismatch,
    BpfLsmInactive,
    CriListingFailed,
    DispatchFailed,
    DnsFrontFailed,
    EndpointSecurityAbiMismatch,
    EndpointSecurityDegraded,
    EndpointSecurityNotAttached,
    EtwProvidersFailed,
    EtwSessionDegraded,
    EtwSessionNotRunning,
    EtwStartFailed,
    FanotifyFailed,
    FanotifyPidsUnmapped,
    KernelObjectFailed,
    KernelProgramsSkipped,
    LimitsUnavailable,
    NotStartedObserveMode,
    PollFailed,
    ProcfsPollOnly,
    RingBufferDrops,
    RingBufferNotAttached,
    SeccheckDrops,
    SeccheckFrontFailed,
    SeccheckUnattributed,
    SeccheckUnconnected,
    SelfProtectionUnavailable,
    SessionCgroupMarkFailed,
    WslGuestEventsDropped,
    WslGuestMissing,
    WslGuestRefused,
    WslHostStartFailed,
}

impl SensorReasonCode {
    pub const ALL: &[Self] = &[
        Self::AdoptedListenerPathMismatch,
        Self::BpfLsmInactive,
        Self::CriListingFailed,
        Self::DispatchFailed,
        Self::DnsFrontFailed,
        Self::EndpointSecurityAbiMismatch,
        Self::EndpointSecurityDegraded,
        Self::EndpointSecurityNotAttached,
        Self::EtwProvidersFailed,
        Self::EtwSessionDegraded,
        Self::EtwSessionNotRunning,
        Self::EtwStartFailed,
        Self::FanotifyFailed,
        Self::FanotifyPidsUnmapped,
        Self::KernelObjectFailed,
        Self::KernelProgramsSkipped,
        Self::LimitsUnavailable,
        Self::NotStartedObserveMode,
        Self::PollFailed,
        Self::ProcfsPollOnly,
        Self::RingBufferDrops,
        Self::RingBufferNotAttached,
        Self::SeccheckDrops,
        Self::SeccheckFrontFailed,
        Self::SeccheckUnattributed,
        Self::SeccheckUnconnected,
        Self::SelfProtectionUnavailable,
        Self::SessionCgroupMarkFailed,
        Self::WslGuestEventsDropped,
        Self::WslGuestMissing,
        Self::WslGuestRefused,
        Self::WslHostStartFailed,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdoptedListenerPathMismatch => "adopted_listener_path_mismatch",
            Self::BpfLsmInactive => "bpf_lsm_inactive",
            Self::CriListingFailed => "cri_listing_failed",
            Self::DispatchFailed => "dispatch_failed",
            Self::DnsFrontFailed => "dns_front_failed",
            Self::EndpointSecurityAbiMismatch => "endpoint_security_abi_mismatch",
            Self::EndpointSecurityDegraded => "endpoint_security_degraded",
            Self::EndpointSecurityNotAttached => "endpoint_security_not_attached",
            Self::EtwProvidersFailed => "etw_providers_failed",
            Self::EtwSessionDegraded => "etw_session_degraded",
            Self::EtwSessionNotRunning => "etw_session_not_running",
            Self::EtwStartFailed => "etw_start_failed",
            Self::FanotifyFailed => "fanotify_failed",
            Self::FanotifyPidsUnmapped => "fanotify_pids_unmapped",
            Self::KernelObjectFailed => "kernel_object_failed",
            Self::KernelProgramsSkipped => "kernel_programs_skipped",
            Self::LimitsUnavailable => "limits_unavailable",
            Self::NotStartedObserveMode => "not_started_observe_mode",
            Self::PollFailed => "poll_failed",
            Self::ProcfsPollOnly => "procfs_poll_only",
            Self::RingBufferDrops => "ring_buffer_drops",
            Self::RingBufferNotAttached => "ring_buffer_not_attached",
            Self::SeccheckDrops => "seccheck_drops",
            Self::SeccheckFrontFailed => "seccheck_front_failed",
            Self::SeccheckUnattributed => "seccheck_unattributed",
            Self::SeccheckUnconnected => "seccheck_unconnected",
            Self::SelfProtectionUnavailable => "self_protection_unavailable",
            Self::SessionCgroupMarkFailed => "session_cgroup_mark_failed",
            Self::WslGuestEventsDropped => "wsl_guest_events_dropped",
            Self::WslGuestMissing => "wsl_guest_missing",
            Self::WslGuestRefused => "wsl_guest_refused",
            Self::WslHostStartFailed => "wsl_host_start_failed",
        }
    }
}
