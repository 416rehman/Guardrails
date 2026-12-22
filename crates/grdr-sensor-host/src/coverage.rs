// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How much of the host each OS sensor can see, reported with stable reason codes so a degraded
//! or unattached sensor never looks like a quiet host.

use grdr_model::FindingSeverity;
use grdr_model::log_safe::sanitize_log_fragment;
pub use grdr_schema::health::SensorReasonCode;
use grdr_schema::health::{HealthCode, SENSOR_REDUCED, SENSOR_UNAVAILABLE};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SensorReason {
    pub code: SensorReasonCode,
    pub detail: String,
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

    /// The registered health condition for coverage below full, `None` at full coverage.
    #[must_use]
    pub const fn health_code(&self) -> Option<HealthCode> {
        match self {
            Self::Full => None,
            Self::Reduced(_) => Some(SENSOR_REDUCED),
            Self::Unavailable(_) => Some(SENSOR_UNAVAILABLE),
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
            && self.coverage.health_code() == other.coverage.health_code()
            && self.coverage.reason().map(|r| r.code) == other.coverage.reason().map(|r| r.code)
    }
}

/// First sensor not at full coverage, formatted as `<health_code>:<source>:<reason_code>`.
#[must_use]
pub fn degraded_reason(reports: &[SensorReport]) -> Option<String> {
    reports.iter().find_map(|report| {
        let code = report.coverage.health_code()?;
        let reason = report.coverage.reason()?;
        Some(format!(
            "{}:{}:{}",
            code.as_str(),
            report.source,
            reason.code.as_str()
        ))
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
}
