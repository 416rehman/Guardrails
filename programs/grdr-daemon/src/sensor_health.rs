// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Re-exports [`grdr_sensor_host`] coverage types and adds daemon P8 scrubbing plus
//! `CoverageGap` finding conversion on top of them.

use grdr_model::{Finding, FindingClass, FindingLifecycle};
pub(crate) use grdr_sensor_host::{
    SensorCoverage, SensorReason, SensorReasonCode, SensorReport, degraded_reason, unrecorded_gaps,
};
use jiff::Timestamp;

use crate::p8_scrub::scrub_p8_text;

pub(crate) fn scrub_report(report: SensorReport) -> SensorReport {
    let coverage = match report.coverage {
        SensorCoverage::Full => SensorCoverage::Full,
        SensorCoverage::Reduced(reason) => SensorCoverage::Reduced(SensorReason {
            code: reason.code,
            detail: scrub_p8_text(&reason.detail),
        }),
        SensorCoverage::Unavailable(reason) => SensorCoverage::Unavailable(SensorReason {
            code: reason.code,
            detail: scrub_p8_text(&reason.detail),
        }),
    };
    SensorReport::new(&report.source, coverage)
}

pub(crate) fn coverage_finding(
    report: &SensorReport,
    device_id: &str,
    device_name: &str,
    detected_at: Timestamp,
) -> Option<Finding> {
    let code = report.coverage.health_code()?;
    let reason = report.coverage.reason()?;
    let detail = scrub_p8_text(&reason.detail);
    Some(Finding {
        organisation: None,
        id: format!(
            "find-sensor-{}-{}",
            report.source,
            uuid::Uuid::now_v7().simple()
        ),
        session_id: String::new(),
        device_id: device_id.to_owned(),
        device_name: device_name.to_owned(),
        agent_name: String::new(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: report.coverage.severity(),
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: code.as_str().to_owned(),
        summary: format!("{}:{}", reason.code.as_str(), detail),
        target: report.source.clone(),
        detected_at,
    })
}

#[cfg(test)]
mod tests {
    use grdr_model::FindingSeverity;

    use super::*;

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
        let finding = coverage_finding(&report, "dev-1", "host", Timestamp::UNIX_EPOCH)
            .expect("gap yields a finding");
        assert_eq!(finding.class, FindingClass::CoverageGap);
        assert_eq!(finding.severity, FindingSeverity::High);
        assert_eq!(finding.title, "sensor-unavailable");
        assert!(finding.summary.starts_with("poll_failed:"));
        assert!(!finding.summary.contains("alice"), "{}", finding.summary);
        assert!(
            coverage_finding(
                &SensorReport::new("etw", SensorCoverage::Full),
                "dev-1",
                "host",
                Timestamp::UNIX_EPOCH
            )
            .is_none()
        );
    }
}
