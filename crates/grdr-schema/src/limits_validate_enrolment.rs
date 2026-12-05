// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_types::{EndpointEnrolmentLimits, LimitsError};

pub(crate) fn validate_enrolment(e: &EndpointEnrolmentLimits) -> Result<(), LimitsError> {
    for (key, value, min, max) in [
        (
            "endpoint.enrolment.record_max_bytes",
            e.record_max_bytes,
            1_024,
            1_048_576,
        ),
        (
            "endpoint.enrolment.credential_file_max_bytes",
            e.credential_file_max_bytes,
            1_024,
            1_048_576,
        ),
        (
            "endpoint.enrolment.audit_scan_max_bytes",
            e.audit_scan_max_bytes,
            1_048_576,
            268_435_456,
        ),
        (
            "endpoint.enrolment.verify_timeout_ms",
            e.verify_timeout_ms,
            1_000,
            120_000,
        ),
        (
            "endpoint.enrolment.join_timeout_ms",
            e.join_timeout_ms,
            5_000,
            300_000,
        ),
        (
            "endpoint.enrolment.join_checkin_interval_ms",
            e.join_checkin_interval_ms,
            500,
            30_000,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: key.to_owned(),
                reason: format!("must be in [{min}, {max}]"),
            });
        }
    }
    Ok(())
}
