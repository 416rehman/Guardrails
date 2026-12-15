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
            "endpoint.enrolment.state_reset_request_ttl_s",
            e.state_reset_request_ttl_s,
            60,
            604_800,
        ),
        (
            "endpoint.enrolment.state_reset_request_max_future_s",
            e.state_reset_request_max_future_s,
            0,
            3_600,
        ),
        (
            "endpoint.enrolment.install_mode_max_bytes",
            e.install_mode_max_bytes,
            1_024,
            1_048_576,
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
