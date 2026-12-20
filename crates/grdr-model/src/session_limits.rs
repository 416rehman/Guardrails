// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared reader for the `[endpoint.session_join]` limits.

use grdr_schema::limits::{EndpointSessionJoinLimits, embedded_limits};

use crate::error::CodedError;

/// The validated `[endpoint.session_join]` limits, read from the cached embedded limits.
pub fn session_join_limits() -> Result<EndpointSessionJoinLimits, CodedError> {
    let cfg = embedded_limits().map_err(|err| {
        CodedError::new(
            "GRDR-LIMITS-0001",
            format!("failed to load embedded [endpoint.session_join] limits: {err}"),
            "Verify contracts/limits.toml passes grdr-schema validation.",
        )
    })?;
    Ok(cfg.endpoint.session_join.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_limits_carry_the_section_9_attribution_floors() {
        let limits = session_join_limits().expect("embedded limits load");
        assert_eq!(limits.min_attribution_grade_session_exclusive, 1);
        assert_eq!(limits.min_attribution_grade_shared_host, 2);
        assert_eq!(limits.min_attribution_grade_multiplexer, 3);
    }
}
