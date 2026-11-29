// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

use grdr_schema::limits::{EndpointWindowsSensorLimits, load_embedded_limits};

use crate::WindowsSensorError;

static WINDOWS_SENSOR_LIMITS: OnceLock<Result<EndpointWindowsSensorLimits, String>> =
    OnceLock::new();

/// Operational budgets of the Windows sensor, read from `contracts/limits.toml`.
pub fn windows_sensor_limits() -> Result<&'static EndpointWindowsSensorLimits, WindowsSensorError> {
    WINDOWS_SENSOR_LIMITS
        .get_or_init(|| {
            load_embedded_limits()
                .map(|cfg| cfg.endpoint.windows_sensor)
                .map_err(|err| err.to_string())
        })
        .as_ref()
        .map_err(|detail| WindowsSensorError::Limits(detail.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_embedded_windows_sensor_budgets() {
        let limits = windows_sensor_limits().expect("embedded limits parse");
        assert!(limits.etw_min_buffers <= limits.etw_max_buffers);
        assert!(limits.etw_agent_keys_max > 0);
        assert!(limits.driver_reply_deadline_ms <= limits.driver_reply_deadline_max_ms);
    }
}
