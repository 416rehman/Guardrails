// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounds of the telemetry defaults, taken from `contracts/limits.toml`.

use crate::defaults::DefaultsError;
use crate::defaults_types::TelemetryDefaults;
use crate::limits::load_embedded_limits;

pub(crate) fn validate_telemetry(telemetry: &TelemetryDefaults) -> Result<(), DefaultsError> {
    let key = "telemetry.gap_finding_after_s";
    let limits = load_embedded_limits().map_err(|err| DefaultsError::InvalidValue {
        key: key.into(),
        reason: format!("operational limits unavailable: {err}"),
    })?;
    let bounds = &limits.server.ingest;
    let value = u64::from(telemetry.gap_finding_after_s);
    if value < bounds.gap_finding_after_min_s || value > bounds.gap_finding_after_max_s {
        return Err(DefaultsError::InvalidValue {
            key: key.into(),
            reason: format!(
                "must be between {} and {} seconds",
                bounds.gap_finding_after_min_s, bounds.gap_finding_after_max_s
            ),
        });
    }
    Ok(())
}
