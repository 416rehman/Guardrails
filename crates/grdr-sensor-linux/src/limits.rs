// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The bounds of `contracts/limits.toml`, read through the typed loader of `grdr-schema`.

use std::sync::OnceLock;

pub use grdr_schema::limits::EndpointLinuxSensorLimits;
use grdr_schema::limits::{LimitsConfig, load_embedded_limits};

use crate::SensorError;

const LIMITS_PATH: &str = "contracts/limits.toml";

static EMBEDDED: OnceLock<Result<LimitsConfig, String>> = OnceLock::new();

pub fn embedded() -> Result<&'static LimitsConfig, SensorError> {
    EMBEDDED
        .get_or_init(|| load_embedded_limits().map_err(|err| err.to_string()))
        .as_ref()
        .map_err(|detail| SensorError::KernelProbe {
            path: LIMITS_PATH.into(),
            detail: detail.clone(),
        })
}

pub fn linux_sensor() -> Result<&'static EndpointLinuxSensorLimits, SensorError> {
    embedded().map(|limits| &limits.endpoint.linux_sensor)
}

/// One `[endpoint.linux_sensor]` bound, or zero when the embedded file cannot be read. Zero admits
/// nothing, so a broken file fails closed; constructors call [`validate_embedded`] first and report
/// the cause.
pub fn sensor_limit(pick: impl FnOnce(&EndpointLinuxSensorLimits) -> u32) -> u32 {
    linux_sensor().map_or(0, pick)
}

/// Like [`sensor_limit`] for a bound the schema types as `usize`.
pub fn sensor_limit_usize(pick: impl FnOnce(&EndpointLinuxSensorLimits) -> usize) -> usize {
    linux_sensor().map_or(0, pick)
}

pub fn validate_embedded() -> Result<(), SensorError> {
    embedded().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_file_parses_and_names_every_capacity() {
        let limits = linux_sensor().expect("embedded limits");
        assert_eq!(limits.dns_map_max_entries, 16_384);
        assert!(limits.ringbuf_size_per_cpu_bytes.is_power_of_two());
    }
}
