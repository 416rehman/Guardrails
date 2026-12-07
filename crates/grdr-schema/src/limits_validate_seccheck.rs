// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The memory budget of the gVisor `seccheck` consumer (`[endpoint.linux_sensor]`).

use crate::limits_types::{EndpointLinuxSensorLimits, LimitsError};
use crate::limits_validate::ensure_le;

/// The bytes one queued or held gVisor action may take: its target and summary as capped by the
/// consumer, and its workload identity.
const SECCHECK_ACTION_BYTES: u64 = 8192;

/// Every connection holds one packet buffer and its held points, and the queue holds the actions
/// the daemon has not drained: together they must fit `seccheck_memory_max_bytes`.
pub(crate) fn validate_seccheck_memory(ls: &EndpointLinuxSensorLimits) -> Result<(), LimitsError> {
    let per_connection = u64::from(ls.seccheck_frame_max_bytes)
        .saturating_add(1)
        .saturating_add(u64::from(ls.seccheck_pending_max).saturating_mul(SECCHECK_ACTION_BYTES));
    let total = u64::from(ls.seccheck_connections_max)
        .saturating_mul(per_connection)
        .saturating_add(u64::from(ls.seccheck_queue_max).saturating_mul(SECCHECK_ACTION_BYTES));
    ensure_le(
        "endpoint.linux_sensor.seccheck_memory_max_bytes (connections x (frame + pending x 8 KiB) + queue x 8 KiB)",
        total,
        ls.seccheck_memory_max_bytes,
    )
}

#[cfg(test)]
mod tests {
    use crate::limits::{load_embedded_limits, validate_limits};

    #[test]
    fn the_seccheck_consumer_must_fit_its_memory_budget() {
        let good = load_embedded_limits().expect("embedded limits");
        assert!(validate_limits(&good).is_ok());
        for grow in [
            |l: &mut crate::limits::LimitsConfig| {
                l.endpoint.linux_sensor.seccheck_connections_max = 1024;
            },
            |l: &mut crate::limits::LimitsConfig| {
                l.endpoint.linux_sensor.seccheck_frame_max_bytes = 1_048_576;
            },
            |l: &mut crate::limits::LimitsConfig| {
                l.endpoint.linux_sensor.seccheck_queue_max = 65_536
            },
            |l: &mut crate::limits::LimitsConfig| {
                l.endpoint.linux_sensor.seccheck_pending_max = 4096
            },
        ] {
            let mut bad = good.clone();
            grow(&mut bad);
            let err = validate_limits(&bad).expect_err("over the budget");
            assert!(err.to_string().contains("seccheck_memory_max_bytes"));
        }
    }
}
