// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.rpc]` limits: how many calls one principal of one organisation may make to the
//! methods of each rate class in one `[server.rest]` rate window, and how long and how often
//! `OperationsService/WaitOperation` waits (design/23 sections 3 and 12).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64};
use crate::limits_types::LimitsError;

pub(crate) const RPC_SECTION: &str = "server.rpc";
pub(crate) const RPC_KEYS: &[&str] = &[
    "interactive_per_window",
    "standard_per_window",
    "critical_per_window",
    "bulk_per_window",
    "operation_wait_max_ms",
    "operation_wait_poll_ms",
];

/// Health and ingest have no entry: a liveness probe is never refused, and rate limits throttle
/// callers, never ingest of verdicts, findings or audit (D-68).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRpcLimits {
    pub interactive_per_window: u32,
    pub standard_per_window: u32,
    pub critical_per_window: u32,
    pub bulk_per_window: u32,
    pub operation_wait_max_ms: u64,
    pub operation_wait_poll_ms: u64,
}

pub(crate) fn parse_rpc(sections: &SectionMap<'_>) -> Result<ServerRpcLimits, LimitsError> {
    let s = RPC_SECTION;
    Ok(ServerRpcLimits {
        interactive_per_window: req_u32(sections, s, "interactive_per_window")?,
        standard_per_window: req_u32(sections, s, "standard_per_window")?,
        critical_per_window: req_u32(sections, s, "critical_per_window")?,
        bulk_per_window: req_u32(sections, s, "bulk_per_window")?,
        operation_wait_max_ms: req_u64(sections, s, "operation_wait_max_ms")?,
        operation_wait_poll_ms: req_u64(sections, s, "operation_wait_poll_ms")?,
    })
}

pub(crate) fn validate_rpc(rpc: &ServerRpcLimits) -> Result<(), LimitsError> {
    for (key, value) in [
        ("interactive_per_window", rpc.interactive_per_window),
        ("standard_per_window", rpc.standard_per_window),
        ("critical_per_window", rpc.critical_per_window),
        ("bulk_per_window", rpc.bulk_per_window),
    ] {
        if !(1..=1_000_000).contains(&value) {
            return Err(bound(key, "must be in 1..=1000000"));
        }
    }
    if !(1..=60_000).contains(&rpc.operation_wait_poll_ms) {
        return Err(bound("operation_wait_poll_ms", "must be in 1..=60000"));
    }
    if rpc.operation_wait_max_ms < rpc.operation_wait_poll_ms || rpc.operation_wait_max_ms > 600_000
    {
        return Err(bound(
            "operation_wait_max_ms",
            "must be at least operation_wait_poll_ms and at most 600000",
        ));
    }
    Ok(())
}

fn bound(key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: format!("{RPC_SECTION}.{key}"),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn shipped() -> ServerRpcLimits {
        load_embedded_limits().expect("embedded limits").server.rpc
    }

    #[test]
    fn shipped_values_hold_the_invariants() {
        assert!(validate_rpc(&shipped()).is_ok());
    }

    #[test]
    fn each_broken_invariant_is_named_in_the_error() {
        let zero_class = ServerRpcLimits {
            critical_per_window: 0,
            ..shipped()
        };
        let zero_poll = ServerRpcLimits {
            operation_wait_poll_ms: 0,
            ..shipped()
        };
        let wait_below_poll = ServerRpcLimits {
            operation_wait_max_ms: 1,
            operation_wait_poll_ms: 2,
            ..shipped()
        };
        for (broken, key) in [
            (zero_class, "critical_per_window"),
            (zero_poll, "operation_wait_poll_ms"),
            (wait_below_poll, "operation_wait_max_ms"),
        ] {
            let err = validate_rpc(&broken).expect_err(key);
            assert!(err.to_string().contains(key), "{err}");
        }
    }
}
