// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.rpc]` limits: the Connect quotas of one principal and of one organisation per
//! `[server.rest]` rate window, the limiter's memory bounds, `Idempotency-Key` bounds, write
//! serialisation, `OperationsService` waits and which job kinds a person may cancel
//! (design/23 sections 3 and 12).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_str, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const RPC_SECTION: &str = "server.rpc";
pub(crate) const RPC_KEYS: &[&str] = &[
    "interactive_per_window",
    "standard_per_window",
    "critical_per_window",
    "bulk_per_window",
    "organisation_per_window",
    "buckets_per_organisation",
    "organisations_tracked",
    "open_organisations_ceiling",
    "write_lock_stripes",
    "idempotency_key_max_chars",
    "idempotency_body_max_bytes",
    "operation_wait_max_ms",
    "operation_wait_poll_ms",
    "operation_waits_per_principal",
    "operation_waits_per_organisation",
    "cancellable_job_kinds",
];

/// Health and ingest have no entry: a liveness probe is never refused, and rate limits throttle
/// callers, never ingest of verdicts, findings or audit (D-68).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRpcLimits {
    pub interactive_per_window: u32,
    pub standard_per_window: u32,
    pub critical_per_window: u32,
    pub bulk_per_window: u32,
    /// Every throttled call of one organisation together, whatever the principal or class.
    pub organisation_per_window: u32,
    /// Principal quotas one organisation keeps; past it the least recently seen one is dropped.
    pub buckets_per_organisation: usize,
    /// Organisations the limiter keeps; past it the least recently seen one is dropped.
    pub organisations_tracked: usize,
    /// Hard ceiling per replica on simultaneously open secondary organisations.
    pub open_organisations_ceiling: usize,
    /// Locks that serialise the mutations of one collection of one organisation.
    pub write_lock_stripes: usize,
    pub idempotency_key_max_chars: usize,
    /// The largest response kept for an `Idempotency-Key` replay.
    pub idempotency_body_max_bytes: usize,
    pub operation_wait_max_ms: u64,
    pub operation_wait_poll_ms: u64,
    pub operation_waits_per_principal: u32,
    pub operation_waits_per_organisation: u32,
    /// Job kinds `CancelOperation` may stop. Every other kind, such as audit and SIEM
    /// delivery, runs to the end (D-68).
    pub cancellable_job_kinds: Vec<String>,
}

pub(crate) fn parse_rpc(sections: &SectionMap<'_>) -> Result<ServerRpcLimits, LimitsError> {
    let s = RPC_SECTION;
    Ok(ServerRpcLimits {
        interactive_per_window: req_u32(sections, s, "interactive_per_window")?,
        standard_per_window: req_u32(sections, s, "standard_per_window")?,
        critical_per_window: req_u32(sections, s, "critical_per_window")?,
        bulk_per_window: req_u32(sections, s, "bulk_per_window")?,
        organisation_per_window: req_u32(sections, s, "organisation_per_window")?,
        buckets_per_organisation: req_usize(sections, s, "buckets_per_organisation")?,
        organisations_tracked: req_usize(sections, s, "organisations_tracked")?,
        open_organisations_ceiling: req_usize(sections, s, "open_organisations_ceiling")?,
        write_lock_stripes: req_usize(sections, s, "write_lock_stripes")?,
        idempotency_key_max_chars: req_usize(sections, s, "idempotency_key_max_chars")?,
        idempotency_body_max_bytes: req_usize(sections, s, "idempotency_body_max_bytes")?,
        operation_wait_max_ms: req_u64(sections, s, "operation_wait_max_ms")?,
        operation_wait_poll_ms: req_u64(sections, s, "operation_wait_poll_ms")?,
        operation_waits_per_principal: req_u32(sections, s, "operation_waits_per_principal")?,
        operation_waits_per_organisation: req_u32(sections, s, "operation_waits_per_organisation")?,
        cancellable_job_kinds: req_str(sections, s, "cancellable_job_kinds")?
            .split(',')
            .map(str::trim)
            .filter(|kind| !kind.is_empty())
            .map(str::to_owned)
            .collect(),
    })
}

pub(crate) fn validate_rpc(rpc: &ServerRpcLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        (
            "interactive_per_window",
            u64::from(rpc.interactive_per_window),
            1,
            1_000_000,
        ),
        (
            "standard_per_window",
            u64::from(rpc.standard_per_window),
            1,
            1_000_000,
        ),
        (
            "critical_per_window",
            u64::from(rpc.critical_per_window),
            1,
            1_000_000,
        ),
        (
            "bulk_per_window",
            u64::from(rpc.bulk_per_window),
            1,
            1_000_000,
        ),
        (
            "organisation_per_window",
            u64::from(rpc.organisation_per_window),
            1,
            100_000_000,
        ),
        (
            "buckets_per_organisation",
            as_u64(rpc.buckets_per_organisation),
            1,
            1_000_000,
        ),
        (
            "organisations_tracked",
            as_u64(rpc.organisations_tracked),
            1,
            10_000_000,
        ),
        (
            "open_organisations_ceiling",
            as_u64(rpc.open_organisations_ceiling),
            1,
            1_024,
        ),
        (
            "write_lock_stripes",
            as_u64(rpc.write_lock_stripes),
            1,
            65_536,
        ),
        (
            "idempotency_key_max_chars",
            as_u64(rpc.idempotency_key_max_chars),
            36,
            1_024,
        ),
        (
            "idempotency_body_max_bytes",
            as_u64(rpc.idempotency_body_max_bytes),
            1_024,
            67_108_864,
        ),
        (
            "operation_wait_poll_ms",
            rpc.operation_wait_poll_ms,
            1,
            60_000,
        ),
        (
            "operation_wait_max_ms",
            rpc.operation_wait_max_ms,
            rpc.operation_wait_poll_ms,
            600_000,
        ),
        (
            "operation_waits_per_principal",
            u64::from(rpc.operation_waits_per_principal),
            1,
            10_000,
        ),
        (
            "operation_waits_per_organisation",
            u64::from(rpc.operation_waits_per_organisation),
            u64::from(rpc.operation_waits_per_principal),
            1_000_000,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(bound(key, &format!("must be in {min}..={max}")));
        }
    }
    if rpc.cancellable_job_kinds.iter().any(|kind| {
        !kind
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    }) {
        return Err(bound(
            "cancellable_job_kinds",
            "must be a comma-separated list of job kinds",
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
        let rpc = shipped();
        assert!(validate_rpc(&rpc).is_ok());
        assert!(
            rpc.cancellable_job_kinds
                .iter()
                .all(|kind| !kind.starts_with("outbox.")),
            "deliveries are never cancellable (D-68)"
        );
    }

    #[test]
    fn each_broken_invariant_is_named_in_the_error() {
        let cases = [
            (
                ServerRpcLimits {
                    critical_per_window: 0,
                    ..shipped()
                },
                "critical_per_window",
            ),
            (
                ServerRpcLimits {
                    operation_wait_poll_ms: 0,
                    ..shipped()
                },
                "operation_wait_poll_ms",
            ),
            (
                ServerRpcLimits {
                    operation_wait_max_ms: 1,
                    operation_wait_poll_ms: 2,
                    ..shipped()
                },
                "operation_wait_max_ms",
            ),
            (
                ServerRpcLimits {
                    operation_waits_per_organisation: 1,
                    operation_waits_per_principal: 2,
                    ..shipped()
                },
                "operation_waits_per_organisation",
            ),
            (
                ServerRpcLimits {
                    cancellable_job_kinds: vec!["a b".into()],
                    ..shipped()
                },
                "cancellable_job_kinds",
            ),
            (
                ServerRpcLimits {
                    open_organisations_ceiling: 0,
                    ..shipped()
                },
                "open_organisations_ceiling",
            ),
        ];
        for (broken, key) in cases {
            let err = validate_rpc(&broken).expect_err(key);
            assert!(err.to_string().contains(key), "{err}");
        }
    }
}
