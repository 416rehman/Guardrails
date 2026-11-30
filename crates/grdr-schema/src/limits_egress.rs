// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[egress.delivery]`: timeouts, caps and override bounds of the outbound delivery transport.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u8, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const EGRESS_DELIVERY_SECTION: &str = "egress.delivery";
pub(crate) const EGRESS_DELIVERY_KEYS: &[&str] = &[
    "request_timeout_ms",
    "smtp_timeout_ms",
    "min_timeout_ms",
    "max_timeout_ms",
    "max_response_bytes",
    "max_allowed_internal_ranges",
    "min_allowed_range_prefix_v4",
    "min_allowed_range_prefix_v6",
];

const FLOOR_TIMEOUT_MS: u64 = 100;
const CEILING_TIMEOUT_MS: u64 = 600_000;
const CEILING_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const CEILING_ALLOWED_RANGES: usize = 1024;
const IPV4_BITS: u8 = 32;
const IPV6_BITS: u8 = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLimits {
    pub delivery: EgressDeliveryLimits,
}

/// Bounds of every outgoing delivery: SIEM exports, chat, paging, webhooks and mail. An
/// organisation may override the timeouts inside `min_timeout_ms..=max_timeout_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDeliveryLimits {
    /// Default budget for DNS, connect, request and response of one HTTP or syslog delivery.
    pub request_timeout_ms: u64,
    /// Default budget for DNS, connect and each command of one SMTP session.
    pub smtp_timeout_ms: u64,
    pub min_timeout_ms: u64,
    pub max_timeout_ms: u64,
    /// Largest response body read back from a destination.
    pub max_response_bytes: usize,
    /// Most internal address ranges an organisation may allow.
    pub max_allowed_internal_ranges: usize,
    /// Shortest IPv4 prefix an allowed internal range may have.
    pub min_allowed_range_prefix_v4: u8,
    /// Shortest IPv6 prefix an allowed internal range may have.
    pub min_allowed_range_prefix_v6: u8,
}

pub(crate) fn parse_egress(sections: &SectionMap<'_>) -> Result<EgressLimits, LimitsError> {
    let s = EGRESS_DELIVERY_SECTION;
    Ok(EgressLimits {
        delivery: EgressDeliveryLimits {
            request_timeout_ms: req_u64(sections, s, "request_timeout_ms")?,
            smtp_timeout_ms: req_u64(sections, s, "smtp_timeout_ms")?,
            min_timeout_ms: req_u64(sections, s, "min_timeout_ms")?,
            max_timeout_ms: req_u64(sections, s, "max_timeout_ms")?,
            max_response_bytes: req_usize(sections, s, "max_response_bytes")?,
            max_allowed_internal_ranges: req_usize(sections, s, "max_allowed_internal_ranges")?,
            min_allowed_range_prefix_v4: req_u8(sections, s, "min_allowed_range_prefix_v4")?,
            min_allowed_range_prefix_v6: req_u8(sections, s, "min_allowed_range_prefix_v6")?,
        },
    })
}

pub(crate) fn validate_egress(e: &EgressLimits) -> Result<(), LimitsError> {
    let d = &e.delivery;
    if d.min_timeout_ms < FLOOR_TIMEOUT_MS
        || d.max_timeout_ms > CEILING_TIMEOUT_MS
        || d.min_timeout_ms > d.max_timeout_ms
    {
        return Err(bound(
            "egress.delivery.min_timeout_ms",
            &format!(
                "must satisfy {FLOOR_TIMEOUT_MS} <= min_timeout_ms <= max_timeout_ms <= {CEILING_TIMEOUT_MS}"
            ),
        ));
    }
    for (key, value) in [
        ("egress.delivery.request_timeout_ms", d.request_timeout_ms),
        ("egress.delivery.smtp_timeout_ms", d.smtp_timeout_ms),
    ] {
        if !(d.min_timeout_ms..=d.max_timeout_ms).contains(&value) {
            return Err(bound(key, "must lie in min_timeout_ms..=max_timeout_ms"));
        }
    }
    if !(1..=CEILING_RESPONSE_BYTES).contains(&d.max_response_bytes) {
        return Err(bound(
            "egress.delivery.max_response_bytes",
            &format!("must be in 1..={CEILING_RESPONSE_BYTES}"),
        ));
    }
    if !(1..=CEILING_ALLOWED_RANGES).contains(&d.max_allowed_internal_ranges) {
        return Err(bound(
            "egress.delivery.max_allowed_internal_ranges",
            &format!("must be in 1..={CEILING_ALLOWED_RANGES}"),
        ));
    }
    if !(1..=IPV4_BITS).contains(&d.min_allowed_range_prefix_v4) {
        return Err(bound(
            "egress.delivery.min_allowed_range_prefix_v4",
            &format!("must be in 1..={IPV4_BITS}"),
        ));
    }
    if !(1..=IPV6_BITS).contains(&d.min_allowed_range_prefix_v6) {
        return Err(bound(
            "egress.delivery.min_allowed_range_prefix_v6",
            &format!("must be in 1..={IPV6_BITS}"),
        ));
    }
    Ok(())
}

fn bound(key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use crate::limits::{LimitsConfig, load_embedded_limits, validate_limits};

    #[test]
    fn egress_delivery_limits_are_bounded_and_cross_checked() {
        let good = load_embedded_limits().expect("embedded limits");
        assert_eq!(good.egress.delivery.request_timeout_ms, 10_000);
        for mutate in [
            |l: &mut LimitsConfig| l.egress.delivery.min_timeout_ms = 1,
            |l: &mut LimitsConfig| l.egress.delivery.max_timeout_ms = 3_600_000,
            |l: &mut LimitsConfig| l.egress.delivery.request_timeout_ms = 999_999,
            |l: &mut LimitsConfig| l.egress.delivery.smtp_timeout_ms = 0,
            |l: &mut LimitsConfig| l.egress.delivery.max_response_bytes = 0,
            |l: &mut LimitsConfig| l.egress.delivery.max_allowed_internal_ranges = 0,
            |l: &mut LimitsConfig| l.egress.delivery.min_allowed_range_prefix_v4 = 33,
            |l: &mut LimitsConfig| l.egress.delivery.min_allowed_range_prefix_v6 = 0,
        ] {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert!(validate_limits(&bad).is_err());
        }
    }
}
