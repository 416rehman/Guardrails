// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.keys]` limits: KEK cache lifetimes per key mode, background refresh and the
//! per-process KMS client budget.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64};
use crate::limits_types::LimitsError;

pub(crate) const KEYS_SECTION: &str = "server.keys";
pub(crate) const KEYS_KEYS: &[&str] = &[
    "operator_soft_ttl_min_s",
    "operator_soft_ttl_max_s",
    "operator_hard_ttl_s",
    "customer_soft_ttl_min_s",
    "customer_soft_ttl_max_s",
    "customer_hard_ttl_s",
    "revoked_to_deleting_days",
    "max_root_key_versions",
    "kek_cache_max_entries",
    "kek_maintenance_interval_s",
    "kek_refresh_concurrency",
    "kms_calls_per_s",
    "kms_burst",
    "kms_client_threads",
    "kms_connect_timeout_ms",
    "kms_request_timeout_ms",
    "kms_max_response_bytes",
    "max_deployment_id_bytes",
    "max_deployment_key_set_bytes",
    "kms_rotation_timeout_s",
    "kms_rotation_poll_ms",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerKeysLimits {
    pub operator_soft_ttl_min_s: u64,
    pub operator_soft_ttl_max_s: u64,
    pub operator_hard_ttl_s: u64,
    pub customer_soft_ttl_min_s: u64,
    pub customer_soft_ttl_max_s: u64,
    pub customer_hard_ttl_s: u64,
    pub revoked_to_deleting_days: u32,
    pub max_root_key_versions: u32,
    pub kek_cache_max_entries: u32,
    pub kek_maintenance_interval_s: u64,
    pub kek_refresh_concurrency: u32,
    pub kms_calls_per_s: u32,
    pub kms_burst: u32,
    pub kms_client_threads: u32,
    pub kms_connect_timeout_ms: u64,
    pub kms_request_timeout_ms: u64,
    pub kms_max_response_bytes: u64,
    pub max_deployment_id_bytes: u64,
    pub max_deployment_key_set_bytes: u64,
    pub kms_rotation_timeout_s: u64,
    pub kms_rotation_poll_ms: u64,
}

pub(crate) fn parse_keys(sections: &SectionMap<'_>) -> Result<ServerKeysLimits, LimitsError> {
    let s = KEYS_SECTION;
    Ok(ServerKeysLimits {
        operator_soft_ttl_min_s: req_u64(sections, s, "operator_soft_ttl_min_s")?,
        operator_soft_ttl_max_s: req_u64(sections, s, "operator_soft_ttl_max_s")?,
        operator_hard_ttl_s: req_u64(sections, s, "operator_hard_ttl_s")?,
        customer_soft_ttl_min_s: req_u64(sections, s, "customer_soft_ttl_min_s")?,
        customer_soft_ttl_max_s: req_u64(sections, s, "customer_soft_ttl_max_s")?,
        customer_hard_ttl_s: req_u64(sections, s, "customer_hard_ttl_s")?,
        revoked_to_deleting_days: req_u32(sections, s, "revoked_to_deleting_days")?,
        max_root_key_versions: req_u32(sections, s, "max_root_key_versions")?,
        kek_cache_max_entries: req_u32(sections, s, "kek_cache_max_entries")?,
        kek_maintenance_interval_s: req_u64(sections, s, "kek_maintenance_interval_s")?,
        kek_refresh_concurrency: req_u32(sections, s, "kek_refresh_concurrency")?,
        kms_calls_per_s: req_u32(sections, s, "kms_calls_per_s")?,
        kms_burst: req_u32(sections, s, "kms_burst")?,
        kms_client_threads: req_u32(sections, s, "kms_client_threads")?,
        kms_connect_timeout_ms: req_u64(sections, s, "kms_connect_timeout_ms")?,
        kms_request_timeout_ms: req_u64(sections, s, "kms_request_timeout_ms")?,
        kms_max_response_bytes: req_u64(sections, s, "kms_max_response_bytes")?,
        max_deployment_id_bytes: req_u64(sections, s, "max_deployment_id_bytes")?,
        max_deployment_key_set_bytes: req_u64(sections, s, "max_deployment_key_set_bytes")?,
        kms_rotation_timeout_s: req_u64(sections, s, "kms_rotation_timeout_s")?,
        kms_rotation_poll_ms: req_u64(sections, s, "kms_rotation_poll_ms")?,
    })
}

pub(crate) fn validate_keys(k: &ServerKeysLimits) -> Result<(), LimitsError> {
    validate_lifetimes(
        "operator",
        k.operator_soft_ttl_min_s,
        k.operator_soft_ttl_max_s,
        k.operator_hard_ttl_s,
        k.kek_maintenance_interval_s,
    )?;
    validate_lifetimes(
        "customer",
        k.customer_soft_ttl_min_s,
        k.customer_soft_ttl_max_s,
        k.customer_hard_ttl_s,
        k.kek_maintenance_interval_s,
    )?;
    if k.kms_burst < k.kms_calls_per_s {
        return Err(bound("kms_burst", "must be at least kms_calls_per_s"));
    }
    if k.kms_rotation_poll_ms > k.kms_rotation_timeout_s.saturating_mul(1_000) {
        return Err(bound(
            "kms_rotation_poll_ms",
            "must not exceed kms_rotation_timeout_s",
        ));
    }
    if !(2..=1_000).contains(&k.max_root_key_versions) {
        return Err(bound("max_root_key_versions", "must be in 2..=1000"));
    }
    for (key, value, min, max) in [
        (
            "revoked_to_deleting_days",
            u64::from(k.revoked_to_deleting_days),
            1,
            3_650,
        ),
        (
            "kek_cache_max_entries",
            u64::from(k.kek_cache_max_entries),
            16,
            10_000_000,
        ),
        (
            "kek_maintenance_interval_s",
            k.kek_maintenance_interval_s,
            1,
            3_600,
        ),
        (
            "kek_refresh_concurrency",
            u64::from(k.kek_refresh_concurrency),
            1,
            256,
        ),
        (
            "kms_calls_per_s",
            u64::from(k.kms_calls_per_s),
            1,
            1_000_000,
        ),
        ("kms_burst", u64::from(k.kms_burst), 1, 10_000_000),
        ("kms_client_threads", u64::from(k.kms_client_threads), 1, 64),
        (
            "kms_connect_timeout_ms",
            k.kms_connect_timeout_ms,
            100,
            60_000,
        ),
        (
            "kms_request_timeout_ms",
            k.kms_request_timeout_ms,
            100,
            120_000,
        ),
        (
            "kms_max_response_bytes",
            k.kms_max_response_bytes,
            1_024,
            1_048_576,
        ),
        (
            "max_deployment_id_bytes",
            k.max_deployment_id_bytes,
            16,
            4_096,
        ),
        (
            "max_deployment_key_set_bytes",
            k.max_deployment_key_set_bytes,
            4_096,
            1_048_576,
        ),
        (
            "kms_rotation_timeout_s",
            k.kms_rotation_timeout_s,
            10,
            3_600,
        ),
        ("kms_rotation_poll_ms", k.kms_rotation_poll_ms, 100, 60_000),
    ] {
        if !(min..=max).contains(&value) {
            return Err(bound(key, &format!("must be in {min}..={max}")));
        }
    }
    Ok(())
}

/// `0 < soft_min <= soft_max` and the hard lifetime leaves at least one maintenance pass
/// after the latest soft expiry, so every key gets a refresh attempt before it stops.
fn validate_lifetimes(
    mode: &str,
    soft_min: u64,
    soft_max: u64,
    hard: u64,
    interval: u64,
) -> Result<(), LimitsError> {
    if soft_min == 0 || soft_min > soft_max {
        return Err(bound(
            &format!("{mode}_soft_ttl_min_s"),
            "must be positive and not exceed the soft maximum",
        ));
    }
    if soft_max.saturating_add(interval) > hard {
        return Err(bound(
            &format!("{mode}_soft_ttl_max_s"),
            "plus kek_maintenance_interval_s must not exceed the hard lifetime",
        ));
    }
    Ok(())
}

fn bound(key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: format!("{KEYS_SECTION}.{key}"),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn shipped() -> ServerKeysLimits {
        load_embedded_limits().unwrap().server.keys
    }

    #[test]
    fn shipped_limits_are_valid() {
        assert!(validate_keys(&shipped()).is_ok());
    }

    #[test]
    fn soft_lifetime_leaves_a_refresh_window_before_the_hard_lifetime() {
        let mut keys = shipped();
        keys.customer_soft_ttl_max_s = keys.customer_hard_ttl_s;
        assert!(validate_keys(&keys).is_err());
        let mut keys = shipped();
        keys.operator_soft_ttl_max_s = keys.operator_hard_ttl_s;
        assert!(validate_keys(&keys).is_err());
        let mut keys = shipped();
        keys.customer_soft_ttl_min_s = keys.customer_soft_ttl_max_s.saturating_add(1);
        assert!(validate_keys(&keys).is_err());
    }

    #[test]
    fn rejects_out_of_range_budgets() {
        let mut keys = shipped();
        keys.max_root_key_versions = 1;
        assert!(validate_keys(&keys).is_err());
        let mut keys = shipped();
        keys.kms_burst = keys.kms_calls_per_s.saturating_sub(1);
        assert!(validate_keys(&keys).is_err());
        let mut keys = shipped();
        keys.kms_client_threads = 0;
        assert!(validate_keys(&keys).is_err());
        let mut keys = shipped();
        keys.kms_rotation_timeout_s = 10;
        keys.kms_rotation_poll_ms = 10_001;
        assert!(validate_keys(&keys).is_err());
    }
}
