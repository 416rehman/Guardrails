// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.keys]` limits: KEK cache lifetimes per key mode.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64};
use crate::limits_types::LimitsError;

pub(crate) const KEYS_SECTION: &str = "server.keys";
pub(crate) const KEYS_KEYS: &[&str] = &[
    "operator_soft_ttl_s",
    "operator_hard_ttl_s",
    "customer_soft_ttl_min_s",
    "customer_soft_ttl_max_s",
    "customer_hard_ttl_s",
    "revoked_to_deleting_days",
    "max_root_key_versions",
    "kms_connect_timeout_ms",
    "kms_request_timeout_ms",
    "kms_max_response_bytes",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerKeysLimits {
    pub operator_soft_ttl_s: u64,
    pub operator_hard_ttl_s: u64,
    pub customer_soft_ttl_min_s: u64,
    pub customer_soft_ttl_max_s: u64,
    pub customer_hard_ttl_s: u64,
    pub revoked_to_deleting_days: u32,
    pub max_root_key_versions: u32,
    pub kms_connect_timeout_ms: u64,
    pub kms_request_timeout_ms: u64,
    pub kms_max_response_bytes: u64,
}

pub(crate) fn parse_keys(sections: &SectionMap<'_>) -> Result<ServerKeysLimits, LimitsError> {
    let s = KEYS_SECTION;
    Ok(ServerKeysLimits {
        operator_soft_ttl_s: req_u64(sections, s, "operator_soft_ttl_s")?,
        operator_hard_ttl_s: req_u64(sections, s, "operator_hard_ttl_s")?,
        customer_soft_ttl_min_s: req_u64(sections, s, "customer_soft_ttl_min_s")?,
        customer_soft_ttl_max_s: req_u64(sections, s, "customer_soft_ttl_max_s")?,
        customer_hard_ttl_s: req_u64(sections, s, "customer_hard_ttl_s")?,
        revoked_to_deleting_days: req_u32(sections, s, "revoked_to_deleting_days")?,
        max_root_key_versions: req_u32(sections, s, "max_root_key_versions")?,
        kms_connect_timeout_ms: req_u64(sections, s, "kms_connect_timeout_ms")?,
        kms_request_timeout_ms: req_u64(sections, s, "kms_request_timeout_ms")?,
        kms_max_response_bytes: req_u64(sections, s, "kms_max_response_bytes")?,
    })
}

pub(crate) fn validate_keys(k: &ServerKeysLimits) -> Result<(), LimitsError> {
    let ordered = [
        (
            "operator_soft_ttl_s",
            k.operator_soft_ttl_s,
            k.operator_hard_ttl_s,
        ),
        (
            "customer_soft_ttl_min_s",
            k.customer_soft_ttl_min_s,
            k.customer_soft_ttl_max_s,
        ),
        (
            "customer_soft_ttl_max_s",
            k.customer_soft_ttl_max_s,
            k.customer_hard_ttl_s,
        ),
    ];
    for (key, lower, upper) in ordered {
        if lower == 0 || lower > upper {
            return Err(LimitsError::InvalidBound {
                key: format!("{KEYS_SECTION}.{key}"),
                reason: "must be positive and not exceed the next lifetime".into(),
            });
        }
    }
    if k.revoked_to_deleting_days == 0 {
        return Err(LimitsError::InvalidBound {
            key: format!("{KEYS_SECTION}.revoked_to_deleting_days"),
            reason: "must be positive".into(),
        });
    }
    if !(2..=1_000).contains(&k.max_root_key_versions) {
        return Err(LimitsError::InvalidBound {
            key: format!("{KEYS_SECTION}.max_root_key_versions"),
            reason: "must be in 2..=1000".into(),
        });
    }
    for (key, value, min, max) in [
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
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: format!("{KEYS_SECTION}.{key}"),
                reason: format!("must be in {min}..={max}"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    #[test]
    fn soft_lifetime_may_not_exceed_hard_lifetime() {
        let mut keys = load_embedded_limits().unwrap().server.keys;
        assert!(validate_keys(&keys).is_ok());
        keys.customer_soft_ttl_max_s = keys.customer_hard_ttl_s.saturating_add(1);
        assert!(validate_keys(&keys).is_err());
        keys = load_embedded_limits().unwrap().server.keys;
        keys.max_root_key_versions = 1;
        assert!(validate_keys(&keys).is_err());
    }
}
