// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[updater]` limits: signed payload size, rollout admission delay and sketch bucket cap.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const UPDATER_SECTION: &str = "updater";

pub(crate) const UPDATER_KEYS: &[&str] = &[
    "dsse_max_payload_bytes",
    "dsse_max_signatures",
    "self_hosted_min_delay_hours",
    "self_hosted_jitter_hours",
    "ddsketch_max_buckets",
    "max_slot_journal_bytes",
    "max_tuf_journal_bytes",
    "max_cohort_journal_bytes",
    "max_failed_config_history",
    "max_compat_matrix_bytes",
    "max_tuf_clock_skew_s",
    "cdn_lag_warn_s",
    "max_cdn_lag_s",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterLimits {
    pub dsse_max_payload_bytes: usize,
    pub dsse_max_signatures: usize,
    pub self_hosted_min_delay_hours: u64,
    pub self_hosted_jitter_hours: u64,
    pub ddsketch_max_buckets: usize,
    pub max_slot_journal_bytes: u64,
    pub max_tuf_journal_bytes: u64,
    pub max_cohort_journal_bytes: u64,
    pub max_failed_config_history: usize,
    pub max_compat_matrix_bytes: u64,
    pub max_tuf_clock_skew_s: u64,
    pub cdn_lag_warn_s: u64,
    pub max_cdn_lag_s: u64,
}

pub(crate) fn parse_updater(sections: &SectionMap<'_>) -> Result<UpdaterLimits, LimitsError> {
    let s = UPDATER_SECTION;
    Ok(UpdaterLimits {
        dsse_max_payload_bytes: req_usize(sections, s, "dsse_max_payload_bytes")?,
        dsse_max_signatures: req_usize(sections, s, "dsse_max_signatures")?,
        self_hosted_min_delay_hours: req_u64(sections, s, "self_hosted_min_delay_hours")?,
        self_hosted_jitter_hours: req_u64(sections, s, "self_hosted_jitter_hours")?,
        ddsketch_max_buckets: req_usize(sections, s, "ddsketch_max_buckets")?,
        max_slot_journal_bytes: req_u64(sections, s, "max_slot_journal_bytes")?,
        max_tuf_journal_bytes: req_u64(sections, s, "max_tuf_journal_bytes")?,
        max_cohort_journal_bytes: req_u64(sections, s, "max_cohort_journal_bytes")?,
        max_failed_config_history: req_usize(sections, s, "max_failed_config_history")?,
        max_compat_matrix_bytes: req_u64(sections, s, "max_compat_matrix_bytes")?,
        max_tuf_clock_skew_s: req_u64(sections, s, "max_tuf_clock_skew_s")?,
        cdn_lag_warn_s: req_u64(sections, s, "cdn_lag_warn_s")?,
        max_cdn_lag_s: req_u64(sections, s, "max_cdn_lag_s")?,
    })
}

pub(crate) fn validate_updater(l: &UpdaterLimits) -> Result<(), LimitsError> {
    let positive = [
        (
            "updater.dsse_max_payload_bytes",
            u64::try_from(l.dsse_max_payload_bytes).unwrap_or(u64::MAX),
        ),
        (
            "updater.dsse_max_signatures",
            u64::try_from(l.dsse_max_signatures).unwrap_or(u64::MAX),
        ),
        (
            "updater.ddsketch_max_buckets",
            u64::try_from(l.ddsketch_max_buckets).unwrap_or(u64::MAX),
        ),
        ("updater.max_slot_journal_bytes", l.max_slot_journal_bytes),
        ("updater.max_tuf_journal_bytes", l.max_tuf_journal_bytes),
        (
            "updater.max_cohort_journal_bytes",
            l.max_cohort_journal_bytes,
        ),
        (
            "updater.max_failed_config_history",
            u64::try_from(l.max_failed_config_history).unwrap_or(u64::MAX),
        ),
        ("updater.max_compat_matrix_bytes", l.max_compat_matrix_bytes),
        ("updater.max_tuf_clock_skew_s", l.max_tuf_clock_skew_s),
        ("updater.cdn_lag_warn_s", l.cdn_lag_warn_s),
        ("updater.max_cdn_lag_s", l.max_cdn_lag_s),
    ];
    for (key, value) in positive {
        if value == 0 {
            return Err(LimitsError::InvalidBound {
                key: key.to_owned(),
                reason: "must be > 0".into(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml};

    #[test]
    fn embedded_updater_limits_load() {
        let limits = load_embedded_limits().unwrap().updater;
        assert!(limits.dsse_max_payload_bytes > 0 && limits.ddsketch_max_buckets > 0);
    }

    #[test]
    fn zero_bucket_cap_is_rejected() {
        let src =
            EMBEDDED_LIMITS_TOML.replace("ddsketch_max_buckets = 512", "ddsketch_max_buckets = 0");
        let err = parse_limits_toml(&src).unwrap_err().to_string();
        assert!(err.contains("updater.ddsketch_max_buckets"), "{err}");
    }
}
