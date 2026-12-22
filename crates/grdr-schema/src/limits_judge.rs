// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.judge]`: budgets, timeouts, cache bounds and conformance floors (`docs/design/19`).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;
use crate::limits_validate::{bound_err, ensure_le, ensure_positive_u64, ensure_range};

pub(crate) const JUDGE_SECTION: &str = "server.judge";
pub(crate) const JUDGE_KEYS: &[&str] = &[
    "request_timeout_ms",
    "max_timeout_ms",
    "max_output_tokens",
    "max_output_tokens_ceiling",
    "max_batch_size",
    "monthly_token_budget",
    "cache_max_entries_per_org",
    "conformance_min_schema_bps",
    "conformance_min_consistency_bps",
    "conformance_sample_requests",
    "max_raw_json_bytes",
    "max_system_bytes",
    "max_schema_bytes",
    "max_id_bytes",
    "max_model_id_bytes",
    "max_stop_reason_bytes",
    "max_endpoint_url_bytes",
    "max_secret_ref_bytes",
    "max_reason_code_bytes",
    "temperature_max_milli",
    "max_corroborating_signals",
    "pending_lease_ms",
    "response_body_ceiling_factor",
    "max_tracked_budget_orgs",
    "max_json_depth",
    "max_json_items",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerJudgeLimits {
    pub request_timeout_ms: u32,
    pub max_timeout_ms: u32,
    pub max_output_tokens: u32,
    pub max_output_tokens_ceiling: u32,
    pub max_batch_size: usize,
    pub monthly_token_budget: u64,
    pub cache_max_entries_per_org: usize,
    pub conformance_min_schema_bps: u32,
    pub conformance_min_consistency_bps: u32,
    pub conformance_sample_requests: u32,
    pub max_raw_json_bytes: usize,
    pub max_system_bytes: usize,
    pub max_schema_bytes: usize,
    pub max_id_bytes: usize,
    pub max_model_id_bytes: usize,
    pub max_stop_reason_bytes: usize,
    pub max_endpoint_url_bytes: usize,
    pub max_secret_ref_bytes: usize,
    pub max_reason_code_bytes: usize,
    pub temperature_max_milli: u32,
    pub max_corroborating_signals: usize,
    pub pending_lease_ms: u32,
    pub response_body_ceiling_factor: usize,
    pub max_tracked_budget_orgs: usize,
    pub max_json_depth: usize,
    pub max_json_items: usize,
}

pub(crate) fn parse_judge(sections: &SectionMap<'_>) -> Result<ServerJudgeLimits, LimitsError> {
    let s = JUDGE_SECTION;
    Ok(ServerJudgeLimits {
        request_timeout_ms: req_u32(sections, s, "request_timeout_ms")?,
        max_timeout_ms: req_u32(sections, s, "max_timeout_ms")?,
        max_output_tokens: req_u32(sections, s, "max_output_tokens")?,
        max_output_tokens_ceiling: req_u32(sections, s, "max_output_tokens_ceiling")?,
        max_batch_size: req_usize(sections, s, "max_batch_size")?,
        monthly_token_budget: req_u64(sections, s, "monthly_token_budget")?,
        cache_max_entries_per_org: req_usize(sections, s, "cache_max_entries_per_org")?,
        conformance_min_schema_bps: req_u32(sections, s, "conformance_min_schema_bps")?,
        conformance_min_consistency_bps: req_u32(sections, s, "conformance_min_consistency_bps")?,
        conformance_sample_requests: req_u32(sections, s, "conformance_sample_requests")?,
        max_raw_json_bytes: req_usize(sections, s, "max_raw_json_bytes")?,
        max_system_bytes: req_usize(sections, s, "max_system_bytes")?,
        max_schema_bytes: req_usize(sections, s, "max_schema_bytes")?,
        max_id_bytes: req_usize(sections, s, "max_id_bytes")?,
        max_model_id_bytes: req_usize(sections, s, "max_model_id_bytes")?,
        max_stop_reason_bytes: req_usize(sections, s, "max_stop_reason_bytes")?,
        max_endpoint_url_bytes: req_usize(sections, s, "max_endpoint_url_bytes")?,
        max_secret_ref_bytes: req_usize(sections, s, "max_secret_ref_bytes")?,
        max_reason_code_bytes: req_usize(sections, s, "max_reason_code_bytes")?,
        temperature_max_milli: req_u32(sections, s, "temperature_max_milli")?,
        max_corroborating_signals: req_usize(sections, s, "max_corroborating_signals")?,
        pending_lease_ms: req_u32(sections, s, "pending_lease_ms")?,
        response_body_ceiling_factor: req_usize(sections, s, "response_body_ceiling_factor")?,
        max_tracked_budget_orgs: req_usize(sections, s, "max_tracked_budget_orgs")?,
        max_json_depth: req_usize(sections, s, "max_json_depth")?,
        max_json_items: req_usize(sections, s, "max_json_items")?,
    })
}

pub(crate) fn validate_judge(j: &ServerJudgeLimits) -> Result<(), LimitsError> {
    ensure_positive_u64("server.judge.monthly_token_budget", j.monthly_token_budget)?;
    for (k, v, min, max) in [
        (
            "server.judge.request_timeout_ms",
            u64::from(j.request_timeout_ms),
            100,
            600_000,
        ),
        (
            "server.judge.max_timeout_ms",
            u64::from(j.max_timeout_ms),
            100,
            600_000,
        ),
        (
            "server.judge.max_output_tokens",
            u64::from(j.max_output_tokens),
            1,
            65_536,
        ),
        (
            "server.judge.max_output_tokens_ceiling",
            u64::from(j.max_output_tokens_ceiling),
            1,
            65_536,
        ),
        (
            "server.judge.max_batch_size",
            u64::try_from(j.max_batch_size).unwrap_or(u64::MAX),
            1,
            10_000,
        ),
        (
            "server.judge.cache_max_entries_per_org",
            u64::try_from(j.cache_max_entries_per_org).unwrap_or(u64::MAX),
            1,
            1_000_000,
        ),
        (
            "server.judge.conformance_min_schema_bps",
            u64::from(j.conformance_min_schema_bps),
            1,
            10_000,
        ),
        (
            "server.judge.conformance_min_consistency_bps",
            u64::from(j.conformance_min_consistency_bps),
            1,
            10_000,
        ),
        (
            "server.judge.conformance_sample_requests",
            u64::from(j.conformance_sample_requests),
            1,
            10_000,
        ),
        (
            "server.judge.max_raw_json_bytes",
            u64::try_from(j.max_raw_json_bytes).unwrap_or(u64::MAX),
            1_024,
            16_777_216,
        ),
        (
            "server.judge.max_system_bytes",
            u64::try_from(j.max_system_bytes).unwrap_or(u64::MAX),
            256,
            1_048_576,
        ),
        (
            "server.judge.max_schema_bytes",
            u64::try_from(j.max_schema_bytes).unwrap_or(u64::MAX),
            256,
            1_048_576,
        ),
        (
            "server.judge.max_id_bytes",
            u64::try_from(j.max_id_bytes).unwrap_or(u64::MAX),
            16,
            512,
        ),
        (
            "server.judge.max_model_id_bytes",
            u64::try_from(j.max_model_id_bytes).unwrap_or(u64::MAX),
            16,
            1_024,
        ),
        (
            "server.judge.max_stop_reason_bytes",
            u64::try_from(j.max_stop_reason_bytes).unwrap_or(u64::MAX),
            8,
            256,
        ),
        (
            "server.judge.max_endpoint_url_bytes",
            u64::try_from(j.max_endpoint_url_bytes).unwrap_or(u64::MAX),
            32,
            8_192,
        ),
        (
            "server.judge.max_secret_ref_bytes",
            u64::try_from(j.max_secret_ref_bytes).unwrap_or(u64::MAX),
            16,
            1_024,
        ),
        (
            "server.judge.max_reason_code_bytes",
            u64::try_from(j.max_reason_code_bytes).unwrap_or(u64::MAX),
            8,
            256,
        ),
        (
            "server.judge.max_corroborating_signals",
            u64::try_from(j.max_corroborating_signals).unwrap_or(u64::MAX),
            1,
            1_024,
        ),
        (
            "server.judge.pending_lease_ms",
            u64::from(j.pending_lease_ms),
            1_000,
            3_600_000,
        ),
        (
            "server.judge.response_body_ceiling_factor",
            u64::try_from(j.response_body_ceiling_factor).unwrap_or(u64::MAX),
            1,
            16,
        ),
        (
            "server.judge.max_tracked_budget_orgs",
            u64::try_from(j.max_tracked_budget_orgs).unwrap_or(u64::MAX),
            1,
            1_000_000,
        ),
        (
            "server.judge.max_json_depth",
            u64::try_from(j.max_json_depth).unwrap_or(u64::MAX),
            1,
            128,
        ),
        (
            "server.judge.max_json_items",
            u64::try_from(j.max_json_items).unwrap_or(u64::MAX),
            1,
            65_536,
        ),
    ] {
        ensure_range(k, v, min, max)?;
    }
    if j.temperature_max_milli > 2_000 {
        return Err(bound_err(
            "server.judge.temperature_max_milli",
            "must be in 0..=2000",
        ));
    }
    ensure_le(
        "server.judge.request_timeout_ms",
        u64::from(j.request_timeout_ms),
        u64::from(j.max_timeout_ms),
    )?;
    ensure_le(
        "server.judge.max_timeout_ms",
        u64::from(j.max_timeout_ms),
        u64::from(j.pending_lease_ms),
    )?;
    ensure_le(
        "server.judge.max_output_tokens",
        u64::from(j.max_output_tokens),
        u64::from(j.max_output_tokens_ceiling),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{
        EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml, validate_limits,
    };
    use crate::limits_types::LimitsError;

    #[test]
    fn server_judge_limits_parse_and_validate_bounds() {
        let cfg = load_embedded_limits().expect("embedded limits parse");
        let j = &cfg.server.judge;
        assert_eq!(j.request_timeout_ms, 15_000);
        assert_eq!(j.max_timeout_ms, 120_000);
        assert_eq!(j.max_batch_size, 64);
        assert_eq!(j.cache_max_entries_per_org, 10_000);
        assert_eq!(j.conformance_min_schema_bps, 9_900);
        assert_eq!(j.conformance_min_consistency_bps, 9_500);
        assert_eq!(j.conformance_sample_requests, 500);
        assert_eq!(j.pending_lease_ms, 120_000);
        assert_eq!(j.response_body_ceiling_factor, 4);
        assert_eq!(j.max_tracked_budget_orgs, 10_000);
        assert_eq!(j.max_json_depth, 16);
        assert_eq!(j.max_json_items, 4_096);

        let missing = EMBEDDED_LIMITS_TOML.replace("cache_max_entries_per_org = 10000\n", "");
        assert!(matches!(
            parse_limits_toml(&missing),
            Err(LimitsError::MissingKey { key }) if key == "server.judge.cache_max_entries_per_org"
        ));

        let mut bad = cfg.clone();
        bad.server.judge.request_timeout_ms = bad.server.judge.max_timeout_ms + 1;
        assert!(validate_limits(&bad).is_err());

        let mut bad_lease = cfg.clone();
        bad_lease.server.judge.pending_lease_ms = bad_lease.server.judge.max_timeout_ms - 1;
        assert!(validate_limits(&bad_lease).is_err());

        let mut bad_bps = cfg.clone();
        bad_bps.server.judge.conformance_min_schema_bps = 10_001;
        assert!(validate_limits(&bad_bps).is_err());

        let mut zero_cache = cfg;
        zero_cache.server.judge.cache_max_entries_per_org = 0;
        assert!(validate_limits(&zero_cache).is_err());
    }
}
