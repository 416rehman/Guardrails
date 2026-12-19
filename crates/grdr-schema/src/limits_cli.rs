// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[cli]` limits: typed loading and bound validation (GRDR-LIMITS-0001).

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::{CliLimits, LimitsError};

const SECTION: &str = "cli";
const MAX_QUERY_TIMEOUT_MS: u64 = 60_000;
const MAX_BENCH_NS: u64 = 1_000_000_000;
const MAX_BENCH_ITERATIONS: u64 = 1_000_000;
const MAX_CORPUS_MB: u64 = 256;
const MAX_KEY_FILE_BYTES: u64 = 65_536;

pub(crate) fn parse_cli(sections: &SectionMap<'_>) -> Result<CliLimits, LimitsError> {
    Ok(CliLimits {
        lineage_query_timeout_ms: req_u64(sections, SECTION, "lineage_query_timeout_ms")?,
        content_bench_match_p99_ns: req_u64(sections, SECTION, "content_bench_match_p99_ns")?,
        content_bench_miss_p99_ns: req_u64(sections, SECTION, "content_bench_miss_p99_ns")?,
        content_bench_min_iterations: req_usize(sections, SECTION, "content_bench_min_iterations")?,
        content_corpus_max_mb: req_u32(sections, SECTION, "content_corpus_max_mb")?,
        content_sign_key_max_bytes: req_u64(sections, SECTION, "content_sign_key_max_bytes")?,
    })
}

pub(crate) fn validate_cli(cli: &CliLimits) -> Result<(), LimitsError> {
    if !(1..=MAX_QUERY_TIMEOUT_MS).contains(&cli.lineage_query_timeout_ms) {
        return Err(LimitsError::InvalidBound {
            key: format!("{SECTION}.lineage_query_timeout_ms"),
            reason: format!("must be in 1..={MAX_QUERY_TIMEOUT_MS}"),
        });
    }
    for (key, value, max) in [
        (
            "content_bench_match_p99_ns",
            cli.content_bench_match_p99_ns,
            MAX_BENCH_NS,
        ),
        (
            "content_bench_miss_p99_ns",
            cli.content_bench_miss_p99_ns,
            MAX_BENCH_NS,
        ),
        (
            "content_bench_min_iterations",
            u64::try_from(cli.content_bench_min_iterations).unwrap_or(u64::MAX),
            MAX_BENCH_ITERATIONS,
        ),
        (
            "content_corpus_max_mb",
            u64::from(cli.content_corpus_max_mb),
            MAX_CORPUS_MB,
        ),
        (
            "content_sign_key_max_bytes",
            cli.content_sign_key_max_bytes,
            MAX_KEY_FILE_BYTES,
        ),
    ] {
        if !(1..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: format!("{SECTION}.{key}"),
                reason: format!("must be in 1..={max}"),
            });
        }
    }
    Ok(())
}
