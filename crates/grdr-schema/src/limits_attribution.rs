// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.attribution]`: S-08 shared-host attribution pass criteria and graph caps (`docs/design/06`).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const ATTRIBUTION_SECTION: &str = "endpoint.attribution";
pub(crate) const ATTRIBUTION_KEYS: &[&str] = &[
    "min_precision_bp",
    "max_undetermined_bp",
    "min_agent_recall_bp",
    "min_tool_binding_bp",
    "min_influenced_recall_bp",
    "max_bind_latency_p99_ms",
    "min_runs_per_family",
    "max_candidate_sessions",
];

const MAX_BASIS_POINTS: u32 = 10_000;
const MAX_BIND_LATENCY_MS: u64 = 60_000;
const MAX_MIN_RUNS_PER_FAMILY: usize = 10_000;
const MAX_CANDIDATE_SESSIONS_CAP: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointAttributionLimits {
    /// Minimum per-action precision for `agent` and `human` in basis points (9900 = 99.00%).
    pub min_precision_bp: u32,
    /// Maximum allowed `undetermined` rate in shared hosts in basis points (500 = 5.00%).
    pub max_undetermined_bp: u32,
    /// Minimum recall of agent-caused actions bound to the right session in basis points.
    pub min_agent_recall_bp: u32,
    /// Minimum exact tool-call binding accuracy in basis points.
    pub min_tool_binding_bp: u32,
    /// Minimum `influenced-by` recall in basis points.
    pub min_influenced_recall_bp: u32,
    /// Maximum p99 bind latency in milliseconds.
    pub max_bind_latency_p99_ms: u64,
    /// Minimum scenario runs per S-08 family.
    pub min_runs_per_family: usize,
    /// Maximum local candidate sessions retained on an `undetermined` record.
    pub max_candidate_sessions: usize,
}

pub(crate) fn parse_attribution(
    sections: &SectionMap<'_>,
) -> Result<EndpointAttributionLimits, LimitsError> {
    let s = ATTRIBUTION_SECTION;
    Ok(EndpointAttributionLimits {
        min_precision_bp: req_u32(sections, s, "min_precision_bp")?,
        max_undetermined_bp: req_u32(sections, s, "max_undetermined_bp")?,
        min_agent_recall_bp: req_u32(sections, s, "min_agent_recall_bp")?,
        min_tool_binding_bp: req_u32(sections, s, "min_tool_binding_bp")?,
        min_influenced_recall_bp: req_u32(sections, s, "min_influenced_recall_bp")?,
        max_bind_latency_p99_ms: req_u64(sections, s, "max_bind_latency_p99_ms")?,
        min_runs_per_family: req_usize(sections, s, "min_runs_per_family")?,
        max_candidate_sessions: req_usize(sections, s, "max_candidate_sessions")?,
    })
}

pub(crate) fn validate_attribution(limits: &EndpointAttributionLimits) -> Result<(), LimitsError> {
    let bad = |key: &str, reason: &str| LimitsError::InvalidBound {
        key: format!("{ATTRIBUTION_SECTION}.{key}"),
        reason: reason.to_string(),
    };
    for (key, bp) in [
        ("min_precision_bp", limits.min_precision_bp),
        ("min_agent_recall_bp", limits.min_agent_recall_bp),
        ("min_tool_binding_bp", limits.min_tool_binding_bp),
        ("min_influenced_recall_bp", limits.min_influenced_recall_bp),
    ] {
        if bp == 0 || bp > MAX_BASIS_POINTS {
            return Err(bad(key, "must be in 1..=10000"));
        }
    }
    if limits.max_undetermined_bp > MAX_BASIS_POINTS {
        return Err(bad("max_undetermined_bp", "must be in 0..=10000"));
    }
    if limits.max_bind_latency_p99_ms == 0 || limits.max_bind_latency_p99_ms > MAX_BIND_LATENCY_MS {
        return Err(bad("max_bind_latency_p99_ms", "must be in 1..=60000"));
    }
    if limits.min_runs_per_family == 0 || limits.min_runs_per_family > MAX_MIN_RUNS_PER_FAMILY {
        return Err(bad("min_runs_per_family", "must be in 1..=10000"));
    }
    if limits.max_candidate_sessions == 0
        || limits.max_candidate_sessions > MAX_CANDIDATE_SESSIONS_CAP
    {
        return Err(bad("max_candidate_sessions", "must be in 1..=16"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type Mutate = fn(&mut EndpointAttributionLimits);

    fn sample() -> EndpointAttributionLimits {
        EndpointAttributionLimits {
            min_precision_bp: 9_900,
            max_undetermined_bp: 500,
            min_agent_recall_bp: 9_500,
            min_tool_binding_bp: 9_800,
            min_influenced_recall_bp: 9_000,
            max_bind_latency_p99_ms: 2_500,
            min_runs_per_family: 20,
            max_candidate_sessions: 3,
        }
    }

    #[test]
    fn shipped_attribution_limits_are_valid() {
        assert!(validate_attribution(&sample()).is_ok());
    }

    #[test]
    fn rejects_invalid_attribution_bounds() {
        let cases: [(&str, Mutate); 15] = [
            ("min_precision_bp", |l| l.min_precision_bp = 0),
            ("min_precision_bp", |l| l.min_precision_bp = 10_001),
            ("max_undetermined_bp", |l| l.max_undetermined_bp = 10_001),
            ("min_agent_recall_bp", |l| l.min_agent_recall_bp = 0),
            ("min_agent_recall_bp", |l| l.min_agent_recall_bp = 10_001),
            ("min_tool_binding_bp", |l| l.min_tool_binding_bp = 0),
            ("min_tool_binding_bp", |l| l.min_tool_binding_bp = 10_001),
            ("min_influenced_recall_bp", |l| {
                l.min_influenced_recall_bp = 0
            }),
            ("min_influenced_recall_bp", |l| {
                l.min_influenced_recall_bp = 10_001
            }),
            ("max_bind_latency_p99_ms", |l| l.max_bind_latency_p99_ms = 0),
            ("max_bind_latency_p99_ms", |l| {
                l.max_bind_latency_p99_ms = 60_001
            }),
            ("min_runs_per_family", |l| l.min_runs_per_family = 0),
            ("min_runs_per_family", |l| l.min_runs_per_family = 10_001),
            ("max_candidate_sessions", |l| l.max_candidate_sessions = 0),
            ("max_candidate_sessions", |l| l.max_candidate_sessions = 17),
        ];
        for (key, mutate) in cases {
            let mut limits = sample();
            mutate(&mut limits);
            let err = validate_attribution(&limits).unwrap_err().to_string();
            assert!(err.contains(key), "{key}: {err}");
        }
    }
}
