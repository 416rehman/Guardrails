// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.session]`: hot-cache sizes for lineage edges, tracked sessions and engine step
//! counters, and the bounds of the cold copy that spills to the local store (`D-54`, `P15`).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const SESSION_SECTION: &str = "endpoint.session";
pub(crate) const SESSION_KEYS: &[&str] = &[
    "hot_lineage_edges",
    "hot_tracked_sessions",
    "hot_engine_counters",
    "spill_batch",
    "cold_lineage_edges_max",
    "cold_sessions_max",
];

const HOT_CEILING: usize = 1_048_576;
const COLD_CEILING: usize = 16_777_216;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSessionLimits {
    /// Lineage edges the graph keeps in memory before it spills the oldest to the local store.
    pub hot_lineage_edges: usize,
    /// Sessions the registry and the policy engine keep in memory.
    pub hot_tracked_sessions: usize,
    /// Per-session step counters the engine process keeps; the least recently used is dropped.
    pub hot_engine_counters: usize,
    /// Records moved to the local store in one spill, so a full cache does not write per record.
    pub spill_batch: usize,
    /// Spilled lineage edges kept on disk; past this the oldest are deleted.
    pub cold_lineage_edges_max: usize,
    /// Spilled ended sessions kept on disk; past this the oldest are deleted.
    pub cold_sessions_max: usize,
}

pub(crate) fn parse_session(
    sections: &SectionMap<'_>,
) -> Result<EndpointSessionLimits, LimitsError> {
    let s = SESSION_SECTION;
    Ok(EndpointSessionLimits {
        hot_lineage_edges: req_usize(sections, s, "hot_lineage_edges")?,
        hot_tracked_sessions: req_usize(sections, s, "hot_tracked_sessions")?,
        hot_engine_counters: req_usize(sections, s, "hot_engine_counters")?,
        spill_batch: req_usize(sections, s, "spill_batch")?,
        cold_lineage_edges_max: req_usize(sections, s, "cold_lineage_edges_max")?,
        cold_sessions_max: req_usize(sections, s, "cold_sessions_max")?,
    })
}

pub(crate) fn validate_session(limits: &EndpointSessionLimits) -> Result<(), LimitsError> {
    let bad = |key: &str, reason: &str| LimitsError::InvalidBound {
        key: format!("{SESSION_SECTION}.{key}"),
        reason: reason.to_string(),
    };
    for (key, value) in [
        ("hot_lineage_edges", limits.hot_lineage_edges),
        ("hot_tracked_sessions", limits.hot_tracked_sessions),
        ("hot_engine_counters", limits.hot_engine_counters),
    ] {
        if value == 0 || value > HOT_CEILING {
            return Err(bad(key, "must be in 1..=1048576"));
        }
    }
    if limits.spill_batch == 0
        || limits.spill_batch > limits.hot_lineage_edges
        || limits.spill_batch > limits.hot_tracked_sessions
    {
        return Err(bad(
            "spill_batch",
            "must be positive and at most both hot_lineage_edges and hot_tracked_sessions",
        ));
    }
    if limits.cold_lineage_edges_max < limits.hot_lineage_edges
        || limits.cold_lineage_edges_max > COLD_CEILING
    {
        return Err(bad(
            "cold_lineage_edges_max",
            "must be at least hot_lineage_edges and at most 16777216",
        ));
    }
    if limits.cold_sessions_max < limits.hot_tracked_sessions
        || limits.cold_sessions_max > COLD_CEILING
    {
        return Err(bad(
            "cold_sessions_max",
            "must be at least hot_tracked_sessions and at most 16777216",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn embedded() -> EndpointSessionLimits {
        load_embedded_limits()
            .expect("embedded limits parse")
            .endpoint
            .session
    }

    #[test]
    fn embedded_session_limits_validate() {
        validate_session(&embedded()).expect("embedded session limits are valid");
    }

    #[test]
    fn zero_hot_cache_is_rejected() {
        let mut limits = embedded();
        limits.hot_engine_counters = 0;
        assert!(validate_session(&limits).is_err());
    }

    #[test]
    fn spill_batch_larger_than_a_hot_cache_is_rejected() {
        let mut limits = embedded();
        limits.spill_batch = limits.hot_tracked_sessions.saturating_add(1);
        assert!(validate_session(&limits).is_err());
    }

    #[test]
    fn cold_bound_below_hot_cache_is_rejected() {
        let mut limits = embedded();
        limits.cold_sessions_max = limits.hot_tracked_sessions.saturating_sub(1);
        assert!(validate_session(&limits).is_err());
        let mut limits = embedded();
        limits.cold_lineage_edges_max = limits.hot_lineage_edges.saturating_sub(1);
        assert!(validate_session(&limits).is_err());
    }
}
