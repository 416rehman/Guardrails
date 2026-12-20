// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.session_join]` limits: tracked session capacity, child depth bounds,
//! bounded lineage walk hop caps, and session graph edge capacity.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u8, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const SESSION_JOIN_SECTION: &str = "endpoint.session_join";
pub(crate) const SESSION_JOIN_KEYS: &[&str] = &[
    "max_tracked_sessions",
    "default_child_max_depth",
    "lineage_walk_max_hops",
    "max_graph_edges",
    "min_attribution_grade_session_exclusive",
    "min_attribution_grade_shared_host",
    "min_attribution_grade_multiplexer",
];

/// Operational bounds for session correlation, lifecycle tracking, and bounded lineage walks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSessionJoinLimits {
    /// Maximum tracked sessions retained in the correlation registry or policy state table.
    pub max_tracked_sessions: usize,
    /// Default maximum child-session spawn depth allowed from a root session.
    pub default_child_max_depth: u8,
    /// Maximum edge hops traversed during a bounded ancestor or descendant lineage walk.
    pub lineage_walk_max_hops: usize,
    /// Maximum retained edges in an in-memory session lineage graph.
    pub max_graph_edges: usize,
    /// Default evidence grade an agent needs for `agent` attribution when its catalogue entry
    /// sets no `min_attribution_grade` and its host is session-exclusive.
    pub min_attribution_grade_session_exclusive: u8,
    /// Same default for an agent that runs in a shared host.
    pub min_attribution_grade_shared_host: u8,
    /// Same default for an agent the catalogue marks `multiplexer`.
    pub min_attribution_grade_multiplexer: u8,
}

pub(crate) fn parse_session_join(
    sections: &SectionMap<'_>,
) -> Result<EndpointSessionJoinLimits, LimitsError> {
    let s = SESSION_JOIN_SECTION;
    Ok(EndpointSessionJoinLimits {
        max_tracked_sessions: req_usize(sections, s, "max_tracked_sessions")?,
        default_child_max_depth: req_u8(sections, s, "default_child_max_depth")?,
        lineage_walk_max_hops: req_usize(sections, s, "lineage_walk_max_hops")?,
        max_graph_edges: req_usize(sections, s, "max_graph_edges")?,
        min_attribution_grade_session_exclusive: req_u8(
            sections,
            s,
            "min_attribution_grade_session_exclusive",
        )?,
        min_attribution_grade_shared_host: req_u8(
            sections,
            s,
            "min_attribution_grade_shared_host",
        )?,
        min_attribution_grade_multiplexer: req_u8(
            sections,
            s,
            "min_attribution_grade_multiplexer",
        )?,
    })
}

pub(crate) fn validate_session_join(limits: &EndpointSessionJoinLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        (
            "max_tracked_sessions",
            as_u64(limits.max_tracked_sessions),
            1,
            1_048_576,
        ),
        (
            "default_child_max_depth",
            u64::from(limits.default_child_max_depth),
            1,
            64,
        ),
        (
            "lineage_walk_max_hops",
            as_u64(limits.lineage_walk_max_hops),
            1,
            1_024,
        ),
        (
            "max_graph_edges",
            as_u64(limits.max_graph_edges),
            1,
            1_048_576,
        ),
        (
            "min_attribution_grade_session_exclusive",
            u64::from(limits.min_attribution_grade_session_exclusive),
            1,
            4,
        ),
        (
            "min_attribution_grade_shared_host",
            u64::from(limits.min_attribution_grade_shared_host),
            1,
            4,
        ),
        (
            "min_attribution_grade_multiplexer",
            u64::from(limits.min_attribution_grade_multiplexer),
            1,
            4,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: format!("{SESSION_JOIN_SECTION}.{key}"),
                reason: format!("must be in {min}..={max}"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml};

    #[test]
    fn embedded_session_join_limits_load_and_validate() {
        let cfg = load_embedded_limits().expect("embedded limits parse");
        assert_eq!(cfg.endpoint.session_join.max_tracked_sessions, 4096);
        assert_eq!(cfg.endpoint.session_join.default_child_max_depth, 4);
        assert_eq!(cfg.endpoint.session_join.lineage_walk_max_hops, 32);
        assert_eq!(cfg.endpoint.session_join.max_graph_edges, 8192);
    }

    #[test]
    fn zero_or_oversized_session_join_limits_are_rejected() {
        let mutated = EMBEDDED_LIMITS_TOML
            .replace("default_child_max_depth = 4", "default_child_max_depth = 0");
        assert!(parse_limits_toml(&mutated).is_err());

        let mut limits = load_embedded_limits()
            .expect("embedded limits")
            .endpoint
            .session_join;
        limits.max_tracked_sessions = 0;
        assert!(validate_session_join(&limits).is_err());

        for floor in [0u8, 5] {
            let mut limits = load_embedded_limits()
                .expect("embedded limits")
                .endpoint
                .session_join;
            limits.min_attribution_grade_multiplexer = floor;
            assert!(validate_session_join(&limits).is_err());
        }
    }
}
