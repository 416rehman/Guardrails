// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.rest]` limits: typed loading and bound validation (GRDR-LIMITS-0001).

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::{LimitsError, ServerIngestLimits, ServerMcpLimits, ServerRestLimits};

const SECTION: &str = "server.rest";
const MCP_SECTION: &str = "server.mcp";

pub(crate) fn parse_rest(sections: &SectionMap<'_>) -> Result<ServerRestLimits, LimitsError> {
    Ok(ServerRestLimits {
        rate_limit_default_per_min: req_u32(sections, SECTION, "rate_limit_default_per_min")?,
        rate_limit_window_secs: req_u64(sections, SECTION, "rate_limit_window_secs")?,
        rate_limit_burst: req_u32(sections, SECTION, "rate_limit_burst")?,
        rate_limit_buckets: req_usize(sections, SECTION, "rate_limit_buckets")?,
        page_size_default: req_u32(sections, SECTION, "page_size_default")?,
        page_size_max: req_u32(sections, SECTION, "page_size_max")?,
        shed_bulk_percent: req_u32(sections, SECTION, "shed_bulk_percent")?,
        shed_standard_percent: req_u32(sections, SECTION, "shed_standard_percent")?,
        max_body_bytes: req_usize(sections, SECTION, "max_body_bytes")?,
        min_body_bytes: req_usize(sections, SECTION, "min_body_bytes")?,
        max_batch_events: req_usize(sections, SECTION, "max_batch_events")?,
        webhook_timeout_ms: req_u64(sections, SECTION, "webhook_timeout_ms")?,
        webhook_endpoints_per_tenant: req_usize(sections, SECTION, "webhook_endpoints_per_tenant")?,
        change_feed_entries: req_usize(sections, SECTION, "change_feed_entries")?,
        change_feed_page_default: req_usize(sections, SECTION, "change_feed_page_default")?,
        change_feed_page_max: req_usize(sections, SECTION, "change_feed_page_max")?,
        mcp_error_body_max_bytes: req_usize(sections, SECTION, "mcp_error_body_max_bytes")?,
        json_max_depth: req_usize(sections, SECTION, "json_max_depth")?,
        json_max_collection_items: req_usize(sections, SECTION, "json_max_collection_items")?,
        replay_default_days: req_u32(sections, SECTION, "replay_default_days")?,
        mcp_policy_ops_max: req_usize(sections, SECTION, "mcp_policy_ops_max")?,
        mcp_replace_packs_max: req_usize(sections, SECTION, "mcp_replace_packs_max")?,
        mcp_pack_rules_max: req_usize(sections, SECTION, "mcp_pack_rules_max")?,
        mcp_matcher_items_max: req_usize(sections, SECTION, "mcp_matcher_items_max")?,
        mcp_read_page_max: req_usize(sections, SECTION, "mcp_read_page_max")?,
        mcp_hunt_match_max: req_usize(sections, SECTION, "mcp_hunt_match_max")?,
        idempotency_ttl_secs: req_u64(sections, SECTION, "idempotency_ttl_secs")?,
        idempotency_in_flight_secs: req_u64(sections, SECTION, "idempotency_in_flight_secs")?,
        edit_anyway_ttl_secs: req_u64(sections, SECTION, "edit_anyway_ttl_secs")?,
        step_up_challenge_secs: req_u64(sections, SECTION, "step_up_challenge_secs")?,
        confirmation_nonce_secs: req_u64(sections, SECTION, "confirmation_nonce_secs")?,
        console_launch_secs: req_u64(sections, SECTION, "console_launch_secs")?,
        cors_preflight_max_age_secs: req_u64(sections, SECTION, "cors_preflight_max_age_secs")?,
        shutdown_drain_ms: req_u64(sections, SECTION, "shutdown_drain_ms")?,
        console_session_secs: req_u64(sections, SECTION, "console_session_secs")?,
        console_session_idle_secs: req_u64(sections, SECTION, "console_session_idle_secs")?,
        idempotency_entries_per_tenant: req_usize(
            sections,
            SECTION,
            "idempotency_entries_per_tenant",
        )?,
        policy_changes_per_tenant: req_usize(sections, SECTION, "policy_changes_per_tenant")?,
        managed_resources_per_collection: req_usize(
            sections,
            SECTION,
            "managed_resources_per_collection",
        )?,
        mcp_proposals_per_tenant: req_usize(sections, SECTION, "mcp_proposals_per_tenant")?,
        audit_subject_window_secs: req_u64(sections, SECTION, "audit_subject_window_secs")?,
        audit_routine_per_subject: req_u32(sections, SECTION, "audit_routine_per_subject")?,
        audit_subject_windows_max: req_usize(sections, SECTION, "audit_subject_windows_max")?,
        audit_routine_per_org_max: req_usize(sections, SECTION, "audit_routine_per_org_max")?,
        receipts_per_org_max: req_usize(sections, SECTION, "receipts_per_org_max")?,
    })
}

pub(crate) fn validate_rest(rest: &ServerRestLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        (
            "rate_limit_default_per_min",
            u64::from(rest.rate_limit_default_per_min),
            1,
            1_000_000,
        ),
        (
            "rate_limit_window_secs",
            rest.rate_limit_window_secs,
            1,
            3_600,
        ),
        (
            "rate_limit_burst",
            u64::from(rest.rate_limit_burst),
            0,
            100_000,
        ),
        (
            "rate_limit_buckets",
            as_u64(rest.rate_limit_buckets),
            1,
            10_000_000,
        ),
        (
            "page_size_default",
            u64::from(rest.page_size_default),
            1,
            10000,
        ),
        ("page_size_max", u64::from(rest.page_size_max), 1, 100000),
        (
            "shed_bulk_percent",
            u64::from(rest.shed_bulk_percent),
            1,
            100,
        ),
        (
            "shed_standard_percent",
            u64::from(rest.shed_standard_percent),
            1,
            100,
        ),
        (
            "min_body_bytes",
            as_u64(rest.min_body_bytes),
            1_024,
            1_048_576,
        ),
        (
            "max_body_bytes",
            as_u64(rest.max_body_bytes),
            as_u64(rest.min_body_bytes),
            67_108_864,
        ),
        (
            "max_batch_events",
            as_u64(rest.max_batch_events),
            1,
            100_000,
        ),
        ("webhook_timeout_ms", rest.webhook_timeout_ms, 100, 60_000),
        (
            "webhook_endpoints_per_tenant",
            as_u64(rest.webhook_endpoints_per_tenant),
            1,
            100_000,
        ),
        (
            "change_feed_entries",
            as_u64(rest.change_feed_entries),
            1,
            10_000_000,
        ),
        (
            "change_feed_page_default",
            as_u64(rest.change_feed_page_default),
            1,
            10_000,
        ),
        (
            "change_feed_page_max",
            as_u64(rest.change_feed_page_max),
            1,
            10_000,
        ),
        (
            "mcp_error_body_max_bytes",
            as_u64(rest.mcp_error_body_max_bytes),
            256,
            1_048_576,
        ),
        ("json_max_depth", as_u64(rest.json_max_depth), 1, 64),
        (
            "json_max_collection_items",
            as_u64(rest.json_max_collection_items),
            1,
            1000000,
        ),
        (
            "replay_default_days",
            u64::from(rest.replay_default_days),
            1,
            365,
        ),
        (
            "mcp_policy_ops_max",
            as_u64(rest.mcp_policy_ops_max),
            1,
            10000,
        ),
        (
            "mcp_replace_packs_max",
            as_u64(rest.mcp_replace_packs_max),
            1,
            1000,
        ),
        (
            "mcp_pack_rules_max",
            as_u64(rest.mcp_pack_rules_max),
            1,
            100000,
        ),
        (
            "mcp_matcher_items_max",
            as_u64(rest.mcp_matcher_items_max),
            1,
            100000,
        ),
        (
            "mcp_read_page_max",
            as_u64(rest.mcp_read_page_max),
            1,
            10000,
        ),
        (
            "mcp_hunt_match_max",
            as_u64(rest.mcp_hunt_match_max),
            1,
            10000,
        ),
        (
            "idempotency_ttl_secs",
            rest.idempotency_ttl_secs,
            60,
            2_592_000,
        ),
        (
            "idempotency_in_flight_secs",
            rest.idempotency_in_flight_secs,
            1,
            3_600,
        ),
        (
            "edit_anyway_ttl_secs",
            rest.edit_anyway_ttl_secs,
            60,
            86_400,
        ),
        (
            "confirmation_nonce_secs",
            rest.confirmation_nonce_secs,
            1,
            86_400,
        ),
        ("console_launch_secs", rest.console_launch_secs, 1, 300),
        (
            "cors_preflight_max_age_secs",
            rest.cors_preflight_max_age_secs,
            1,
            86_400,
        ),
        ("shutdown_drain_ms", rest.shutdown_drain_ms, 0, 120_000),
        ("console_session_secs", rest.console_session_secs, 1, 43_200),
        (
            "console_session_idle_secs",
            rest.console_session_idle_secs,
            1,
            rest.console_session_secs,
        ),
        (
            "idempotency_entries_per_tenant",
            as_u64(rest.idempotency_entries_per_tenant),
            1,
            10_000_000,
        ),
        (
            "policy_changes_per_tenant",
            as_u64(rest.policy_changes_per_tenant),
            1,
            1_000_000,
        ),
        (
            "managed_resources_per_collection",
            as_u64(rest.managed_resources_per_collection),
            1,
            10_000_000,
        ),
        (
            "mcp_proposals_per_tenant",
            as_u64(rest.mcp_proposals_per_tenant),
            1,
            1_000_000,
        ),
        (
            "audit_subject_window_secs",
            rest.audit_subject_window_secs,
            60,
            86_400,
        ),
        (
            "audit_routine_per_subject",
            u64::from(rest.audit_routine_per_subject),
            1,
            1_000,
        ),
        (
            "audit_subject_windows_max",
            as_u64(rest.audit_subject_windows_max),
            1_000,
            10_000_000,
        ),
        (
            "receipts_per_org_max",
            as_u64(rest.receipts_per_org_max),
            500,
            10_000_000,
        ),
        (
            "audit_routine_per_org_max",
            as_u64(rest.audit_routine_per_org_max),
            100,
            10_000_000,
        ),
    ] {
        let full = format!("{SECTION}.{key}");
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: full,
                reason: format!("must be in {min}..={max}"),
            });
        }
    }
    Ok(())
}

pub(crate) fn parse_mcp(sections: &SectionMap<'_>) -> Result<ServerMcpLimits, LimitsError> {
    Ok(ServerMcpLimits {
        read_limit_per_min: req_u32(sections, MCP_SECTION, "read_limit_per_min")?,
        propose_limit_per_hour: req_u32(sections, MCP_SECTION, "propose_limit_per_hour")?,
        propose_window_secs: req_u64(sections, MCP_SECTION, "propose_window_secs")?,
    })
}

pub(crate) fn validate_mcp(mcp: &ServerMcpLimits) -> Result<(), LimitsError> {
    for (key, value) in [
        ("read_limit_per_min", u64::from(mcp.read_limit_per_min)),
        (
            "propose_limit_per_hour",
            u64::from(mcp.propose_limit_per_hour),
        ),
        ("propose_window_secs", mcp.propose_window_secs),
    ] {
        if value == 0 {
            return Err(LimitsError::InvalidBound {
                key: format!("{MCP_SECTION}.{key}"),
                reason: "must be > 0".into(),
            });
        }
    }
    Ok(())
}

/// The ingest edge shares the REST body and clock bounds: neither may be zero.
pub(crate) fn validate_ingest(ingest: &ServerIngestLimits) -> Result<(), LimitsError> {
    for (key, value) in [
        (
            "max_body_bytes",
            u64::try_from(ingest.max_body_bytes).unwrap_or(u64::MAX),
        ),
        ("max_skew_seconds", ingest.max_skew_seconds),
    ] {
        if value == 0 {
            return Err(LimitsError::InvalidBound {
                key: format!("server.ingest.{key}"),
                reason: "must be > 0".into(),
            });
        }
    }
    Ok(())
}
