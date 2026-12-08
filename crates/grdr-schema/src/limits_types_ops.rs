// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::limits_types::LIMITS_SCHEMA_V1ALPHA1;
use crate::limits_validate::ensure_range;

pub(crate) const OPERATOR_SECTION: &str = "server.operator";
pub(crate) const OPERATOR_KEYS: &[&str] = &[
    "settings_apply_timeout_s",
    "rto_relational_minutes",
    "rto_events_hours",
    "rollback_circuit_breaker_pct",
    "boot_file_max_bytes",
    "bootstrap_ttl_s",
    "bootstrap_holder_lease_s",
    "max_config_revisions",
    "max_backup_drills",
    "max_operator_note_chars",
    "max_audit_entries",
    "audit_archive_segment_entries",
    "ceiling_refresh_interval_ms",
    "ceiling_stale_after_ms",
    "support_grant_default_hours",
    "support_grant_max_hours",
    "break_glass_hours",
    "support_text_max_chars",
    "support_requests_per_requester_day",
    "support_pending_hours",
    "support_pending_per_requester",
    "support_decision_attempts",
    "support_quota_release_attempts",
    "support_request_window_hours",
    "support_record_retention_days",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEnrolmentLimits {
    pub default_rate_per_hour: u32,
    pub vdi_pool_rate_per_hour: u32,
    pub max_devices_default: u32,
    pub token_ttl_hours: u32,
    pub verify_rate_per_min_per_ip: u32,
    pub device_request_nonces: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerOutboxLimits {
    pub max_destinations_file_bytes: u64,
    pub secret_recheck_secs: u64,
    pub quiet_hours_recheck_secs: u64,
    pub breaker_failure_threshold: u32,
    pub breaker_open_cooldown_secs: u64,
    pub breaker_half_open_success_threshold: u32,
    pub dead_letter_retention_days: u32,
    pub dedup_retention_secs: u64,
    pub splunk_ack_timeout_secs: u64,
    pub splunk_ack_poll_interval_ms: u64,
    pub worker_interval_ms: u64,
    pub claim_lease_ms: u64,
    pub store_busy_timeout_ms: u64,
    pub queue_max_items: u32,
    pub queue_max_cursors: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerIntegrationsLimits {
    pub feed_batch_max_events: u32,
    pub feed_backlog_max_events: u32,
    pub poller_tick_secs: u64,
    pub poller_max_pages: u32,
    pub poller_sources_file_max_bytes: u64,
    pub poller_min_interval_secs: u64,
    pub poller_max_interval_secs: u64,
    pub poller_rate_per_minute: u32,
    pub callout_max_timeout_ms: u64,
    pub callout_max_response_bytes: usize,
    pub jwks_max_keys: usize,
    pub deny_reason_max_chars: usize,
    pub identifier_max_chars: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerOperatorLimits {
    pub settings_apply_timeout_s: u64,
    pub rto_relational_minutes: u32,
    pub rto_events_hours: u32,
    pub rollback_circuit_breaker_pct: u32,
    pub boot_file_max_bytes: u64,
    pub bootstrap_ttl_s: u64,
    pub bootstrap_holder_lease_s: u64,
    pub max_config_revisions: usize,
    pub max_backup_drills: usize,
    pub max_operator_note_chars: usize,
    pub max_audit_entries: usize,
    pub audit_archive_segment_entries: usize,
    pub ceiling_refresh_interval_ms: u64,
    pub ceiling_stale_after_ms: u64,
    pub support_grant_default_hours: u32,
    pub support_grant_max_hours: u32,
    pub break_glass_hours: u32,
    pub support_text_max_chars: u32,
    pub support_requests_per_requester_day: u32,
    pub support_pending_hours: u32,
    pub support_pending_per_requester: u32,
    pub support_decision_attempts: usize,
    pub support_quota_release_attempts: usize,
    pub support_request_window_hours: u32,
    pub support_record_retention_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LimitsError {
    #[error("GRDR-LIMITS-0001: limits parse error at line {line}: {message}")]
    Parse { line: usize, message: String },
    #[error("GRDR-LIMITS-0002: missing required limits key `{key}`")]
    MissingKey { key: String },
    #[error(
        "GRDR-LIMITS-0003: invalid limits schema `{found}`; expected `{LIMITS_SCHEMA_V1ALPHA1}`"
    )]
    UnsupportedSchema { found: String },
    #[error("GRDR-LIMITS-0004: invalid limit bound for `{key}`: {reason}")]
    InvalidBound { key: String, reason: String },
}

pub(crate) fn validate_support_access(o: &ServerOperatorLimits) -> Result<(), LimitsError> {
    // Organisations are promised grants of at most 72 hours and break-glass of at most 4, so no
    // deployment setting widens operator access past them.
    for (key, value, max) in [
        (
            "server.operator.support_grant_max_hours",
            o.support_grant_max_hours,
            72,
        ),
        ("server.operator.break_glass_hours", o.break_glass_hours, 4),
        (
            "server.operator.support_text_max_chars",
            o.support_text_max_chars,
            4096,
        ),
        (
            "server.operator.support_requests_per_requester_day",
            o.support_requests_per_requester_day,
            100,
        ),
        (
            "server.operator.support_pending_hours",
            o.support_pending_hours,
            720,
        ),
        (
            "server.operator.support_pending_per_requester",
            o.support_pending_per_requester,
            100,
        ),
        (
            "server.operator.support_decision_attempts",
            u32::try_from(o.support_decision_attempts).unwrap_or(u32::MAX),
            64,
        ),
        (
            "server.operator.support_quota_release_attempts",
            u32::try_from(o.support_quota_release_attempts).unwrap_or(u32::MAX),
            64,
        ),
        (
            "server.operator.support_request_window_hours",
            o.support_request_window_hours,
            168,
        ),
        (
            "server.operator.support_record_retention_days",
            o.support_record_retention_days,
            2_557,
        ),
    ] {
        ensure_range(key, u64::from(value), 1, max)?;
    }
    ensure_range(
        "server.operator.support_grant_default_hours",
        u64::from(o.support_grant_default_hours),
        1,
        u64::from(o.support_grant_max_hours),
    )
}
