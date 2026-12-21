// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::limits_types::LIMITS_SCHEMA_V1ALPHA1;
use crate::limits_validate::ensure_range;

pub(crate) const DETECT_SECTION: &str = "server.detect";
pub(crate) const DETECT_KEYS: &[&str] = &[
    "max_seen_events",
    "max_sessions",
    "max_engines_cache",
    "max_id_bytes",
    "max_session_id_bytes",
    "max_label_bytes",
    "max_labels_per_session",
];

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
    "max_release_manifests",
    "max_release_manifest_bytes",
    "max_operator_note_chars",
    "max_audit_entries",
    "audit_archive_segment_entries",
    "ceiling_refresh_interval_ms",
    "ceiling_stale_after_ms",
    "cas_attempts",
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

/// Bounds for server-side detection state, engine cache, and event identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDetectLimits {
    pub max_seen_events: usize,
    pub max_sessions: usize,
    pub max_engines_cache: usize,
    pub max_id_bytes: usize,
    pub max_session_id_bytes: usize,
    pub max_label_bytes: usize,
    pub max_labels_per_session: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEnrolmentLimits {
    pub default_rate_per_hour: u32,
    pub vdi_pool_rate_per_hour: u32,
    pub max_devices_default: u32,
    pub token_ttl_hours: u32,
    pub verify_rate_per_min_per_ip: u32,
    pub device_request_nonces: u32,
    pub deployment_id_max_chars: usize,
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
    pub plugin_credential_min_ttl_secs: i64,
    pub plugin_credential_max_ttl_secs: i64,
    pub plugin_rpc_timeout_ms: u64,
    pub plugin_startup_timeout_ms: u64,
    pub plugin_max_message_bytes: usize,
    pub plugin_restart_initial_backoff_ms: u64,
    pub plugin_restart_max_backoff_ms: u64,
    pub plugin_restart_max_attempts: u32,
    pub plugin_credential_refresh_divisor: i64,
    pub plugin_ipc_poll_interval_ms: u64,
    pub plugin_ipc_connect_attempt_timeout_ms: u64,
    pub plugin_ipc_io_chunk_bytes: usize,
    pub plugin_ipc_duplex_buffer_bytes: usize,
    pub plugin_ipc_pipe_write_timeout_ms: u64,
    pub plugin_sig_file_max_bytes: usize,
    pub plugin_error_max_chars: usize,
    pub plugin_max_concurrent_streams: usize,
    pub plugin_restart_jitter_pct: u64,
    pub plugin_memory_max_bytes: u64,
    pub plugin_rlimit_nofile: u64,
    pub plugin_process_max: u64,
    pub plugin_supervise_interval_ms: u64,
    pub plugin_supervise_concurrency: usize,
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
    pub max_release_manifests: usize,
    pub max_release_manifest_bytes: u64,
    pub max_operator_note_chars: usize,
    pub max_audit_entries: usize,
    pub audit_archive_segment_entries: usize,
    pub ceiling_refresh_interval_ms: u64,
    pub ceiling_stale_after_ms: u64,
    pub cas_attempts: usize,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRelationalLimits {
    pub transaction_life_ms: u64,
    pub set_transaction_life_ms: u64,
    pub migration_lock_wait_ms: u64,
    pub migration_lock_poll_ms: u64,
    pub sqlite_busy_timeout_ms: u64,
    pub schema_health_interval_ms: u64,
    pub migration_copy_chunk_bytes: usize,
    pub migration_bus_batch: usize,
    pub writer_lease_ttl_ms: u64,
    pub writer_lease_renew_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTenancyLimits {
    pub confirm_interval_s: u64,
    pub copy_life_days: u32,
    pub pitr_window_days: u32,
    pub erasure_cancel_window_days: u32,
    pub payment_retry_days: u32,
    pub suspended_grace_days: u32,
    pub free_inactive_days: u32,
    pub custom_roles_max: u32,
    pub custom_role_name_max_chars: u32,
    pub custom_role_summary_max_chars: u32,
    pub custom_role_cache_secs: u32,
    pub custom_role_cache_entries: u32,
    pub service_accounts_max: u32,
    pub service_account_name_max_chars: u32,
    pub service_account_token_default_days: u32,
    pub service_account_token_max_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerPreflightLimits {
    pub backup_max_age_hours: u32,
    pub wal_lag_max_minutes: u32,
    pub sqlite_backup_max_age_minutes: u32,
    pub restore_drill_warn_days: u32,
    pub restore_drill_fail_days: u32,
    pub cert_min_validity_days: u32,
    pub clock_skew_pg_fail_s: u64,
    pub clock_skew_http_warn_s: u64,
    pub clock_skew_http_fail_s: u64,
    pub disk_headroom_min_pct: u32,
    pub synthetic_alarm_max_age_days: u32,
    pub tcp_probe_timeout_ms: u64,
    pub pg_wire_timeout_ms: u64,
    pub probe_http_timeout_s: u64,
    pub s3_data_probe_timeout_s: u64,
    pub max_pg_wire_frame_bytes: usize,
    pub max_pg_frames: usize,
    pub max_pg_query_rows: usize,
    pub max_ca_chain_depth: usize,
    pub max_s3_response_bytes: usize,
    pub max_cert_pem_bytes: usize,
    pub max_drill_marker_bytes: usize,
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

pub(crate) fn validate_detect(d: &ServerDetectLimits) -> Result<(), LimitsError> {
    for (key, value, min, max) in [
        (
            "server.detect.max_seen_events",
            d.max_seen_events,
            1,
            1_000_000,
        ),
        ("server.detect.max_sessions", d.max_sessions, 1, 1_000_000),
        (
            "server.detect.max_engines_cache",
            d.max_engines_cache,
            1,
            65_536,
        ),
        ("server.detect.max_id_bytes", d.max_id_bytes, 16, 1_024),
        (
            "server.detect.max_session_id_bytes",
            d.max_session_id_bytes,
            16,
            1_024,
        ),
        (
            "server.detect.max_label_bytes",
            d.max_label_bytes,
            16,
            1_024,
        ),
        (
            "server.detect.max_labels_per_session",
            d.max_labels_per_session,
            1,
            1_024,
        ),
    ] {
        ensure_range(key, u64::try_from(value).unwrap_or(u64::MAX), min, max)?;
    }
    Ok(())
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
