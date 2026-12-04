// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

pub use crate::limits_airgap::AirgapLimits;
use crate::limits_egress::EgressLimits;
use crate::limits_model::ModelLimits;
use crate::limits_proxy_mitm::EndpointProxyMitmLimits;
pub use crate::limits_updater::UpdaterLimits;

pub const LIMITS_SCHEMA_V1ALPHA1: &str = "grdr.limits.v1alpha1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LimitsConfig {
    pub schema: String,
    pub endpoint: EndpointLimits,
    pub packs: PackLimits,
    pub uplink: UplinkLimits,
    pub retry: RetryLimits,
    pub server: ServerLimits,
    pub broker: BrokerLimits,
    pub airgap: AirgapLimits,
    pub updater: UpdaterLimits,
    pub egress: EgressLimits,
    pub cli: CliLimits,
    pub model: ModelLimits,
}

/// Bounds of the `grdr` command line program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliLimits {
    /// How long the helper that reads ancestor command lines may run, in milliseconds.
    pub lineage_query_timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerLimits {
    pub max_worker_threads: usize,
    pub circuit_breaker: BrokerCircuitBreakerLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerCircuitBreakerLimits {
    pub consecutive_failures: u32,
    pub window_ms: u64,
    pub min_calls: usize,
    pub error_rate_bp: u64,
    pub cooldown_ms: u64,
    pub max_outcomes: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointLimits {
    pub memory_mb: EndpointMemoryMb,
    pub cpu_pct: EndpointCpuPct,
    pub disk_mb: EndpointDiskMb,
    pub latency_ms: EndpointLatencyMs,
    pub ipc: EndpointIpcLimits,
    pub enrolment: EndpointEnrolmentLimits,
    pub prompts: EndpointPromptLimits,
    pub ui: EndpointUiLimits,
    pub linux_sensor: EndpointLinuxSensorLimits,
    pub macos_sensor: EndpointMacOsSensorLimits,
    pub windows_sensor: EndpointWindowsSensorLimits,
    pub sandbox: EndpointSandboxLimits,
    pub proxy_mitm: EndpointProxyMitmLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointLinuxSensorLimits {
    pub catalogue_file_max_bytes: u64,
    pub seccheck_line_max_bytes: usize,
    pub cri_field_max_bytes: usize,
    pub cri_annotations_max: usize,
    pub trampoline_cap: u16,
    pub trampoline_slots_enforce: u16,
    pub dns_map_max_entries: u32,
    pub expectation_map_max_entries: u32,
    pub protected_inodes_max_entries: u32,
    pub proc_lineage_max_entries: u32,
    pub net_scope_policy_max_entries: u32,
    pub broker_sockets_max_entries: u32,
    pub self_protect_max_entries: u32,
    pub session_cgroups_max_entries: u32,
    pub ringbuf_size_per_cpu_bytes: u32,
    pub dns_ttl_max_secs: u32,
    pub dns_upstream_timeout_ms: u32,
    pub dns_message_max_bytes: u32,
    pub cri_request_timeout_ms: u32,
    pub cri_message_max_bytes: u32,
    pub fanotify_hold_max_ms: u32,
    pub fanotify_worker_threads: u32,
    pub seccheck_read_timeout_ms: u32,
    pub store_watch_processes_max: u32,
    pub store_watch_findings_max: u32,
    pub cri_containers_max: u32,
    pub cri_poll_interval_s: u32,
    pub cgroup_scan_entries_max: u32,
    pub ring_drain_frames_max: u32,
    pub kernel_object_max_bytes: u32,
    pub kernel_btf_max_bytes: u32,
    pub kernel_config_max_bytes: u32,
    pub fanotify_poll_ms: u32,
    pub dns_workers: u32,
    pub dns_peer_queries_per_s: u32,
    pub dns_peers_max: u32,
    pub dns_listen_poll_ms: u32,
    pub dns_failure_backoff_ms: u32,
    pub seccomp_send_max_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointMacOsSensorLimits {
    pub max_queued_events: usize,
    pub max_callback_batch: usize,
    pub fsevents_latency_ms: u64,
    pub max_pending_handoff_paths: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointWindowsSensorLimits {
    pub etw_buffer_size_kb: u32,
    pub etw_min_buffers: u32,
    pub etw_max_buffers: u32,
    pub etw_flush_timer_secs: u32,
    pub etw_channel_cap: usize,
    pub etw_agent_keys_max: usize,
    pub etw_member_handles_max: usize,
    pub etw_delivery_horizon_s: u64,
    pub amsi_client_timeout_ms: u32,
    pub amsi_server_io_timeout_ms: u32,
    pub amsi_server_max_clients: u32,
    pub amsi_fault_trip_count: u32,
    pub amsi_fault_window_s: u64,
    pub driver_reply_deadline_ms: u32,
    pub driver_reply_deadline_max_ms: u32,
    pub max_buffered_findings: usize,
    pub wfp_sublayer_weight: u16,
    pub wfp_weight_block_all: u64,
    pub wfp_weight_allow_proxy: u64,
    pub wfp_weight_block_console_loopback: u64,
    pub wsl_enroll_token_ttl_s: u64,
    pub wsl_max_pending_tokens: usize,
    pub wsl_guest_io_timeout_ms: u32,
    pub wsl_guest_max_connections: usize,
    pub wsl_guest_max_connections_per_vm: usize,
    pub wsl_pipe_poll_ms: u32,
    pub eventlog_xml_queue_max: usize,
    pub ai_payload_max_chars: usize,
    pub odr_output_max_bytes: usize,
    pub odr_timeout_ms: u32,
    pub odr_dollar_accounts_max: usize,
    pub process_snapshot_max: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSandboxLimits {
    pub floor_pubkey_max_bytes: usize,
    pub seccomp_denied_rules_max: usize,
    pub default_memory_limit_bytes: u64,
    pub default_cgroup_pids_max: u32,
    pub bridge_io_timeout_s: u32,
    pub bridge_accept_poll_ms: u32,
    pub bridge_connections_max: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointMemoryMb {
    pub daemon: u32,
    pub engine: u32,
    pub uplink: u32,
    pub proxy: u32,
    pub tray: u32,
    pub console: u32,
    pub updater: u32,
    pub approve: u32,
    pub total_resident_target: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointCpuPct {
    pub idle_max: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointDiskMb {
    pub total_cap: u32,
    pub spool_cap: u32,
    pub decision_reserve: u32,
    pub cache_cap: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointLatencyMs {
    pub hook_linux_p50: u32,
    pub hook_linux_p99: u32,
    pub hook_macos_p50: u32,
    pub hook_macos_p99: u32,
    pub hook_windows_p50: u32,
    pub hook_windows_p99: u32,
    pub shim_hang_max: u32,
    pub watchdog_margin: u32,
    pub policy_1000_p99: u32,
    pub fastpath_cached_us: u32,
    pub fastpath_uncached_us: u32,
    pub proxy_added_p99: u32,
    pub proxy_first_byte_p99: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointIpcLimits {
    pub max_frame_bytes: usize,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub command_hold_max_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointEnrolmentLimits {
    pub record_max_bytes: u64,
    pub credential_file_max_bytes: u64,
    pub audit_scan_max_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointPromptLimits {
    pub median_per_dev_day: u32,
    pub p95_per_dev_day: u32,
    pub max_opaque_pct: f64,
    pub arm_default_ms: u64,
    pub arm_irreversible_ms: u64,
    pub user_widening_timelock_s: u64,
    pub block_toast_cooldown_s: u64,
    pub step_up_timeout_s: u64,
    pub local_approval_queue_max: usize,
    pub local_approval_sessions_max: usize,
    pub local_approval_ttl_s: u64,
    pub dialog_call_preview_max_chars: u64,
    pub dialog_short_max_chars: u64,
    pub dialog_medium_max_chars: u64,
    pub dialog_long_max_chars: u64,
    pub dialog_reference_chars: u64,
    /// Seconds a one-use grant stays redeemable after it is issued.
    pub once_grant_ttl_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointUiLimits {
    pub tray_poll_min_s: u64,
    pub tray_poll_max_s: u64,
    pub desktop_poll_connected_ms: u64,
    pub desktop_poll_max_backoff_ms: u64,
    pub tray_snooze_short_min: u64,
    pub tray_snooze_medium_min: u64,
    pub tray_snooze_long_min: u64,
    pub tray_max_pending_menu_items: u64,
    pub tray_host_timer_ms: u64,
    pub tray_menu_wrap_px: u64,
    pub desktop_receipt_fetch_limit: u64,
    pub desktop_cluster_cap: u64,
    pub desktop_chip_max_chars: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackLimits {
    pub essentials_max_kb: u32,
    pub detections_max_mb: u32,
    pub intel_base_max_mb: u32,
    pub intel_daily_segment_max_kb: u32,
    pub max_pack_bundle_mb: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UplinkLimits {
    pub schedule: UplinkScheduleLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UplinkScheduleLimits {
    pub spine_interval_s: u64,
    pub spine_max_interval_s: u64,
    pub heartbeat_interval_s: u64,
    pub reconnect_spread_ms: u64,
    pub backfill_target_hours_low: u32,
    pub backfill_target_hours_high: u32,
    pub max_batch_bytes: usize,
    pub max_batch_events: usize,
    pub tuf_timestamp_stale_s: u64,
    pub stale_after_days: u32,
    pub kill_delivery_target_s: u64,
    pub kill_delivery_max_s: u64,
    pub policy_rollout_p99_s: u64,
    pub destructive_cmds_per_10m_max: u32,
    pub offline_renewal_days: u32,
    pub fleet_response_key_hours: u32,
    pub fleet_response_signature_ttl_s: u64,
    pub fleet_response_signature_max_ttl_s: u64,
    pub checkin_reply_max_skew_s: u64,
    pub checkin_key_id_max_chars: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetryLimits {
    pub uplink_reconnect: RetryPolicy,
    pub ingest_flush: RetryPolicy,
    pub kms_unwrap: RetryPolicy,
    pub webhook_deliver: RetryPolicy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub multiplier: f64,
    pub jitter: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerLimits {
    pub federation: ServerFederationLimits,
    pub ingest: ServerIngestLimits,
    pub lake: ServerLakeLimits,
    pub relational: ServerRelationalLimits,
    pub tenancy: ServerTenancyLimits,
    pub preflight: ServerPreflightLimits,
    pub enrolment: ServerEnrolmentLimits,
    pub operator: ServerOperatorLimits,
    pub rest: ServerRestLimits,
    pub mcp: ServerMcpLimits,
    pub outbox: ServerOutboxLimits,
    pub integrations: ServerIntegrationsLimits,
}

/// Token service bounds and defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerFederationLimits {
    pub allowed_oidc_scopes: Vec<String>,
    pub default_oidc_scopes: Vec<String>,
    pub ssf_events_requested: Vec<String>,
    pub max_snapshot_bytes: usize,
    pub device_expires_secs: u32,
    pub device_poll_interval_secs: u32,
    pub max_device_codes: usize,
    pub max_ssf_events: usize,
    pub max_leases: usize,
    pub max_workload_issuers: usize,
    pub jwks_cache_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRestLimits {
    pub rate_limit_default_per_min: u32,
    pub rate_limit_window_secs: u64,
    pub rate_limit_burst: u32,
    pub rate_limit_buckets: usize,
    pub page_size_default: u32,
    pub page_size_max: u32,
    pub shed_bulk_percent: u32,
    pub shed_standard_percent: u32,
    pub max_body_bytes: usize,
    pub max_batch_events: usize,
    pub webhook_timeout_ms: u64,
    pub webhook_endpoints_per_tenant: usize,
    pub change_feed_entries: usize,
    pub change_feed_page_default: usize,
    pub change_feed_page_max: usize,
    pub mcp_error_body_max_bytes: usize,
    pub json_max_depth: usize,
    pub json_max_collection_items: usize,
    pub replay_default_days: u32,
    pub mcp_policy_ops_max: usize,
    pub mcp_replace_packs_max: usize,
    pub mcp_pack_rules_max: usize,
    pub mcp_matcher_items_max: usize,
    pub mcp_read_page_max: usize,
    pub mcp_hunt_match_max: usize,
    pub idempotency_ttl_secs: u64,
    pub idempotency_in_flight_secs: u64,
    pub edit_anyway_ttl_secs: u64,
    pub step_up_challenge_secs: u64,
    pub console_launch_secs: u64,
    pub console_session_secs: u64,
    pub console_session_idle_secs: u64,
    pub idempotency_entries_per_tenant: usize,
    pub policy_changes_per_tenant: usize,
    pub cancelled_operations_per_tenant: usize,
    pub managed_resources_per_collection: usize,
    pub mcp_proposals_per_tenant: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerMcpLimits {
    pub read_limit_per_min: u32,
    pub propose_limit_per_hour: u32,
    pub propose_window_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerIngestLimits {
    pub max_body_bytes: usize,
    pub max_skew_seconds: u64,
    pub ack_p99_ms: u32,
    pub detection_lag_p99_ms: u32,
    pub freshness_p99_s: u32,
    pub ha_endpoint_ceiling_5k: u32,
    pub ha_endpoint_ceiling_100k: u32,
    pub distributed_tls_conn_per_sec_per_cell: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerLakeLimits {
    pub small_org_day_max_objects: u32,
    pub small_org_day_max_puts: u32,
    pub catalogue_commit_p99_ms: u32,
    pub catalogue_max_rows_per_file: u32,
    pub late_file_write_amp_max: f64,
    pub timeline_p95_s: u32,
    pub agg_30d_low_s: u32,
    pub agg_30d_high_s: u32,
    pub hunt_bg_threshold_gb: u32,
    pub wal_bytes_per_event_max: u32,
    pub archive_lag_p99_s: u32,
    pub row_group_max_rows: u32,
    pub segment_max_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRelationalLimits {
    pub transaction_life_ms: u64,
    pub set_transaction_life_ms: u64,
    pub migration_lock_wait_ms: u64,
    pub migration_lock_poll_ms: u64,
    pub sqlite_busy_timeout_ms: u64,
    pub schema_health_interval_ms: u64,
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
    pub structural_default_retention_days: u32,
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
    pub max_pg_wire_frame_bytes: usize,
    pub max_pg_frames: usize,
    pub max_pg_query_rows: usize,
    pub max_ca_chain_depth: usize,
    pub max_s3_response_bytes: usize,
    pub max_cert_pem_bytes: usize,
    pub max_drill_marker_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEnrolmentLimits {
    pub default_rate_per_hour: u32,
    pub vdi_pool_rate_per_hour: u32,
    pub max_devices_default: u32,
    pub token_ttl_hours: u32,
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
