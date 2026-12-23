// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

pub use crate::limits_activity::ActivityLimits;
pub use crate::limits_airgap::AirgapLimits;
pub use crate::limits_attribution::EndpointAttributionLimits;
use crate::limits_detect::DetectLimits;
use crate::limits_discovery::EndpointDiscoveryLimits;
use crate::limits_egress::EgressLimits;
pub use crate::limits_federation::ServerFederationLimits;
pub use crate::limits_filter::FilterLimits;
pub use crate::limits_ipc::EndpointIpcLimits;
pub use crate::limits_keys::ServerKeysLimits;
pub use crate::limits_latency::EndpointLatencyMs;
pub use crate::limits_local_identity::{EndpointLocalIdentityLimits, TcbRevocationOffline};
use crate::limits_model::ModelLimits;
use crate::limits_proxy_mitm::EndpointProxyMitmLimits;
pub use crate::limits_rpc::ServerRpcLimits;
pub use crate::limits_scale::{
    ScaleProfile, ServerRouterLimits, ServerScaleLimits, ServerTierLimits, TierLimits,
};
pub use crate::limits_session_join::EndpointSessionJoinLimits;
pub use crate::limits_tls::ServerTlsLimits;
pub use crate::limits_types_ops::{
    LimitsError, ServerDetectLimits, ServerEnrolmentLimits, ServerIntegrationsLimits,
    ServerOperatorLimits, ServerOutboxLimits, ServerPreflightLimits, ServerRelationalLimits,
    ServerTenancyLimits,
};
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
    pub detect: DetectLimits,
    pub cli: CliLimits,
    pub activity: ActivityLimits,
    pub filter: FilterLimits,
    pub model: ModelLimits,
    pub docs: crate::limits_docs::DocsLimits,
    pub workspace_baseline: crate::limits_workspace_baseline::WorkspaceBaselineLimits,
    pub release_tuf: crate::limits_release_tuf::ReleaseTufLimits,
}

/// Bounds of the `grdr` command line program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliLimits {
    /// How long the helper that reads ancestor command lines may run, in milliseconds.
    pub lineage_query_timeout_ms: u64,
    /// Slowest allowed p99 evaluation of an event that matches a rule, in nanoseconds (`grdr content lint --benchmark`).
    pub content_bench_match_p99_ns: u64,
    /// Slowest allowed p99 evaluation of an event that matches no rule, in nanoseconds.
    pub content_bench_miss_p99_ns: u64,
    /// Fewest timed evaluations behind one benchmark percentile.
    pub content_bench_min_iterations: usize,
    /// Largest benign corpus file `grdr content lint --corpus` reads, in MiB.
    pub content_corpus_max_mb: u32,
    /// Largest signing key file `grdr content sign` reads, in bytes.
    pub content_sign_key_max_bytes: u64,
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
    pub local_identity: EndpointLocalIdentityLimits,
    pub session_join: EndpointSessionJoinLimits,
    pub attribution: EndpointAttributionLimits,
    pub hook: crate::limits_hook::EndpointHookLimits,
    pub sandbox: EndpointSandboxLimits,
    pub discovery: EndpointDiscoveryLimits,
    pub proxy_mitm: EndpointProxyMitmLimits,
    pub mcp: crate::limits_mcp::EndpointMcpLimits,
    pub session: crate::limits_session::EndpointSessionLimits,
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
    pub seccheck_frame_max_bytes: u32,
    pub seccheck_connections_max: u32,
    pub seccheck_accept_poll_ms: u32,
    pub seccheck_queue_max: u32,
    pub seccheck_pending_max: u32,
    pub seccheck_memory_max_bytes: u64,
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
    /// Largest AMSI content, in bytes, streamed to the daemon; the rest is reported truncated.
    pub amsi_max_stream_bytes: usize,
    /// Bytes each AMSI chunk repeats from the previous one so a match across a boundary is seen.
    pub amsi_stream_overlap_bytes: usize,
    /// Agent-lineage processes the shared AMSI lineage table holds at once.
    pub amsi_lineage_max_processes: usize,
    pub driver_reply_deadline_ms: u32,
    pub driver_reply_deadline_max_ms: u32,
    pub driver_clean_uptime_reset_s: u64,
    pub driver_max_early_bugchecks: u32,
    pub driver_tracked_pids_max: usize,
    pub driver_floor_patterns_max: usize,
    pub driver_floor_pattern_max_chars: usize,
    pub driver_max_payload_bytes: u32,
    pub max_buffered_findings: usize,
    pub wfp_sublayer_weight: u16,
    pub wfp_weight_block_all: u64,
    pub wfp_weight_allow_proxy: u64,
    pub wfp_weight_block_console_loopback: u64,
    pub wfp_bfe_lag_rearm_max_attempts: u32,
    pub wsl_enroll_token_ttl_s: u64,
    pub wsl_max_pending_tokens: usize,
    pub wsl_guest_io_timeout_ms: u32,
    pub wsl_guest_max_connections: usize,
    pub wsl_guest_max_connections_per_vm: usize,
    pub wsl_pipe_poll_ms: u32,
    /// Largest event payload, in bytes, a guest may send in one stream frame.
    pub wsl_stream_max_payload_bytes: usize,
    /// Frames per second one guest connection may send before the host drops it.
    pub wsl_stream_max_frames_per_s: u32,
    /// How often a guest sends a heartbeat, in milliseconds.
    pub wsl_stream_heartbeat_ms: u32,
    /// How often the guest sensor is polled for events, in milliseconds.
    pub wsl_guest_poll_ms: u32,
    /// Silence on a guest connection, in milliseconds, after which the guest counts as missing.
    pub wsl_stream_heartbeat_timeout_ms: u32,
    /// Guest events the host holds for the engine before it drops the newest and reports it.
    pub wsl_stream_queue_events: usize,
    /// Seconds a missing guest stays reported before the host forgets it.
    pub wsl_guest_gap_retention_s: u64,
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
    pub helper_exec_wait_ms: u32,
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
pub struct EndpointEnrolmentLimits {
    pub record_max_bytes: u64,
    pub credential_file_max_bytes: u64,
    pub audit_scan_max_bytes: u64,
    pub verify_timeout_ms: u64,
    pub join_timeout_ms: u64,
    pub join_checkin_interval_ms: u64,
    pub join_poll_interval_ms: u64,
    pub service_wait_ms: u64,
    pub key_min_chars: u64,
    pub key_max_chars: u64,
    pub state_reset_request_ttl_s: u64,
    pub state_reset_request_max_future_s: u64,
    pub server_list_max_items: usize,
    pub server_text_max_chars: usize,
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
    pub console_quoted_max_chars: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackLimits {
    pub essentials_max_kb: u32,
    pub detections_max_mb: u32,
    pub intel_base_max_mb: u32,
    pub intel_daily_segment_max_kb: u32,
    pub max_pack_bundle_mb: u32,
    pub artifact_inspection_max_kb: u32,
    pub artifact_scan_max_mb: u32,
    pub artifact_scan_max_files: u32,
    pub schedule_windows_per_layer_max: usize,
    pub schedule_ranges_per_window_max: usize,
    pub schedule_windows_per_bundle_max: usize,
    pub org_intel_max_kb: u32,
    pub org_intel_max_files: u32,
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
    pub connector_wasm: crate::limits_connector_wasm::WasmComponentLimits,
    pub ingest: ServerIngestLimits,
    pub detect: ServerDetectLimits,
    pub lake: ServerLakeLimits,
    pub relational: ServerRelationalLimits,
    pub tenancy: ServerTenancyLimits,
    pub preflight: ServerPreflightLimits,
    pub enrolment: ServerEnrolmentLimits,
    pub tls: ServerTlsLimits,
    pub keys: ServerKeysLimits,
    pub operator: ServerOperatorLimits,
    pub rest: ServerRestLimits,
    pub mcp: ServerMcpLimits,
    pub rpc: ServerRpcLimits,
    pub tiers: ServerTierLimits,
    pub router: ServerRouterLimits,
    pub scale: ServerScaleLimits,
    pub outbox: ServerOutboxLimits,
    pub integrations: ServerIntegrationsLimits,
    pub judge: crate::limits_judge::ServerJudgeLimits,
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
    /// The smallest request-body limit `--max-body-bytes` may set.
    pub min_body_bytes: usize,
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
    pub confirmation_nonce_secs: u64,
    pub console_launch_secs: u64,
    pub cors_preflight_max_age_secs: u64,
    pub shutdown_drain_ms: u64,
    pub console_session_secs: u64,
    pub console_session_idle_secs: u64,
    pub idempotency_entries_per_tenant: usize,
    pub policy_changes_per_tenant: usize,
    pub managed_resources_per_collection: usize,
    pub mcp_proposals_per_tenant: usize,
    pub audit_ring_total_entries: usize,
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
    pub segment_max_rows: u32,
    pub zstd_level: u32,
    pub bloom_filter_fpp: f64,
    pub bloom_filter_min_rows: u32,
    pub query_memory_bytes: u64,
    pub query_prefetch_batches: u32,
    pub query_batch_rows: u32,
    pub read_merge_gap_bytes: u32,
    pub query_default_rows: u32,
    pub query_max_rows: u32,
    pub query_max_group_by_keys: u32,
    pub compaction_merge_buffer_rows: u32,
}
