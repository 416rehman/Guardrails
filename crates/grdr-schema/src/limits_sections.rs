// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_airgap::{AIRGAP_KEYS, AIRGAP_SECTION};
use crate::limits_egress::{EGRESS_DELIVERY_KEYS, EGRESS_DELIVERY_SECTION};
use crate::limits_model::{MODEL_KEYS, MODEL_SECTION};
use crate::limits_proxy_mitm::{PROXY_MITM_KEYS, PROXY_MITM_SECTION};
use crate::limits_updater::{UPDATER_KEYS, UPDATER_SECTION};

const RETRY_KEYS: &[&str] = &[
    "max_attempts",
    "initial_backoff_ms",
    "max_backoff_ms",
    "multiplier",
    "jitter",
];

const ALLOWED_SECTIONS: &[(&str, &[&str])] = &[
    ("", &["schema"]),
    (AIRGAP_SECTION, AIRGAP_KEYS),
    (UPDATER_SECTION, UPDATER_KEYS),
    (
        "endpoint.memory_mb",
        &[
            "daemon",
            "engine",
            "uplink",
            "proxy",
            "tray",
            "console",
            "updater",
            "approve",
            "total_resident_target",
        ],
    ),
    ("endpoint.cpu_pct", &["idle_max"]),
    crate::limits_hook::HOOK_ALLOWED_SECTION,
    (
        "endpoint.disk_mb",
        &["total_cap", "spool_cap", "decision_reserve", "cache_cap"],
    ),
    (
        "endpoint.latency_ms",
        &[
            "hook_linux_p50",
            "hook_linux_p99",
            "hook_macos_p50",
            "hook_macos_p99",
            "hook_windows_p50",
            "hook_windows_p99",
            "shim_hang_max",
            "watchdog_margin",
            "policy_1000_p99",
            "fastpath_cached_us",
            "fastpath_uncached_us",
            "proxy_added_p99",
            "proxy_first_byte_p99",
        ],
    ),
    crate::limits_ipc::IPC_ALLOWED_SECTION,
    (
        "endpoint.enrolment",
        &[
            "record_max_bytes",
            "credential_file_max_bytes",
            "audit_scan_max_bytes",
            "verify_timeout_ms",
            "state_reset_request_ttl_s",
            "state_reset_request_max_future_s",
        ],
    ),
    (
        "endpoint.prompts",
        &[
            "median_per_dev_day",
            "p95_per_dev_day",
            "max_opaque_pct",
            "arm_default_ms",
            "arm_irreversible_ms",
            "user_widening_timelock_s",
            "block_toast_cooldown_s",
            "step_up_timeout_s",
            "local_approval_queue_max",
            "local_approval_sessions_max",
            "local_approval_ttl_s",
            "dialog_call_preview_max_chars",
            "dialog_short_max_chars",
            "dialog_medium_max_chars",
            "dialog_long_max_chars",
            "dialog_reference_chars",
            "once_grant_ttl_s",
        ],
    ),
    (
        "endpoint.ui",
        &[
            "tray_poll_min_s",
            "tray_poll_max_s",
            "desktop_poll_connected_ms",
            "desktop_poll_max_backoff_ms",
            "tray_snooze_short_min",
            "tray_snooze_medium_min",
            "tray_snooze_long_min",
            "tray_max_pending_menu_items",
            "tray_host_timer_ms",
            "tray_menu_wrap_px",
            "desktop_receipt_fetch_limit",
            "desktop_cluster_cap",
            "desktop_chip_max_chars",
            "console_quoted_max_chars",
        ],
    ),
    (
        "endpoint.linux_sensor",
        &[
            "catalogue_file_max_bytes",
            "seccheck_line_max_bytes",
            "cri_field_max_bytes",
            "cri_annotations_max",
            "trampoline_cap",
            "trampoline_slots_enforce",
            "dns_map_max_entries",
            "expectation_map_max_entries",
            "protected_inodes_max_entries",
            "proc_lineage_max_entries",
            "net_scope_policy_max_entries",
            "broker_sockets_max_entries",
            "self_protect_max_entries",
            "session_cgroups_max_entries",
            "ringbuf_size_per_cpu_bytes",
            "dns_ttl_max_secs",
            "dns_upstream_timeout_ms",
            "dns_message_max_bytes",
            "cri_request_timeout_ms",
            "cri_message_max_bytes",
            "fanotify_hold_max_ms",
            "fanotify_worker_threads",
            "seccheck_read_timeout_ms",
            "store_watch_processes_max",
            "store_watch_findings_max",
            "cri_containers_max",
            "cri_poll_interval_s",
            "cgroup_scan_entries_max",
            "ring_drain_frames_max",
            "kernel_object_max_bytes",
            "kernel_btf_max_bytes",
            "kernel_config_max_bytes",
            "fanotify_poll_ms",
            "dns_workers",
            "dns_peer_queries_per_s",
            "dns_peers_max",
            "dns_listen_poll_ms",
            "dns_failure_backoff_ms",
            "seccomp_send_max_bytes",
        ],
    ),
    (
        "endpoint.macos_sensor",
        &[
            "max_queued_events",
            "max_callback_batch",
            "fsevents_latency_ms",
            "max_pending_handoff_paths",
        ],
    ),
    (
        "endpoint.windows_sensor",
        &[
            "etw_buffer_size_kb",
            "etw_min_buffers",
            "etw_max_buffers",
            "etw_flush_timer_secs",
            "etw_channel_cap",
            "etw_agent_keys_max",
            "etw_member_handles_max",
            "etw_delivery_horizon_s",
            "amsi_client_timeout_ms",
            "amsi_server_io_timeout_ms",
            "amsi_server_max_clients",
            "amsi_fault_trip_count",
            "amsi_fault_window_s",
            "amsi_max_stream_bytes",
            "amsi_stream_overlap_bytes",
            "amsi_lineage_max_processes",
            "driver_reply_deadline_ms",
            "driver_reply_deadline_max_ms",
            "driver_clean_uptime_reset_s",
            "driver_max_early_bugchecks",
            "driver_tracked_pids_max",
            "driver_floor_patterns_max",
            "driver_floor_pattern_max_chars",
            "driver_max_payload_bytes",
            "max_buffered_findings",
            "wfp_sublayer_weight",
            "wfp_weight_block_all",
            "wfp_weight_allow_proxy",
            "wfp_weight_block_console_loopback",
            "wsl_enroll_token_ttl_s",
            "wsl_max_pending_tokens",
            "wsl_guest_io_timeout_ms",
            "wsl_guest_max_connections",
            "wsl_guest_max_connections_per_vm",
            "wsl_pipe_poll_ms",
            "eventlog_xml_queue_max",
            "ai_payload_max_chars",
            "odr_output_max_bytes",
            "odr_timeout_ms",
            "odr_dollar_accounts_max",
            "process_snapshot_max",
        ],
    ),
    (
        "endpoint.sandbox",
        &[
            "floor_pubkey_max_bytes",
            "seccomp_denied_rules_max",
            "default_memory_limit_bytes",
            "default_cgroup_pids_max",
            "bridge_io_timeout_s",
            "bridge_accept_poll_ms",
            "bridge_connections_max",
            "helper_exec_wait_ms",
        ],
    ),
    (PROXY_MITM_SECTION, PROXY_MITM_KEYS),
    (EGRESS_DELIVERY_SECTION, EGRESS_DELIVERY_KEYS),
    (
        "packs",
        &[
            "essentials_max_kb",
            "detections_max_mb",
            "intel_base_max_mb",
            "intel_daily_segment_max_kb",
            "max_pack_bundle_mb",
        ],
    ),
    (
        "uplink.schedule",
        &[
            "spine_interval_s",
            "spine_max_interval_s",
            "heartbeat_interval_s",
            "reconnect_spread_ms",
            "backfill_target_hours_low",
            "backfill_target_hours_high",
            "max_batch_bytes",
            "max_batch_events",
            "tuf_timestamp_stale_s",
            "stale_after_days",
            "kill_delivery_target_s",
            "kill_delivery_max_s",
            "policy_rollout_p99_s",
            "destructive_cmds_per_10m_max",
            "offline_renewal_days",
            "fleet_response_key_hours",
            "fleet_response_signature_ttl_s",
            "fleet_response_signature_max_ttl_s",
            "checkin_reply_max_skew_s",
            "checkin_key_id_max_chars",
        ],
    ),
    ("retry.uplink_reconnect", RETRY_KEYS),
    ("retry.ingest_flush", RETRY_KEYS),
    ("retry.kms_unwrap", RETRY_KEYS),
    ("retry.webhook_deliver", RETRY_KEYS),
    ("cli", &["lineage_query_timeout_ms"]),
    ("broker", &["max_worker_threads"]),
    (
        "broker.circuit_breaker",
        &[
            "consecutive_failures",
            "window_ms",
            "min_calls",
            "error_rate_bp",
            "cooldown_ms",
            "max_outcomes",
        ],
    ),
    (MODEL_SECTION, MODEL_KEYS),
];

pub(crate) fn allowed_keys_for_section(section: &str) -> Option<&'static [&'static str]> {
    ALLOWED_SECTIONS
        .iter()
        .chain(crate::limits_sections_server::SERVER_SECTIONS.iter())
        .find(|(sec, _)| *sec == section)
        .map(|(_, keys)| *keys)
}

#[cfg(test)]
mod tests {
    use super::{ALLOWED_SECTIONS, allowed_keys_for_section};
    use crate::limits_sections_server::SERVER_SECTIONS;
    use std::collections::BTreeSet;

    #[test]
    fn allowed_sections_partition_has_no_duplicates_and_keeps_server_operator() {
        let mut seen = BTreeSet::new();
        for (section, keys) in ALLOWED_SECTIONS.iter().chain(SERVER_SECTIONS.iter()) {
            assert!(
                seen.insert(*section),
                "duplicate section in allowlist: {section}"
            );
            assert!(
                !keys.is_empty(),
                "section should declare allowed keys: {section}"
            );
        }
        let op_keys = allowed_keys_for_section("server.operator");
        assert!(op_keys.is_some_and(|keys| keys.contains(&"support_record_retention_days")));
    }
}
