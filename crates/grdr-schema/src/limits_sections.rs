// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_activity::{ACTIVITY_KEYS, ACTIVITY_SECTION};
use crate::limits_airgap::{AIRGAP_KEYS, AIRGAP_SECTION};
use crate::limits_attribution::{ATTRIBUTION_KEYS, ATTRIBUTION_SECTION};
use crate::limits_connector_wasm::{CONNECTOR_WASM_KEYS, CONNECTOR_WASM_SECTION};
use crate::limits_detect::{DETECT_TUNING_KEYS, DETECT_TUNING_SECTION};
use crate::limits_discovery::{DISCOVERY_KEYS, DISCOVERY_SECTION};
use crate::limits_egress::{EGRESS_DELIVERY_KEYS, EGRESS_DELIVERY_SECTION};
use crate::limits_filter::{FILTER_KEYS, FILTER_SECTION};
use crate::limits_mcp::{MCP_KEYS, MCP_SECTION};
use crate::limits_model::{MODEL_KEYS, MODEL_SECTION};
use crate::limits_proxy_mitm::{PROXY_MITM_KEYS, PROXY_MITM_SECTION};
use crate::limits_sections_server::SERVER_SECTIONS;
use crate::limits_session_join::{SESSION_JOIN_KEYS, SESSION_JOIN_SECTION};
use crate::limits_updater::{UPDATER_KEYS, UPDATER_SECTION};
use crate::limits_workspace_baseline::{WORKSPACE_BASELINE_KEYS, WORKSPACE_BASELINE_SECTION};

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
    (CONNECTOR_WASM_SECTION, CONNECTOR_WASM_KEYS),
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
    crate::limits_latency::LATENCY_ALLOWED_SECTION,
    crate::limits_ipc::IPC_ALLOWED_SECTION,
    (
        crate::limits_validate_enrolment::ENDPOINT_ENROLMENT_SECTION,
        crate::limits_validate_enrolment::ENDPOINT_ENROLMENT_KEYS,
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
    crate::limits_linux_sensor::LINUX_SENSOR_ALLOWED_SECTION,
    (
        "endpoint.macos_sensor",
        &[
            "max_queued_events",
            "max_callback_batch",
            "fsevents_latency_ms",
            "max_pending_handoff_paths",
        ],
    ),
    crate::limits_validate_windows::WINDOWS_SENSOR_ALLOWED_SECTION,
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
    (DISCOVERY_SECTION, DISCOVERY_KEYS),
    (PROXY_MITM_SECTION, PROXY_MITM_KEYS),
    (MCP_SECTION, MCP_KEYS),
    (
        crate::limits_session::SESSION_SECTION,
        crate::limits_session::SESSION_KEYS,
    ),
    (SESSION_JOIN_SECTION, SESSION_JOIN_KEYS),
    (ATTRIBUTION_SECTION, ATTRIBUTION_KEYS),
    (EGRESS_DELIVERY_SECTION, EGRESS_DELIVERY_KEYS),
    (DETECT_TUNING_SECTION, DETECT_TUNING_KEYS),
    (
        "packs",
        &[
            "essentials_max_kb",
            "detections_max_mb",
            "intel_base_max_mb",
            "intel_daily_segment_max_kb",
            "max_pack_bundle_mb",
            "artifact_inspection_max_kb",
            "artifact_scan_max_mb",
            "artifact_scan_max_files",
            "schedule_windows_per_layer_max",
            "schedule_ranges_per_window_max",
            "schedule_windows_per_bundle_max",
            "org_intel_max_kb",
            "org_intel_max_files",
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
    (
        "cli",
        &[
            "lineage_query_timeout_ms",
            "content_bench_match_p99_ns",
            "content_bench_miss_p99_ns",
            "content_bench_min_iterations",
            "content_corpus_max_mb",
            "content_sign_key_max_bytes",
        ],
    ),
    (ACTIVITY_SECTION, ACTIVITY_KEYS),
    (FILTER_SECTION, FILTER_KEYS),
    (WORKSPACE_BASELINE_SECTION, WORKSPACE_BASELINE_KEYS),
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
    (
        crate::limits_docs::DOCS_SECTION,
        crate::limits_docs::DOCS_KEYS,
    ),
    (
        crate::limits_release_tuf::RELEASE_TUF_SECTION,
        crate::limits_release_tuf::RELEASE_TUF_KEYS,
    ),
];

pub(crate) fn allowed_keys_for_section(section: &str) -> Option<&'static [&'static str]> {
    ALLOWED_SECTIONS
        .iter()
        .chain(SERVER_SECTIONS.iter())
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
