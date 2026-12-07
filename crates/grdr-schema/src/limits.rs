// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_airgap::parse_airgap;
use crate::limits_egress::parse_egress;
pub use crate::limits_egress::{EgressDeliveryLimits, EgressLimits};
use crate::limits_model::parse_model;
pub use crate::limits_model::{ModelLimits, ModelRepeatedItemLimits};
use crate::limits_parse::{
    SectionMap, parse_broker, parse_schema_version, parse_sections, req_f64, req_str, req_u16,
    req_u32, req_u64, req_usize,
};
pub use crate::limits_proxy_mitm::EndpointProxyMitmLimits;
use crate::limits_proxy_mitm::parse_proxy_mitm;
pub use crate::limits_types::*;
use crate::limits_updater::parse_updater;
pub use crate::limits_validate::validate_limits;

pub const EMBEDDED_LIMITS_TOML: &str = include_str!("../../../contracts/limits.toml");

pub fn load_embedded_limits() -> Result<LimitsConfig, LimitsError> {
    parse_limits_toml(EMBEDDED_LIMITS_TOML)
}

pub fn parse_limits_toml(src: &str) -> Result<LimitsConfig, LimitsError> {
    let sections = parse_sections(src)?;
    let schema = parse_schema_version(&sections)?;
    let cfg = LimitsConfig {
        schema,
        endpoint: parse_endpoint(&sections)?,
        packs: parse_packs(&sections)?,
        uplink: parse_uplink(&sections)?,
        retry: parse_retry(&sections)?,
        server: parse_server(&sections)?,
        broker: parse_broker(&sections)?,
        airgap: parse_airgap(&sections)?,
        updater: parse_updater(&sections)?,
        egress: parse_egress(&sections)?,
        cli: crate::limits_cli::parse_cli(&sections)?,
        model: parse_model(&sections)?,
    };
    validate_limits(&cfg)?;
    Ok(cfg)
}

fn parse_endpoint(sections: &SectionMap<'_>) -> Result<EndpointLimits, LimitsError> {
    let (m, d, l, en, p, ls, ms, ws, sb) = (
        "endpoint.memory_mb",
        "endpoint.disk_mb",
        "endpoint.latency_ms",
        "endpoint.enrolment",
        "endpoint.prompts",
        "endpoint.linux_sensor",
        "endpoint.macos_sensor",
        "endpoint.windows_sensor",
        "endpoint.sandbox",
    );
    Ok(EndpointLimits {
        memory_mb: EndpointMemoryMb {
            daemon: req_u32(sections, m, "daemon")?,
            engine: req_u32(sections, m, "engine")?,
            uplink: req_u32(sections, m, "uplink")?,
            proxy: req_u32(sections, m, "proxy")?,
            tray: req_u32(sections, m, "tray")?,
            console: req_u32(sections, m, "console")?,
            updater: req_u32(sections, m, "updater")?,
            approve: req_u32(sections, m, "approve")?,
            total_resident_target: req_u32(sections, m, "total_resident_target")?,
        },
        cpu_pct: EndpointCpuPct {
            idle_max: req_f64(sections, "endpoint.cpu_pct", "idle_max")?,
        },
        disk_mb: EndpointDiskMb {
            total_cap: req_u32(sections, d, "total_cap")?,
            spool_cap: req_u32(sections, d, "spool_cap")?,
            decision_reserve: req_u32(sections, d, "decision_reserve")?,
            cache_cap: req_u32(sections, d, "cache_cap")?,
        },
        latency_ms: EndpointLatencyMs {
            hook_linux_p50: req_u32(sections, l, "hook_linux_p50")?,
            hook_linux_p99: req_u32(sections, l, "hook_linux_p99")?,
            hook_macos_p50: req_u32(sections, l, "hook_macos_p50")?,
            hook_macos_p99: req_u32(sections, l, "hook_macos_p99")?,
            hook_windows_p50: req_u32(sections, l, "hook_windows_p50")?,
            hook_windows_p99: req_u32(sections, l, "hook_windows_p99")?,
            shim_hang_max: req_u32(sections, l, "shim_hang_max")?,
            watchdog_margin: req_u32(sections, l, "watchdog_margin")?,
            policy_1000_p99: req_u32(sections, l, "policy_1000_p99")?,
            fastpath_cached_us: req_u32(sections, l, "fastpath_cached_us")?,
            fastpath_uncached_us: req_u32(sections, l, "fastpath_uncached_us")?,
            proxy_added_p99: req_u32(sections, l, "proxy_added_p99")?,
            proxy_first_byte_p99: req_u32(sections, l, "proxy_first_byte_p99")?,
        },
        ipc: crate::limits_ipc::parse_ipc(sections)?,
        enrolment: EndpointEnrolmentLimits {
            record_max_bytes: req_u64(sections, en, "record_max_bytes")?,
            credential_file_max_bytes: req_u64(sections, en, "credential_file_max_bytes")?,
            audit_scan_max_bytes: req_u64(sections, en, "audit_scan_max_bytes")?,
            verify_timeout_ms: req_u64(sections, en, "verify_timeout_ms")?,
            state_reset_request_ttl_s: req_u64(sections, en, "state_reset_request_ttl_s")?,
            state_reset_request_max_future_s: req_u64(
                sections,
                en,
                "state_reset_request_max_future_s",
            )?,
        },
        prompts: EndpointPromptLimits {
            median_per_dev_day: req_u32(sections, p, "median_per_dev_day")?,
            p95_per_dev_day: req_u32(sections, p, "p95_per_dev_day")?,
            max_opaque_pct: req_f64(sections, p, "max_opaque_pct")?,
            arm_default_ms: req_u64(sections, p, "arm_default_ms")?,
            arm_irreversible_ms: req_u64(sections, p, "arm_irreversible_ms")?,
            user_widening_timelock_s: req_u64(sections, p, "user_widening_timelock_s")?,
            block_toast_cooldown_s: req_u64(sections, p, "block_toast_cooldown_s")?,
            step_up_timeout_s: req_u64(sections, p, "step_up_timeout_s")?,
            local_approval_queue_max: req_usize(sections, p, "local_approval_queue_max")?,
            local_approval_sessions_max: req_usize(sections, p, "local_approval_sessions_max")?,
            local_approval_ttl_s: req_u64(sections, p, "local_approval_ttl_s")?,
            dialog_call_preview_max_chars: req_u64(sections, p, "dialog_call_preview_max_chars")?,
            dialog_short_max_chars: req_u64(sections, p, "dialog_short_max_chars")?,
            dialog_medium_max_chars: req_u64(sections, p, "dialog_medium_max_chars")?,
            dialog_long_max_chars: req_u64(sections, p, "dialog_long_max_chars")?,
            dialog_reference_chars: req_u64(sections, p, "dialog_reference_chars")?,
            once_grant_ttl_s: req_u64(sections, p, "once_grant_ttl_s")?,
        },
        ui: EndpointUiLimits {
            tray_poll_min_s: req_u64(sections, "endpoint.ui", "tray_poll_min_s")?,
            tray_poll_max_s: req_u64(sections, "endpoint.ui", "tray_poll_max_s")?,
            desktop_poll_connected_ms: req_u64(
                sections,
                "endpoint.ui",
                "desktop_poll_connected_ms",
            )?,
            desktop_poll_max_backoff_ms: req_u64(
                sections,
                "endpoint.ui",
                "desktop_poll_max_backoff_ms",
            )?,
            tray_snooze_short_min: req_u64(sections, "endpoint.ui", "tray_snooze_short_min")?,
            tray_snooze_medium_min: req_u64(sections, "endpoint.ui", "tray_snooze_medium_min")?,
            tray_snooze_long_min: req_u64(sections, "endpoint.ui", "tray_snooze_long_min")?,
            tray_max_pending_menu_items: req_u64(
                sections,
                "endpoint.ui",
                "tray_max_pending_menu_items",
            )?,
            tray_host_timer_ms: req_u64(sections, "endpoint.ui", "tray_host_timer_ms")?,
            tray_menu_wrap_px: req_u64(sections, "endpoint.ui", "tray_menu_wrap_px")?,
            desktop_receipt_fetch_limit: req_u64(
                sections,
                "endpoint.ui",
                "desktop_receipt_fetch_limit",
            )?,
            desktop_cluster_cap: req_u64(sections, "endpoint.ui", "desktop_cluster_cap")?,
            desktop_chip_max_chars: req_u64(sections, "endpoint.ui", "desktop_chip_max_chars")?,
            console_quoted_max_chars: req_u64(sections, "endpoint.ui", "console_quoted_max_chars")?,
        },
        linux_sensor: EndpointLinuxSensorLimits {
            catalogue_file_max_bytes: req_u64(sections, ls, "catalogue_file_max_bytes")?,
            seccheck_line_max_bytes: req_usize(sections, ls, "seccheck_line_max_bytes")?,
            cri_field_max_bytes: req_usize(sections, ls, "cri_field_max_bytes")?,
            cri_annotations_max: req_usize(sections, ls, "cri_annotations_max")?,
            trampoline_cap: req_u16(sections, ls, "trampoline_cap")?,
            trampoline_slots_enforce: req_u16(sections, ls, "trampoline_slots_enforce")?,
            dns_map_max_entries: req_u32(sections, ls, "dns_map_max_entries")?,
            expectation_map_max_entries: req_u32(sections, ls, "expectation_map_max_entries")?,
            protected_inodes_max_entries: req_u32(sections, ls, "protected_inodes_max_entries")?,
            proc_lineage_max_entries: req_u32(sections, ls, "proc_lineage_max_entries")?,
            net_scope_policy_max_entries: req_u32(sections, ls, "net_scope_policy_max_entries")?,
            broker_sockets_max_entries: req_u32(sections, ls, "broker_sockets_max_entries")?,
            self_protect_max_entries: req_u32(sections, ls, "self_protect_max_entries")?,
            session_cgroups_max_entries: req_u32(sections, ls, "session_cgroups_max_entries")?,
            ringbuf_size_per_cpu_bytes: req_u32(sections, ls, "ringbuf_size_per_cpu_bytes")?,
            dns_ttl_max_secs: req_u32(sections, ls, "dns_ttl_max_secs")?,
            dns_upstream_timeout_ms: req_u32(sections, ls, "dns_upstream_timeout_ms")?,
            dns_message_max_bytes: req_u32(sections, ls, "dns_message_max_bytes")?,
            cri_request_timeout_ms: req_u32(sections, ls, "cri_request_timeout_ms")?,
            cri_message_max_bytes: req_u32(sections, ls, "cri_message_max_bytes")?,
            fanotify_hold_max_ms: req_u32(sections, ls, "fanotify_hold_max_ms")?,
            fanotify_worker_threads: req_u32(sections, ls, "fanotify_worker_threads")?,
            seccheck_read_timeout_ms: req_u32(sections, ls, "seccheck_read_timeout_ms")?,
            store_watch_processes_max: req_u32(sections, ls, "store_watch_processes_max")?,
            store_watch_findings_max: req_u32(sections, ls, "store_watch_findings_max")?,
            cri_containers_max: req_u32(sections, ls, "cri_containers_max")?,
            cri_poll_interval_s: req_u32(sections, ls, "cri_poll_interval_s")?,
            cgroup_scan_entries_max: req_u32(sections, ls, "cgroup_scan_entries_max")?,
            ring_drain_frames_max: req_u32(sections, ls, "ring_drain_frames_max")?,
            kernel_object_max_bytes: req_u32(sections, ls, "kernel_object_max_bytes")?,
            kernel_btf_max_bytes: req_u32(sections, ls, "kernel_btf_max_bytes")?,
            kernel_config_max_bytes: req_u32(sections, ls, "kernel_config_max_bytes")?,
            fanotify_poll_ms: req_u32(sections, ls, "fanotify_poll_ms")?,
            dns_workers: req_u32(sections, ls, "dns_workers")?,
            dns_peer_queries_per_s: req_u32(sections, ls, "dns_peer_queries_per_s")?,
            dns_peers_max: req_u32(sections, ls, "dns_peers_max")?,
            dns_listen_poll_ms: req_u32(sections, ls, "dns_listen_poll_ms")?,
            dns_failure_backoff_ms: req_u32(sections, ls, "dns_failure_backoff_ms")?,
            seccomp_send_max_bytes: req_u32(sections, ls, "seccomp_send_max_bytes")?,
        },
        macos_sensor: EndpointMacOsSensorLimits {
            max_queued_events: req_usize(sections, ms, "max_queued_events")?,
            max_callback_batch: req_usize(sections, ms, "max_callback_batch")?,
            fsevents_latency_ms: req_u64(sections, ms, "fsevents_latency_ms")?,
            max_pending_handoff_paths: req_usize(sections, ms, "max_pending_handoff_paths")?,
        },
        windows_sensor: EndpointWindowsSensorLimits {
            etw_buffer_size_kb: req_u32(sections, ws, "etw_buffer_size_kb")?,
            etw_min_buffers: req_u32(sections, ws, "etw_min_buffers")?,
            etw_max_buffers: req_u32(sections, ws, "etw_max_buffers")?,
            etw_flush_timer_secs: req_u32(sections, ws, "etw_flush_timer_secs")?,
            etw_channel_cap: req_usize(sections, ws, "etw_channel_cap")?,
            etw_agent_keys_max: req_usize(sections, ws, "etw_agent_keys_max")?,
            etw_member_handles_max: req_usize(sections, ws, "etw_member_handles_max")?,
            etw_delivery_horizon_s: req_u64(sections, ws, "etw_delivery_horizon_s")?,
            amsi_client_timeout_ms: req_u32(sections, ws, "amsi_client_timeout_ms")?,
            amsi_server_io_timeout_ms: req_u32(sections, ws, "amsi_server_io_timeout_ms")?,
            amsi_server_max_clients: req_u32(sections, ws, "amsi_server_max_clients")?,
            amsi_fault_trip_count: req_u32(sections, ws, "amsi_fault_trip_count")?,
            amsi_fault_window_s: req_u64(sections, ws, "amsi_fault_window_s")?,
            amsi_max_stream_bytes: req_usize(sections, ws, "amsi_max_stream_bytes")?,
            amsi_stream_overlap_bytes: req_usize(sections, ws, "amsi_stream_overlap_bytes")?,
            amsi_lineage_max_processes: req_usize(sections, ws, "amsi_lineage_max_processes")?,
            driver_reply_deadline_ms: req_u32(sections, ws, "driver_reply_deadline_ms")?,
            driver_reply_deadline_max_ms: req_u32(sections, ws, "driver_reply_deadline_max_ms")?,
            driver_clean_uptime_reset_s: req_u64(sections, ws, "driver_clean_uptime_reset_s")?,
            driver_max_early_bugchecks: req_u32(sections, ws, "driver_max_early_bugchecks")?,
            driver_tracked_pids_max: req_usize(sections, ws, "driver_tracked_pids_max")?,
            driver_floor_patterns_max: req_usize(sections, ws, "driver_floor_patterns_max")?,
            driver_floor_pattern_max_chars: req_usize(
                sections,
                ws,
                "driver_floor_pattern_max_chars",
            )?,
            driver_max_payload_bytes: req_u32(sections, ws, "driver_max_payload_bytes")?,
            max_buffered_findings: req_usize(sections, ws, "max_buffered_findings")?,
            wfp_sublayer_weight: req_u16(sections, ws, "wfp_sublayer_weight")?,
            wfp_weight_block_all: req_u64(sections, ws, "wfp_weight_block_all")?,
            wfp_weight_allow_proxy: req_u64(sections, ws, "wfp_weight_allow_proxy")?,
            wfp_weight_block_console_loopback: req_u64(
                sections,
                ws,
                "wfp_weight_block_console_loopback",
            )?,
            wsl_enroll_token_ttl_s: req_u64(sections, ws, "wsl_enroll_token_ttl_s")?,
            wsl_max_pending_tokens: req_usize(sections, ws, "wsl_max_pending_tokens")?,
            wsl_guest_io_timeout_ms: req_u32(sections, ws, "wsl_guest_io_timeout_ms")?,
            wsl_guest_max_connections: req_usize(sections, ws, "wsl_guest_max_connections")?,
            wsl_guest_max_connections_per_vm: req_usize(
                sections,
                ws,
                "wsl_guest_max_connections_per_vm",
            )?,
            wsl_pipe_poll_ms: req_u32(sections, ws, "wsl_pipe_poll_ms")?,
            eventlog_xml_queue_max: req_usize(sections, ws, "eventlog_xml_queue_max")?,
            ai_payload_max_chars: req_usize(sections, ws, "ai_payload_max_chars")?,
            odr_output_max_bytes: req_usize(sections, ws, "odr_output_max_bytes")?,
            odr_timeout_ms: req_u32(sections, ws, "odr_timeout_ms")?,
            odr_dollar_accounts_max: req_usize(sections, ws, "odr_dollar_accounts_max")?,
            process_snapshot_max: req_usize(sections, ws, "process_snapshot_max")?,
        },
        sandbox: EndpointSandboxLimits {
            floor_pubkey_max_bytes: req_usize(sections, sb, "floor_pubkey_max_bytes")?,
            seccomp_denied_rules_max: req_usize(sections, sb, "seccomp_denied_rules_max")?,
            default_memory_limit_bytes: req_u64(sections, sb, "default_memory_limit_bytes")?,
            default_cgroup_pids_max: req_u32(sections, sb, "default_cgroup_pids_max")?,
            bridge_io_timeout_s: req_u32(sections, sb, "bridge_io_timeout_s")?,
            bridge_accept_poll_ms: req_u32(sections, sb, "bridge_accept_poll_ms")?,
            bridge_connections_max: req_u32(sections, sb, "bridge_connections_max")?,
            helper_exec_wait_ms: req_u32(sections, sb, "helper_exec_wait_ms")?,
        },
        local_identity: crate::limits_local_identity::parse_local_identity(sections)?,
        hook: crate::limits_hook::parse_hook(sections)?,
        proxy_mitm: parse_proxy_mitm(sections)?,
    })
}

fn parse_packs(sections: &SectionMap<'_>) -> Result<PackLimits, LimitsError> {
    let s = "packs";
    Ok(PackLimits {
        essentials_max_kb: req_u32(sections, s, "essentials_max_kb")?,
        detections_max_mb: req_u32(sections, s, "detections_max_mb")?,
        intel_base_max_mb: req_u32(sections, s, "intel_base_max_mb")?,
        intel_daily_segment_max_kb: req_u32(sections, s, "intel_daily_segment_max_kb")?,
        max_pack_bundle_mb: req_u32(sections, s, "max_pack_bundle_mb")?,
    })
}

fn parse_uplink(sections: &SectionMap<'_>) -> Result<UplinkLimits, LimitsError> {
    let s = "uplink.schedule";
    Ok(UplinkLimits {
        schedule: UplinkScheduleLimits {
            spine_interval_s: req_u64(sections, s, "spine_interval_s")?,
            spine_max_interval_s: req_u64(sections, s, "spine_max_interval_s")?,
            heartbeat_interval_s: req_u64(sections, s, "heartbeat_interval_s")?,
            reconnect_spread_ms: req_u64(sections, s, "reconnect_spread_ms")?,
            backfill_target_hours_low: req_u32(sections, s, "backfill_target_hours_low")?,
            backfill_target_hours_high: req_u32(sections, s, "backfill_target_hours_high")?,
            max_batch_bytes: req_usize(sections, s, "max_batch_bytes")?,
            max_batch_events: req_usize(sections, s, "max_batch_events")?,
            tuf_timestamp_stale_s: req_u64(sections, s, "tuf_timestamp_stale_s")?,
            stale_after_days: req_u32(sections, s, "stale_after_days")?,
            kill_delivery_target_s: req_u64(sections, s, "kill_delivery_target_s")?,
            kill_delivery_max_s: req_u64(sections, s, "kill_delivery_max_s")?,
            policy_rollout_p99_s: req_u64(sections, s, "policy_rollout_p99_s")?,
            destructive_cmds_per_10m_max: req_u32(sections, s, "destructive_cmds_per_10m_max")?,
            offline_renewal_days: req_u32(sections, s, "offline_renewal_days")?,
            fleet_response_key_hours: req_u32(sections, s, "fleet_response_key_hours")?,
            fleet_response_signature_ttl_s: req_u64(sections, s, "fleet_response_signature_ttl_s")?,
            fleet_response_signature_max_ttl_s: req_u64(
                sections,
                s,
                "fleet_response_signature_max_ttl_s",
            )?,
            checkin_reply_max_skew_s: req_u64(sections, s, "checkin_reply_max_skew_s")?,
            checkin_key_id_max_chars: req_u32(sections, s, "checkin_key_id_max_chars")?,
        },
    })
}

fn parse_retry_policy(sections: &SectionMap<'_>, sec: &str) -> Result<RetryPolicy, LimitsError> {
    Ok(RetryPolicy {
        max_attempts: req_u32(sections, sec, "max_attempts")?,
        initial_backoff_ms: req_u64(sections, sec, "initial_backoff_ms")?,
        max_backoff_ms: req_u64(sections, sec, "max_backoff_ms")?,
        multiplier: req_f64(sections, sec, "multiplier")?,
        jitter: req_f64(sections, sec, "jitter")?,
    })
}

fn parse_retry(sections: &SectionMap<'_>) -> Result<RetryLimits, LimitsError> {
    Ok(RetryLimits {
        uplink_reconnect: parse_retry_policy(sections, "retry.uplink_reconnect")?,
        ingest_flush: parse_retry_policy(sections, "retry.ingest_flush")?,
        kms_unwrap: parse_retry_policy(sections, "retry.kms_unwrap")?,
        webhook_deliver: parse_retry_policy(sections, "retry.webhook_deliver")?,
    })
}

fn parse_server(sections: &SectionMap<'_>) -> Result<ServerLimits, LimitsError> {
    let (i, l, r, t, p, e, o, ob, ig) = (
        "server.ingest",
        "server.lake",
        "server.relational",
        "server.tenancy",
        "server.preflight",
        "server.enrolment",
        "server.operator",
        "server.outbox",
        "server.integrations",
    );
    let f = "server.federation";
    Ok(ServerLimits {
        federation: ServerFederationLimits {
            allowed_oidc_scopes: req_str(sections, f, "allowed_oidc_scopes")?
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            default_oidc_scopes: req_str(sections, f, "default_oidc_scopes")?
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            ssf_events_requested: req_str(sections, f, "ssf_events_requested")?
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            max_snapshot_bytes: req_usize(sections, f, "max_snapshot_bytes")?,
            device_expires_secs: req_u32(sections, f, "device_expires_secs")?,
            device_poll_interval_secs: req_u32(sections, f, "device_poll_interval_secs")?,
            max_device_codes: req_usize(sections, f, "max_device_codes")?,
            max_ssf_events: req_usize(sections, f, "max_ssf_events")?,
            max_leases: req_usize(sections, f, "max_leases")?,
            max_workload_issuers: req_usize(sections, f, "max_workload_issuers")?,
            jwks_cache_secs: req_u32(sections, f, "jwks_cache_secs")?,
        },
        ingest: ServerIngestLimits {
            max_body_bytes: req_usize(sections, i, "max_body_bytes")?,
            max_skew_seconds: req_u64(sections, i, "max_skew_seconds")?,
            ack_p99_ms: req_u32(sections, i, "ack_p99_ms")?,
            detection_lag_p99_ms: req_u32(sections, i, "detection_lag_p99_ms")?,
            freshness_p99_s: req_u32(sections, i, "freshness_p99_s")?,
            ha_endpoint_ceiling_5k: req_u32(sections, i, "ha_endpoint_ceiling_5k")?,
            ha_endpoint_ceiling_100k: req_u32(sections, i, "ha_endpoint_ceiling_100k")?,
            distributed_tls_conn_per_sec_per_cell: req_u32(
                sections,
                i,
                "distributed_tls_conn_per_sec_per_cell",
            )?,
        },
        lake: ServerLakeLimits {
            small_org_day_max_objects: req_u32(sections, l, "small_org_day_max_objects")?,
            small_org_day_max_puts: req_u32(sections, l, "small_org_day_max_puts")?,
            catalogue_commit_p99_ms: req_u32(sections, l, "catalogue_commit_p99_ms")?,
            catalogue_max_rows_per_file: req_u32(sections, l, "catalogue_max_rows_per_file")?,
            late_file_write_amp_max: req_f64(sections, l, "late_file_write_amp_max")?,
            timeline_p95_s: req_u32(sections, l, "timeline_p95_s")?,
            agg_30d_low_s: req_u32(sections, l, "agg_30d_low_s")?,
            agg_30d_high_s: req_u32(sections, l, "agg_30d_high_s")?,
            hunt_bg_threshold_gb: req_u32(sections, l, "hunt_bg_threshold_gb")?,
            wal_bytes_per_event_max: req_u32(sections, l, "wal_bytes_per_event_max")?,
            archive_lag_p99_s: req_u32(sections, l, "archive_lag_p99_s")?,
            row_group_max_rows: req_u32(sections, l, "row_group_max_rows")?,
            segment_max_bytes: req_u64(sections, l, "segment_max_bytes")?,
        },
        relational: ServerRelationalLimits {
            transaction_life_ms: req_u64(sections, r, "transaction_life_ms")?,
            set_transaction_life_ms: req_u64(sections, r, "set_transaction_life_ms")?,
            migration_lock_wait_ms: req_u64(sections, r, "migration_lock_wait_ms")?,
            migration_lock_poll_ms: req_u64(sections, r, "migration_lock_poll_ms")?,
            sqlite_busy_timeout_ms: req_u64(sections, r, "sqlite_busy_timeout_ms")?,
            schema_health_interval_ms: req_u64(sections, r, "schema_health_interval_ms")?,
            migration_copy_chunk_bytes: req_usize(sections, r, "migration_copy_chunk_bytes")?,
            migration_bus_batch: req_usize(sections, r, "migration_bus_batch")?,
            writer_lease_ttl_ms: req_u64(sections, r, "writer_lease_ttl_ms")?,
            writer_lease_renew_ms: req_u64(sections, r, "writer_lease_renew_ms")?,
        },
        tenancy: ServerTenancyLimits {
            confirm_interval_s: req_u64(sections, t, "confirm_interval_s")?,
            directory_copy_life_ms: req_u64(sections, t, "directory_copy_life_ms")?,
            copy_life_days: req_u32(sections, t, "copy_life_days")?,
            pitr_window_days: req_u32(sections, t, "pitr_window_days")?,
            erasure_cancel_window_days: req_u32(sections, t, "erasure_cancel_window_days")?,
            deletion_cancel_window_days: req_u32(sections, t, "deletion_cancel_window_days")?,
            deletion_approvers: req_u32(sections, t, "deletion_approvers")?,
            deletion_proposal_hours: req_u32(sections, t, "deletion_proposal_hours")?,
            shred_fence_s: req_u64(sections, t, "shred_fence_s")?,
            organisation_name_max_bytes: req_usize(sections, t, "organisation_name_max_bytes")?,
            payment_retry_days: req_u32(sections, t, "payment_retry_days")?,
            suspended_grace_days: req_u32(sections, t, "suspended_grace_days")?,
            free_inactive_days: req_u32(sections, t, "free_inactive_days")?,
            structural_default_retention_days: req_u32(
                sections,
                t,
                "structural_default_retention_days",
            )?,
        },
        preflight: ServerPreflightLimits {
            backup_max_age_hours: req_u32(sections, p, "backup_max_age_hours")?,
            wal_lag_max_minutes: req_u32(sections, p, "wal_lag_max_minutes")?,
            sqlite_backup_max_age_minutes: req_u32(sections, p, "sqlite_backup_max_age_minutes")?,
            restore_drill_warn_days: req_u32(sections, p, "restore_drill_warn_days")?,
            restore_drill_fail_days: req_u32(sections, p, "restore_drill_fail_days")?,
            cert_min_validity_days: req_u32(sections, p, "cert_min_validity_days")?,
            clock_skew_pg_fail_s: req_u64(sections, p, "clock_skew_pg_fail_s")?,
            clock_skew_http_warn_s: req_u64(sections, p, "clock_skew_http_warn_s")?,
            clock_skew_http_fail_s: req_u64(sections, p, "clock_skew_http_fail_s")?,
            disk_headroom_min_pct: req_u32(sections, p, "disk_headroom_min_pct")?,
            synthetic_alarm_max_age_days: req_u32(sections, p, "synthetic_alarm_max_age_days")?,
            tcp_probe_timeout_ms: req_u64(sections, p, "tcp_probe_timeout_ms")?,
            pg_wire_timeout_ms: req_u64(sections, p, "pg_wire_timeout_ms")?,
            probe_http_timeout_s: req_u64(sections, p, "probe_http_timeout_s")?,
            s3_data_probe_timeout_s: req_u64(sections, p, "s3_data_probe_timeout_s")?,
            max_pg_wire_frame_bytes: req_usize(sections, p, "max_pg_wire_frame_bytes")?,
            max_pg_frames: req_usize(sections, p, "max_pg_frames")?,
            max_pg_query_rows: req_usize(sections, p, "max_pg_query_rows")?,
            max_ca_chain_depth: req_usize(sections, p, "max_ca_chain_depth")?,
            max_s3_response_bytes: req_usize(sections, p, "max_s3_response_bytes")?,
            max_cert_pem_bytes: req_usize(sections, p, "max_cert_pem_bytes")?,
            max_drill_marker_bytes: req_usize(sections, p, "max_drill_marker_bytes")?,
        },
        enrolment: ServerEnrolmentLimits {
            default_rate_per_hour: req_u32(sections, e, "default_rate_per_hour")?,
            vdi_pool_rate_per_hour: req_u32(sections, e, "vdi_pool_rate_per_hour")?,
            max_devices_default: req_u32(sections, e, "max_devices_default")?,
            token_ttl_hours: req_u32(sections, e, "token_ttl_hours")?,
            verify_rate_per_min_per_ip: req_u32(sections, e, "verify_rate_per_min_per_ip")?,
            device_request_nonces: req_u32(sections, e, "device_request_nonces")?,
        },
        tls: crate::limits_tls::parse_tls(sections)?,
        keys: crate::limits_keys::parse_keys(sections)?,
        operator: ServerOperatorLimits {
            settings_apply_timeout_s: req_u64(sections, o, "settings_apply_timeout_s")?,
            rto_relational_minutes: req_u32(sections, o, "rto_relational_minutes")?,
            rto_events_hours: req_u32(sections, o, "rto_events_hours")?,
            rollback_circuit_breaker_pct: req_u32(sections, o, "rollback_circuit_breaker_pct")?,
            boot_file_max_bytes: req_u64(sections, o, "boot_file_max_bytes")?,
            bootstrap_ttl_s: req_u64(sections, o, "bootstrap_ttl_s")?,
            bootstrap_holder_lease_s: req_u64(sections, o, "bootstrap_holder_lease_s")?,
            max_config_revisions: req_usize(sections, o, "max_config_revisions")?,
            max_backup_drills: req_usize(sections, o, "max_backup_drills")?,
            max_operator_note_chars: req_usize(sections, o, "max_operator_note_chars")?,
            max_audit_entries: req_usize(sections, o, "max_audit_entries")?,
        },
        rest: crate::limits_rest::parse_rest(sections)?,
        mcp: crate::limits_rest::parse_mcp(sections)?,
        rpc: crate::limits_rpc::parse_rpc(sections)?,
        outbox: ServerOutboxLimits {
            max_destinations_file_bytes: req_u64(sections, ob, "max_destinations_file_bytes")?,
            secret_recheck_secs: req_u64(sections, ob, "secret_recheck_secs")?,
            quiet_hours_recheck_secs: req_u64(sections, ob, "quiet_hours_recheck_secs")?,
            breaker_failure_threshold: req_u32(sections, ob, "breaker_failure_threshold")?,
            breaker_open_cooldown_secs: req_u64(sections, ob, "breaker_open_cooldown_secs")?,
            breaker_half_open_success_threshold: req_u32(
                sections,
                ob,
                "breaker_half_open_success_threshold",
            )?,
            dead_letter_retention_days: req_u32(sections, ob, "dead_letter_retention_days")?,
            dedup_retention_secs: req_u64(sections, ob, "dedup_retention_secs")?,
            splunk_ack_timeout_secs: req_u64(sections, ob, "splunk_ack_timeout_secs")?,
            splunk_ack_poll_interval_ms: req_u64(sections, ob, "splunk_ack_poll_interval_ms")?,
            worker_interval_ms: req_u64(sections, ob, "worker_interval_ms")?,
            claim_lease_ms: req_u64(sections, ob, "claim_lease_ms")?,
            store_busy_timeout_ms: req_u64(sections, ob, "store_busy_timeout_ms")?,
            queue_max_items: req_u32(sections, ob, "queue_max_items")?,
            queue_max_cursors: req_u32(sections, ob, "queue_max_cursors")?,
        },
        integrations: ServerIntegrationsLimits {
            feed_batch_max_events: req_u32(sections, ig, "feed_batch_max_events")?,
            feed_backlog_max_events: req_u32(sections, ig, "feed_backlog_max_events")?,
            poller_tick_secs: req_u64(sections, ig, "poller_tick_secs")?,
            poller_max_pages: req_u32(sections, ig, "poller_max_pages")?,
            poller_sources_file_max_bytes: req_u64(sections, ig, "poller_sources_file_max_bytes")?,
            poller_min_interval_secs: req_u64(sections, ig, "poller_min_interval_secs")?,
            poller_max_interval_secs: req_u64(sections, ig, "poller_max_interval_secs")?,
            poller_rate_per_minute: req_u32(sections, ig, "poller_rate_per_minute")?,
            callout_max_timeout_ms: req_u64(sections, ig, "callout_max_timeout_ms")?,
            callout_max_response_bytes: req_usize(sections, ig, "callout_max_response_bytes")?,
            jwks_max_keys: req_usize(sections, ig, "jwks_max_keys")?,
            deny_reason_max_chars: req_usize(sections, ig, "deny_reason_max_chars")?,
            identifier_max_chars: req_usize(sections, ig, "identifier_max_chars")?,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_limits_toml_parses_and_validates() {
        let cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        assert_eq!(cfg.schema, LIMITS_SCHEMA_V1ALPHA1);
        assert_eq!(cfg.endpoint.memory_mb.daemon, 40);
        assert_eq!(cfg.endpoint.latency_ms.watchdog_margin, 50);
        assert_eq!(cfg.endpoint.ipc.max_frame_bytes, 1_048_576);
        assert_eq!(cfg.endpoint.enrolment.record_max_bytes, 65_536);
        assert_eq!(cfg.endpoint.enrolment.credential_file_max_bytes, 65_536);
        assert_eq!(cfg.endpoint.enrolment.audit_scan_max_bytes, 16_777_216);
        assert_eq!(cfg.packs.max_pack_bundle_mb, 32);
        assert_eq!(cfg.uplink.schedule.max_batch_bytes, 262_144);
        assert_eq!(cfg.retry.uplink_reconnect.max_attempts, 16);
        assert_eq!(cfg.server.ingest.max_body_bytes, 10_485_760);
        assert_eq!(cfg.server.preflight.tcp_probe_timeout_ms, 1_500);
        assert_eq!(cfg.server.preflight.max_pg_wire_frame_bytes, 65_536);
        assert_eq!(cfg.server.operator.rollback_circuit_breaker_pct, 15);
        assert_eq!(cfg.server.operator.boot_file_max_bytes, 65_536);
        assert_eq!(cfg.server.rest.rate_limit_default_per_min, 120);
        assert_eq!(cfg.server.mcp.read_limit_per_min, 60);
        assert_eq!(cfg.server.mcp.propose_limit_per_hour, 10);
        assert_eq!(cfg.server.mcp.propose_window_secs, 3600);
        assert_eq!(
            cfg.endpoint.linux_sensor.catalogue_file_max_bytes,
            1_048_576
        );
        assert_eq!(cfg.endpoint.linux_sensor.trampoline_cap, 36);
        assert_eq!(cfg.endpoint.windows_sensor.etw_agent_keys_max, 4096);
        assert_eq!(cfg.endpoint.windows_sensor.driver_reply_deadline_ms, 50);
        assert_eq!(cfg.endpoint.windows_sensor.driver_clean_uptime_reset_s, 600);
        assert_eq!(cfg.endpoint.windows_sensor.driver_max_early_bugchecks, 2);
        assert_eq!(cfg.endpoint.windows_sensor.driver_tracked_pids_max, 256);
        assert_eq!(cfg.endpoint.windows_sensor.driver_floor_patterns_max, 32);
        assert_eq!(
            cfg.endpoint.windows_sensor.driver_floor_pattern_max_chars,
            64
        );
        assert_eq!(cfg.endpoint.windows_sensor.driver_max_payload_bytes, 65_536);
        assert_eq!(cfg.endpoint.sandbox.floor_pubkey_max_bytes, 512);
        assert_eq!(cfg.endpoint.sandbox.default_cgroup_pids_max, 256);
    }

    #[test]
    fn watchdog_margin_reserves_time_for_providers() {
        let mut cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        let half_shim_budget = cfg.endpoint.latency_ms.shim_hang_max.div_ceil(2);
        for margin in [0, half_shim_budget, u32::MAX] {
            cfg.endpoint.latency_ms.watchdog_margin = margin;
            assert!(matches!(
                validate_limits(&cfg),
                Err(LimitsError::InvalidBound { key, .. })
                    if key == "endpoint.latency_ms.watchdog_margin"
            ));
        }
    }

    #[test]
    fn boot_file_max_bytes_must_stay_within_bounds() {
        let mut cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        for bad in [0, 4_194_305, u64::MAX] {
            cfg.server.operator.boot_file_max_bytes = bad;
            assert!(matches!(
                validate_limits(&cfg),
                Err(LimitsError::InvalidBound { key, .. })
                    if key == "server.operator.boot_file_max_bytes"
            ));
        }
        let mut rev_cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        for bad in [0, 2, 4_097] {
            rev_cfg.server.operator.max_config_revisions = bad;
            assert!(matches!(
                validate_limits(&rev_cfg),
                Err(LimitsError::InvalidBound { key, .. })
                    if key == "server.operator.max_config_revisions"
            ));
        }
    }

    #[test]
    fn bootstrap_ttl_s_must_stay_within_bounds() {
        let mut cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        assert_eq!(cfg.server.operator.bootstrap_ttl_s, 86_400);
        for bad in [0, 59, 604_801, u64::MAX] {
            cfg.server.operator.bootstrap_ttl_s = bad;
            assert!(matches!(
                validate_limits(&cfg),
                Err(LimitsError::InvalidBound { key, .. })
                    if key == "server.operator.bootstrap_ttl_s"
            ));
        }
    }

    #[test]
    fn bootstrap_holder_lease_s_must_stay_within_bounds() {
        let mut cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        assert_eq!(cfg.server.operator.bootstrap_holder_lease_s, 90);
        for bad in [0, 14, 3_601, u64::MAX] {
            cfg.server.operator.bootstrap_holder_lease_s = bad;
            assert!(matches!(
                validate_limits(&cfg),
                Err(LimitsError::InvalidBound { key, .. })
                    if key == "server.operator.bootstrap_holder_lease_s"
            ));
        }
    }

    #[test]
    fn macos_sensor_limits_are_required_and_positive() {
        let cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        let macos = cfg.endpoint.macos_sensor;
        assert_eq!(macos.max_queued_events, 8_192);
        assert_eq!(macos.max_callback_batch, 4_096);
        assert_eq!(macos.fsevents_latency_ms, 50);
        assert_eq!(macos.max_pending_handoff_paths, 256);

        for (key, default) in [
            ("max_queued_events", 8192),
            ("max_callback_batch", 4096),
            ("fsevents_latency_ms", 50),
            ("max_pending_handoff_paths", 256),
        ] {
            let line = format!("{key} = {default}");
            let expected_key = format!("endpoint.macos_sensor.{key}");
            let missing = EMBEDDED_LIMITS_TOML.replace(&line, "");
            assert!(matches!(
                parse_limits_toml(&missing),
                Err(LimitsError::MissingKey { key }) if key == expected_key
            ));
            let zero = EMBEDDED_LIMITS_TOML.replace(&line, &format!("{key} = 0"));
            assert!(matches!(
                parse_limits_toml(&zero),
                Err(LimitsError::InvalidBound { key, .. }) if key == expected_key
            ));
        }
    }

    #[test]
    fn proxy_mitm_section_loads_and_is_validated() {
        let cfg = load_embedded_limits().expect("contracts/limits.toml must parse cleanly");
        let mitm = &cfg.endpoint.proxy_mitm;
        assert_eq!(mitm.body_read_deadline_s, 60);
        assert_eq!(mitm.body_read_idle_s, 15);
        assert_eq!(mitm.blocking_slots, 8);
        assert_eq!(mitm.session_budget_pct, 55);
        assert_eq!(mitm.body_budget_mib, 64);
        assert_eq!(mitm.h2_max_concurrent_streams, 32);
        assert_eq!(mitm.h2_stream_window_kib, 256);
        assert_eq!(mitm.h2_connection_window_kib, 1024);
        assert_eq!(mitm.stream_channel_frames, 8);
        assert_eq!(mitm.max_tunnels, 256);
        assert_eq!(mitm.max_tunnels_per_session, 32);
        assert_eq!(mitm.response_delivery_deadline_s, 60);
        assert_eq!(mitm.upstream_request_deadline_s, 60);
        assert_eq!(mitm.delivery_slice_kib, 64);

        let idle_past_deadline =
            EMBEDDED_LIMITS_TOML.replace("body_read_idle_s = 15", "body_read_idle_s = 61");
        assert!(matches!(
            parse_limits_toml(&idle_past_deadline),
            Err(LimitsError::InvalidBound { .. })
        ));
        let missing = EMBEDDED_LIMITS_TOML.replace("blocking_slots = 8\n", "");
        assert!(matches!(
            parse_limits_toml(&missing),
            Err(LimitsError::MissingKey { .. })
        ));
    }

    #[test]
    fn rejects_wrong_schema_and_inverted_bounds() {
        let wrong_schema = EMBEDDED_LIMITS_TOML.replace(LIMITS_SCHEMA_V1ALPHA1, "grdr.limits.v99");
        assert!(matches!(
            parse_limits_toml(&wrong_schema),
            Err(LimitsError::UnsupportedSchema { .. })
        ));

        let inverted = EMBEDDED_LIMITS_TOML.replace("agg_30d_low_s = 10", "agg_30d_low_s = 999");
        assert!(matches!(
            parse_limits_toml(&inverted),
            Err(LimitsError::InvalidBound { .. })
        ));
    }

    #[test]
    fn server_rest_limits_load_and_reject_out_of_range_values() {
        let cfg = load_embedded_limits().expect("embedded limits parse");
        assert_eq!(cfg.server.rest.rate_limit_window_secs, 60);
        assert_eq!(cfg.server.rest.idempotency_ttl_secs, 86_400);
        assert_eq!(cfg.server.rest.policy_changes_per_tenant, 1_000);

        let zero_window = EMBEDDED_LIMITS_TOML
            .replace("rate_limit_window_secs = 60", "rate_limit_window_secs = 0");
        assert!(matches!(
            parse_limits_toml(&zero_window),
            Err(LimitsError::InvalidBound { .. })
        ));
        let missing = EMBEDDED_LIMITS_TOML.replace("webhook_timeout_ms = 5000", "");
        assert!(matches!(
            parse_limits_toml(&missing),
            Err(LimitsError::MissingKey { .. })
        ));
    }

    #[test]
    fn deletion_approvers_is_a_one_or_two_person_rule() {
        let cfg = load_embedded_limits().expect("embedded limits parse");
        assert_eq!(cfg.server.tenancy.deletion_approvers, 2);
        for value in ["0", "3"] {
            let edited = EMBEDDED_LIMITS_TOML.replace(
                "deletion_approvers = 2",
                &format!("deletion_approvers = {value}"),
            );
            assert!(matches!(
                parse_limits_toml(&edited),
                Err(LimitsError::InvalidBound { .. })
            ));
        }
        let zero_copy_life = EMBEDDED_LIMITS_TOML.replace(
            "directory_copy_life_ms = 5000",
            "directory_copy_life_ms = 0",
        );
        assert!(matches!(
            parse_limits_toml(&zero_copy_life),
            Err(LimitsError::InvalidBound { .. })
        ));
    }

    #[test]
    fn rejects_missing_required_key_unknown_section_and_unknown_key() {
        let missing = EMBEDDED_LIMITS_TOML.replace("token_ttl_hours = 24", "");
        assert!(matches!(
            parse_limits_toml(&missing),
            Err(LimitsError::MissingKey { .. })
        ));

        let unknown_sec = format!("{EMBEDDED_LIMITS_TOML}\n[evil.section]\nx = 1\n");
        assert!(matches!(
            parse_limits_toml(&unknown_sec),
            Err(LimitsError::Parse { .. })
        ));

        let unknown_key = format!("{EMBEDDED_LIMITS_TOML}\nsneaky = 1\n");
        assert!(matches!(
            parse_limits_toml(&unknown_key),
            Err(LimitsError::Parse { .. })
        ));
    }

    #[test]
    fn single_quoted_schema_with_hash_parses_and_zero_bounds_fail() {
        let single_q = EMBEDDED_LIMITS_TOML.replace(
            "schema = \"grdr.limits.v1alpha1\"",
            "schema = 'grdr.limits.v1alpha1'",
        );
        assert!(parse_limits_toml(&single_q).is_ok());

        let hash_in_sq = EMBEDDED_LIMITS_TOML
            .replace("schema = \"grdr.limits.v1alpha1\"", "schema = 'v1#alpha'");
        assert!(matches!(
            parse_limits_toml(&hash_in_sq),
            Err(LimitsError::UnsupportedSchema { .. })
        ));

        for (needle, bad_val) in [
            ("policy_1000_p99 = 1", "policy_1000_p99 = 0"),
            ("stale_after_days = 14", "stale_after_days = 0"),
            (
                "destructive_cmds_per_10m_max = 3",
                "destructive_cmds_per_10m_max = 0",
            ),
            (
                "fleet_response_key_hours = 24",
                "fleet_response_key_hours = 0",
            ),
            ("max_devices_default = 10000", "max_devices_default = 0"),
            ("backup_max_age_hours = 24", "backup_max_age_hours = 0"),
            ("wal_lag_max_minutes = 5", "wal_lag_max_minutes = 0"),
            (
                "sqlite_backup_max_age_minutes = 10",
                "sqlite_backup_max_age_minutes = 0",
            ),
            (
                "restore_drill_warn_days = 35",
                "restore_drill_warn_days = 0",
            ),
            (
                "restore_drill_fail_days = 90",
                "restore_drill_fail_days = 0",
            ),
            ("cert_min_validity_days = 14", "cert_min_validity_days = 0"),
            ("clock_skew_pg_fail_s = 1", "clock_skew_pg_fail_s = 0"),
            ("clock_skew_http_warn_s = 2", "clock_skew_http_warn_s = 0"),
            ("clock_skew_http_fail_s = 60", "clock_skew_http_fail_s = 0"),
            ("disk_headroom_min_pct = 30", "disk_headroom_min_pct = 0"),
            ("disk_headroom_min_pct = 30", "disk_headroom_min_pct = 101"),
            (
                "synthetic_alarm_max_age_days = 7",
                "synthetic_alarm_max_age_days = 0",
            ),
            ("tcp_probe_timeout_ms = 1500", "tcp_probe_timeout_ms = 0"),
            (
                "tcp_probe_timeout_ms = 1500",
                "tcp_probe_timeout_ms = 300001",
            ),
            ("pg_wire_timeout_ms = 1500", "pg_wire_timeout_ms = 0"),
            ("pg_wire_timeout_ms = 1500", "pg_wire_timeout_ms = 300001"),
            ("probe_http_timeout_s = 3", "probe_http_timeout_s = 0"),
            ("probe_http_timeout_s = 3", "probe_http_timeout_s = 301"),
            (
                "s3_data_probe_timeout_s = 60",
                "s3_data_probe_timeout_s = 0",
            ),
            (
                "s3_data_probe_timeout_s = 60",
                "s3_data_probe_timeout_s = 601",
            ),
            (
                "max_pg_wire_frame_bytes = 65536",
                "max_pg_wire_frame_bytes = 2",
            ),
            (
                "max_pg_wire_frame_bytes = 65536",
                "max_pg_wire_frame_bytes = 16777217",
            ),
            ("max_pg_frames = 64", "max_pg_frames = 0"),
            ("max_pg_frames = 64", "max_pg_frames = 4097"),
            ("max_pg_query_rows = 4096", "max_pg_query_rows = 0"),
            ("max_pg_query_rows = 4096", "max_pg_query_rows = 65537"),
            (
                "sqlite_busy_timeout_ms = 5000",
                "sqlite_busy_timeout_ms = 99",
            ),
            (
                "sqlite_busy_timeout_ms = 5000",
                "sqlite_busy_timeout_ms = 300001",
            ),
            ("max_ca_chain_depth = 8", "max_ca_chain_depth = 0"),
            ("max_ca_chain_depth = 8", "max_ca_chain_depth = 65"),
            ("max_s3_response_bytes = 65536", "max_s3_response_bytes = 0"),
            (
                "max_s3_response_bytes = 65536",
                "max_s3_response_bytes = 16777217",
            ),
            ("max_cert_pem_bytes = 2097152", "max_cert_pem_bytes = 0"),
            (
                "max_cert_pem_bytes = 2097152",
                "max_cert_pem_bytes = 16777217",
            ),
            (
                "max_drill_marker_bytes = 65536",
                "max_drill_marker_bytes = 0",
            ),
            (
                "max_drill_marker_bytes = 65536",
                "max_drill_marker_bytes = 4194305",
            ),
            (
                "driver_clean_uptime_reset_s = 600",
                "driver_clean_uptime_reset_s = 0",
            ),
            (
                "driver_max_early_bugchecks = 2",
                "driver_max_early_bugchecks = 0",
            ),
            (
                "driver_tracked_pids_max = 256",
                "driver_tracked_pids_max = 0",
            ),
            (
                "driver_floor_patterns_max = 32",
                "driver_floor_patterns_max = 0",
            ),
            (
                "driver_floor_pattern_max_chars = 64",
                "driver_floor_pattern_max_chars = 0",
            ),
            (
                "driver_max_payload_bytes = 65536",
                "driver_max_payload_bytes = 0",
            ),
        ] {
            let bad = EMBEDDED_LIMITS_TOML.replace(needle, bad_val);
            assert!(
                matches!(
                    parse_limits_toml(&bad),
                    Err(LimitsError::InvalidBound { .. })
                ),
                "expected InvalidBound for {bad_val}"
            );
        }

        for preflight_line in [
            "tcp_probe_timeout_ms = 1500\n",
            "pg_wire_timeout_ms = 1500\n",
            "probe_http_timeout_s = 3\n",
            "s3_data_probe_timeout_s = 60\n",
            "max_pg_wire_frame_bytes = 65536\n",
            "max_pg_frames = 64\n",
            "max_pg_query_rows = 4096\n",
            "sqlite_busy_timeout_ms = 5000\n",
            "migration_copy_chunk_bytes = 1048576\n",
            "migration_bus_batch = 1024\n",
            "max_ca_chain_depth = 8\n",
            "max_s3_response_bytes = 65536\n",
            "max_cert_pem_bytes = 2097152\n",
            "max_drill_marker_bytes = 65536\n",
            "driver_clean_uptime_reset_s = 600\n",
            "driver_max_early_bugchecks = 2\n",
            "driver_tracked_pids_max = 256\n",
            "driver_floor_patterns_max = 32\n",
            "driver_floor_pattern_max_chars = 64\n",
            "driver_max_payload_bytes = 65536\n",
        ] {
            let missing = EMBEDDED_LIMITS_TOML.replace(preflight_line, "");
            assert!(
                matches!(
                    parse_limits_toml(&missing),
                    Err(LimitsError::MissingKey { .. })
                ),
                "expected MissingKey when removing {preflight_line}"
            );
        }
    }
}
