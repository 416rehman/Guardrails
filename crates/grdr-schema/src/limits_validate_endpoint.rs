// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_attribution::validate_attribution;
use crate::limits_discovery::validate_discovery;
use crate::limits_mcp::validate_mcp;
use crate::limits_proxy_mitm::validate_proxy_mitm;
use crate::limits_types::{EndpointLimits, LimitsError};
use crate::limits_validate::{bound_err, ensure_le, ensure_positive_u64};
use crate::limits_validate_enrolment::validate_enrolment;
use crate::limits_validate_windows::validate_windows_sensor;

const PROBE_ENTRY_JSON_OVERHEAD_BYTES: u64 = 80;
const PROCESS_ROW_JSON_OVERHEAD_BYTES: u64 = 160;
const OBSERVATION_FIXED_OVERHEAD_BYTES: u64 = 280;
const TIMESTAMP_JSON_MAX_BYTES: u64 = 15;
const HOST_JSON_OVERHEAD_BYTES: u64 = 4;
const DISCOVERY_REQUEST_FIXED_BYTES: u64 = 8_192;

/// The most one discovery request can weigh once files are base64 text and every section fills
/// its configured cap.
fn discovery_request_bytes(limits: &crate::limits_discovery::EndpointDiscoveryLimits) -> u64 {
    let content = (limits.max_probe_total_bytes as u64)
        .div_ceil(3)
        .saturating_mul(4);
    let probe_entries = (limits.max_probe_files as u64).saturating_mul(
        (limits.max_rel_path_len as u64).saturating_add(PROBE_ENTRY_JSON_OVERHEAD_BYTES),
    );
    let processes = (limits.max_process_rows as u64).saturating_mul(
        (limits.max_cmdline_bytes as u64)
            .saturating_add((limits.max_rel_path_len as u64).saturating_mul(2))
            .saturating_add(PROCESS_ROW_JSON_OVERHEAD_BYTES),
    );
    let declarations = (limits.max_declaration_total_bytes as u64).saturating_mul(2);
    let per_obs_timestamps = (limits.behavior_max_events_per_process as u64)
        .saturating_mul(3)
        .saturating_mul(TIMESTAMP_JSON_MAX_BYTES);
    let per_obs_hosts = (limits.behavior_max_events_per_process as u64)
        .saturating_mul((limits.max_host_len as u64).saturating_add(HOST_JSON_OVERHEAD_BYTES));
    let observations = (limits.behavior_max_processes as u64).saturating_mul(
        per_obs_timestamps
            .saturating_add(per_obs_hosts)
            .saturating_add(OBSERVATION_FIXED_OVERHEAD_BYTES),
    );
    content
        .saturating_add(probe_entries)
        .saturating_add(processes)
        .saturating_add(declarations)
        .saturating_add(observations)
        .saturating_add(DISCOVERY_REQUEST_FIXED_BYTES)
}

pub(crate) fn validate_endpoint(ep: &EndpointLimits) -> Result<(), LimitsError> {
    validate_attribution(&ep.attribution)?;
    validate_mcp(&ep.mcp)?;
    validate_discovery(&ep.discovery)?;
    ensure_le(
        "endpoint.discovery.max_probe_total_bytes",
        discovery_request_bytes(&ep.discovery),
        ep.ipc.max_frame_bytes as u64,
    )?;
    crate::limits_session::validate_session(&ep.session)?;
    validate_proxy_mitm(&ep.proxy_mitm)?;
    validate_enrolment(&ep.enrolment)?;
    let mem = &ep.memory_mb;
    for (k, v) in [
        ("endpoint.memory_mb.daemon", mem.daemon),
        ("endpoint.memory_mb.engine", mem.engine),
        ("endpoint.memory_mb.uplink", mem.uplink),
        ("endpoint.memory_mb.proxy", mem.proxy),
        ("endpoint.memory_mb.tray", mem.tray),
        ("endpoint.memory_mb.console", mem.console),
        ("endpoint.memory_mb.updater", mem.updater),
        ("endpoint.memory_mb.approve", mem.approve),
        (
            "endpoint.memory_mb.total_resident_target",
            mem.total_resident_target,
        ),
    ] {
        ensure_positive_u64(k, u64::from(v))?;
    }
    crate::limits_latency::validate_latency_ms(&ep.latency_ms)?;
    if !(ep.cpu_pct.idle_max.is_finite()
        && ep.cpu_pct.idle_max > 0.0
        && ep.cpu_pct.idle_max <= 100.0)
    {
        return Err(bound_err(
            "endpoint.cpu_pct.idle_max",
            "must be in (0.0, 100.0]",
        ));
    }
    ensure_positive_u64(
        "endpoint.disk_mb.total_cap",
        u64::from(ep.disk_mb.total_cap),
    )?;
    for (k, v) in [
        ("endpoint.disk_mb.spool_cap", ep.disk_mb.spool_cap),
        (
            "endpoint.disk_mb.decision_reserve",
            ep.disk_mb.decision_reserve,
        ),
        ("endpoint.disk_mb.cache_cap", ep.disk_mb.cache_cap),
    ] {
        ensure_le(k, u64::from(v), u64::from(ep.disk_mb.total_cap))?;
    }
    ensure_le(
        "endpoint.prompts.median_per_dev_day",
        u64::from(ep.prompts.median_per_dev_day),
        u64::from(ep.prompts.p95_per_dev_day),
    )?;
    crate::limits_ipc::validate_ipc(&ep.ipc)?;
    for (k, v) in [
        ("endpoint.prompts.arm_default_ms", ep.prompts.arm_default_ms),
        (
            "endpoint.prompts.arm_irreversible_ms",
            ep.prompts.arm_irreversible_ms,
        ),
        (
            "endpoint.prompts.user_widening_timelock_s",
            ep.prompts.user_widening_timelock_s,
        ),
        (
            "endpoint.prompts.block_toast_cooldown_s",
            ep.prompts.block_toast_cooldown_s,
        ),
        (
            "endpoint.prompts.step_up_timeout_s",
            ep.prompts.step_up_timeout_s,
        ),
        (
            "endpoint.prompts.local_approval_ttl_s",
            ep.prompts.local_approval_ttl_s,
        ),
        (
            "endpoint.prompts.local_approval_queue_max",
            u64::try_from(ep.prompts.local_approval_queue_max).unwrap_or(u64::MAX),
        ),
        (
            "endpoint.prompts.dialog_call_preview_max_chars",
            ep.prompts.dialog_call_preview_max_chars,
        ),
        (
            "endpoint.prompts.dialog_short_max_chars",
            ep.prompts.dialog_short_max_chars,
        ),
        (
            "endpoint.prompts.dialog_medium_max_chars",
            ep.prompts.dialog_medium_max_chars,
        ),
        (
            "endpoint.prompts.dialog_long_max_chars",
            ep.prompts.dialog_long_max_chars,
        ),
        (
            "endpoint.prompts.dialog_reference_chars",
            ep.prompts.dialog_reference_chars,
        ),
        (
            "endpoint.prompts.once_grant_ttl_s",
            ep.prompts.once_grant_ttl_s,
        ),
        (
            "endpoint.ui.tray_snooze_short_min",
            ep.ui.tray_snooze_short_min,
        ),
        (
            "endpoint.ui.tray_snooze_medium_min",
            ep.ui.tray_snooze_medium_min,
        ),
        (
            "endpoint.ui.tray_snooze_long_min",
            ep.ui.tray_snooze_long_min,
        ),
        (
            "endpoint.ui.tray_max_pending_menu_items",
            ep.ui.tray_max_pending_menu_items,
        ),
        ("endpoint.ui.tray_host_timer_ms", ep.ui.tray_host_timer_ms),
        ("endpoint.ui.tray_menu_wrap_px", ep.ui.tray_menu_wrap_px),
        (
            "endpoint.ui.desktop_receipt_fetch_limit",
            ep.ui.desktop_receipt_fetch_limit,
        ),
        ("endpoint.ui.desktop_cluster_cap", ep.ui.desktop_cluster_cap),
        (
            "endpoint.ui.desktop_chip_max_chars",
            ep.ui.desktop_chip_max_chars,
        ),
        (
            "endpoint.ui.console_quoted_max_chars",
            ep.ui.console_quoted_max_chars,
        ),
        ("endpoint.ui.tray_poll_min_s", ep.ui.tray_poll_min_s),
        ("endpoint.ui.tray_poll_max_s", ep.ui.tray_poll_max_s),
        (
            "endpoint.ui.desktop_poll_connected_ms",
            ep.ui.desktop_poll_connected_ms,
        ),
        (
            "endpoint.ui.desktop_poll_max_backoff_ms",
            ep.ui.desktop_poll_max_backoff_ms,
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    ensure_le(
        "endpoint.prompts.local_approval_queue_max",
        u64::try_from(ep.prompts.local_approval_queue_max).unwrap_or(u64::MAX),
        u64::try_from(ep.prompts.local_approval_sessions_max).unwrap_or(u64::MAX),
    )?;
    ensure_le(
        "endpoint.prompts.arm_default_ms",
        ep.prompts.arm_default_ms,
        ep.prompts.arm_irreversible_ms,
    )?;
    ensure_le(
        "endpoint.ui.tray_poll_min_s",
        ep.ui.tray_poll_min_s,
        ep.ui.tray_poll_max_s,
    )?;
    ensure_le(
        "endpoint.ui.desktop_poll_connected_ms",
        ep.ui.desktop_poll_connected_ms,
        ep.ui.desktop_poll_max_backoff_ms,
    )?;
    for (k, v) in [
        (
            "endpoint.linux_sensor.catalogue_file_max_bytes",
            ep.linux_sensor.catalogue_file_max_bytes,
        ),
        (
            "endpoint.linux_sensor.seccheck_line_max_bytes",
            ep.linux_sensor.seccheck_line_max_bytes as u64,
        ),
        (
            "endpoint.linux_sensor.cri_field_max_bytes",
            ep.linux_sensor.cri_field_max_bytes as u64,
        ),
        (
            "endpoint.linux_sensor.cri_annotations_max",
            ep.linux_sensor.cri_annotations_max as u64,
        ),
        (
            "endpoint.linux_sensor.trampoline_cap",
            u64::from(ep.linux_sensor.trampoline_cap),
        ),
        (
            "endpoint.linux_sensor.trampoline_slots_enforce",
            u64::from(ep.linux_sensor.trampoline_slots_enforce),
        ),
        (
            "endpoint.linux_sensor.dns_map_max_entries",
            u64::from(ep.linux_sensor.dns_map_max_entries),
        ),
        (
            "endpoint.linux_sensor.expectation_map_max_entries",
            u64::from(ep.linux_sensor.expectation_map_max_entries),
        ),
        (
            "endpoint.linux_sensor.protected_inodes_max_entries",
            u64::from(ep.linux_sensor.protected_inodes_max_entries),
        ),
        (
            "endpoint.linux_sensor.proc_lineage_max_entries",
            u64::from(ep.linux_sensor.proc_lineage_max_entries),
        ),
        (
            "endpoint.linux_sensor.net_scope_policy_max_entries",
            u64::from(ep.linux_sensor.net_scope_policy_max_entries),
        ),
        (
            "endpoint.linux_sensor.broker_sockets_max_entries",
            u64::from(ep.linux_sensor.broker_sockets_max_entries),
        ),
        (
            "endpoint.linux_sensor.self_protect_max_entries",
            u64::from(ep.linux_sensor.self_protect_max_entries),
        ),
        (
            "endpoint.linux_sensor.session_cgroups_max_entries",
            u64::from(ep.linux_sensor.session_cgroups_max_entries),
        ),
        (
            "endpoint.linux_sensor.ringbuf_size_per_cpu_bytes",
            u64::from(ep.linux_sensor.ringbuf_size_per_cpu_bytes),
        ),
        (
            "endpoint.linux_sensor.dns_ttl_max_secs",
            u64::from(ep.linux_sensor.dns_ttl_max_secs),
        ),
        (
            "endpoint.linux_sensor.dns_upstream_timeout_ms",
            u64::from(ep.linux_sensor.dns_upstream_timeout_ms),
        ),
        (
            "endpoint.linux_sensor.dns_message_max_bytes",
            u64::from(ep.linux_sensor.dns_message_max_bytes),
        ),
        (
            "endpoint.linux_sensor.cri_request_timeout_ms",
            u64::from(ep.linux_sensor.cri_request_timeout_ms),
        ),
        (
            "endpoint.linux_sensor.cri_message_max_bytes",
            u64::from(ep.linux_sensor.cri_message_max_bytes),
        ),
        (
            "endpoint.linux_sensor.fanotify_hold_max_ms",
            u64::from(ep.linux_sensor.fanotify_hold_max_ms),
        ),
        (
            "endpoint.linux_sensor.fanotify_worker_threads",
            u64::from(ep.linux_sensor.fanotify_worker_threads),
        ),
        (
            "endpoint.linux_sensor.seccheck_read_timeout_ms",
            u64::from(ep.linux_sensor.seccheck_read_timeout_ms),
        ),
        (
            "endpoint.linux_sensor.store_watch_processes_max",
            u64::from(ep.linux_sensor.store_watch_processes_max),
        ),
        (
            "endpoint.linux_sensor.store_watch_findings_max",
            u64::from(ep.linux_sensor.store_watch_findings_max),
        ),
        (
            "endpoint.linux_sensor.cri_containers_max",
            u64::from(ep.linux_sensor.cri_containers_max),
        ),
        (
            "endpoint.linux_sensor.cri_poll_interval_s",
            u64::from(ep.linux_sensor.cri_poll_interval_s),
        ),
        (
            "endpoint.linux_sensor.cgroup_scan_entries_max",
            u64::from(ep.linux_sensor.cgroup_scan_entries_max),
        ),
        (
            "endpoint.linux_sensor.ring_drain_frames_max",
            u64::from(ep.linux_sensor.ring_drain_frames_max),
        ),
        (
            "endpoint.linux_sensor.kernel_object_max_bytes",
            u64::from(ep.linux_sensor.kernel_object_max_bytes),
        ),
        (
            "endpoint.linux_sensor.kernel_btf_max_bytes",
            u64::from(ep.linux_sensor.kernel_btf_max_bytes),
        ),
        (
            "endpoint.linux_sensor.kernel_config_max_bytes",
            u64::from(ep.linux_sensor.kernel_config_max_bytes),
        ),
        (
            "endpoint.linux_sensor.fanotify_poll_ms",
            u64::from(ep.linux_sensor.fanotify_poll_ms),
        ),
        (
            "endpoint.linux_sensor.dns_workers",
            u64::from(ep.linux_sensor.dns_workers),
        ),
        (
            "endpoint.linux_sensor.dns_peer_queries_per_s",
            u64::from(ep.linux_sensor.dns_peer_queries_per_s),
        ),
        (
            "endpoint.linux_sensor.dns_peers_max",
            u64::from(ep.linux_sensor.dns_peers_max),
        ),
        (
            "endpoint.linux_sensor.dns_listen_poll_ms",
            u64::from(ep.linux_sensor.dns_listen_poll_ms),
        ),
        (
            "endpoint.linux_sensor.dns_failure_backoff_ms",
            u64::from(ep.linux_sensor.dns_failure_backoff_ms),
        ),
        (
            "endpoint.linux_sensor.seccomp_send_max_bytes",
            u64::from(ep.linux_sensor.seccomp_send_max_bytes),
        ),
        (
            "endpoint.linux_sensor.seccheck_frame_max_bytes",
            u64::from(ep.linux_sensor.seccheck_frame_max_bytes),
        ),
        (
            "endpoint.linux_sensor.seccheck_connections_max",
            u64::from(ep.linux_sensor.seccheck_connections_max),
        ),
        (
            "endpoint.linux_sensor.seccheck_accept_poll_ms",
            u64::from(ep.linux_sensor.seccheck_accept_poll_ms),
        ),
        (
            "endpoint.linux_sensor.seccheck_queue_max",
            u64::from(ep.linux_sensor.seccheck_queue_max),
        ),
        (
            "endpoint.linux_sensor.seccheck_pending_max",
            u64::from(ep.linux_sensor.seccheck_pending_max),
        ),
        (
            "endpoint.linux_sensor.seccheck_memory_max_bytes",
            ep.linux_sensor.seccheck_memory_max_bytes,
        ),
        (
            "endpoint.macos_sensor.max_queued_events",
            ep.macos_sensor.max_queued_events as u64,
        ),
        (
            "endpoint.macos_sensor.max_callback_batch",
            ep.macos_sensor.max_callback_batch as u64,
        ),
        (
            "endpoint.macos_sensor.fsevents_latency_ms",
            ep.macos_sensor.fsevents_latency_ms,
        ),
        (
            "endpoint.macos_sensor.max_pending_handoff_paths",
            ep.macos_sensor.max_pending_handoff_paths as u64,
        ),
        (
            "endpoint.sandbox.floor_pubkey_max_bytes",
            ep.sandbox.floor_pubkey_max_bytes as u64,
        ),
        (
            "endpoint.sandbox.seccomp_denied_rules_max",
            ep.sandbox.seccomp_denied_rules_max as u64,
        ),
        (
            "endpoint.sandbox.default_memory_limit_bytes",
            ep.sandbox.default_memory_limit_bytes,
        ),
        (
            "endpoint.sandbox.default_cgroup_pids_max",
            u64::from(ep.sandbox.default_cgroup_pids_max),
        ),
        (
            "endpoint.sandbox.bridge_io_timeout_s",
            u64::from(ep.sandbox.bridge_io_timeout_s),
        ),
        (
            "endpoint.sandbox.bridge_accept_poll_ms",
            u64::from(ep.sandbox.bridge_accept_poll_ms),
        ),
        (
            "endpoint.sandbox.bridge_connections_max",
            u64::from(ep.sandbox.bridge_connections_max),
        ),
        (
            "endpoint.sandbox.helper_exec_wait_ms",
            u64::from(ep.sandbox.helper_exec_wait_ms),
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    let ring = ep.linux_sensor.ringbuf_size_per_cpu_bytes;
    if !ring.is_power_of_two() || ring < 4096 {
        return Err(bound_err(
            "endpoint.linux_sensor.ringbuf_size_per_cpu_bytes",
            "must be a power of two of at least 4096",
        ));
    }
    crate::limits_validate_seccheck::validate_seccheck_memory(&ep.linux_sensor)?;
    validate_windows_sensor(&ep.windows_sensor)?;
    crate::limits_local_identity::validate_local_identity(&ep.local_identity)?;
    crate::limits_session_join::validate_session_join(&ep.session_join)?;
    crate::limits_hook::validate_hook(&ep.hook)?;
    ensure_le(
        "endpoint.hook.offline_lock_timeout_ms",
        ep.hook.offline_lock_timeout_ms,
        u64::from(ep.latency_ms.shim_hang_max),
    )?;
    ensure_le(
        "endpoint.linux_sensor.trampoline_slots_enforce",
        u64::from(ep.linux_sensor.trampoline_slots_enforce),
        u64::from(ep.linux_sensor.trampoline_cap),
    )?;
    if !(ep.prompts.max_opaque_pct.is_finite()
        && ep.prompts.max_opaque_pct >= 0.0
        && ep.prompts.max_opaque_pct <= 100.0)
    {
        return Err(bound_err(
            "endpoint.prompts.max_opaque_pct",
            "must be in [0.0, 100.0]",
        ));
    }
    Ok(())
}
