// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_proxy_mitm::validate_proxy_mitm;
use crate::limits_types::{EndpointLimits, LimitsError};
use crate::limits_validate::{bound_err, ensure_le, ensure_positive_u64};
use crate::limits_validate_enrolment::validate_enrolment;
use crate::limits_validate_windows::validate_windows_sensor;

pub(crate) fn validate_endpoint(ep: &EndpointLimits) -> Result<(), LimitsError> {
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
        (
            "endpoint.latency_ms.shim_hang_max",
            ep.latency_ms.shim_hang_max,
        ),
        (
            "endpoint.latency_ms.policy_1000_p99",
            ep.latency_ms.policy_1000_p99,
        ),
        (
            "endpoint.latency_ms.proxy_added_p99",
            ep.latency_ms.proxy_added_p99,
        ),
        (
            "endpoint.latency_ms.proxy_first_byte_p99",
            ep.latency_ms.proxy_first_byte_p99,
        ),
    ] {
        ensure_positive_u64(k, u64::from(v))?;
    }
    let latency = &ep.latency_ms;
    let margin = latency.watchdog_margin;
    if margin == 0 || margin >= latency.shim_hang_max.saturating_sub(margin) {
        return Err(bound_err(
            "endpoint.latency_ms.watchdog_margin",
            "must be positive and leave time for providers after reserving both margins",
        ));
    }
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
    for (k, low, high) in [
        (
            "endpoint.latency_ms.hook_linux_p50",
            ep.latency_ms.hook_linux_p50,
            ep.latency_ms.hook_linux_p99,
        ),
        (
            "endpoint.latency_ms.hook_macos_p50",
            ep.latency_ms.hook_macos_p50,
            ep.latency_ms.hook_macos_p99,
        ),
        (
            "endpoint.latency_ms.hook_windows_p50",
            ep.latency_ms.hook_windows_p50,
            ep.latency_ms.hook_windows_p99,
        ),
        (
            "endpoint.latency_ms.fastpath_cached_us",
            ep.latency_ms.fastpath_cached_us,
            ep.latency_ms.fastpath_uncached_us,
        ),
        (
            "endpoint.prompts.median_per_dev_day",
            ep.prompts.median_per_dev_day,
            ep.prompts.p95_per_dev_day,
        ),
    ] {
        ensure_le(k, u64::from(low), u64::from(high))?;
    }
    if ep.ipc.max_frame_bytes < 1024 || ep.ipc.max_frame_bytes > 64 * 1024 * 1024 {
        return Err(bound_err(
            "endpoint.ipc.max_frame_bytes",
            "must be in [1024, 67108864]",
        ));
    }
    ensure_positive_u64("endpoint.ipc.connect_timeout_ms", ep.ipc.connect_timeout_ms)?;
    ensure_positive_u64("endpoint.ipc.read_timeout_ms", ep.ipc.read_timeout_ms)?;
    ensure_positive_u64(
        "endpoint.ipc.command_hold_max_ms",
        ep.ipc.command_hold_max_ms,
    )?;
    for (k, v) in [
        ("endpoint.ipc.child_queue_max", ep.ipc.child_queue_max),
        (
            "endpoint.ipc.child_credit_skip_max",
            ep.ipc.child_credit_skip_max,
        ),
    ] {
        ensure_positive_u64(k, u64::from(v))?;
    }
    if ep.ipc.child_hang_factor < 2 {
        return Err(bound_err(
            "endpoint.ipc.child_hang_factor",
            "must be >= 2 so one write and one read fit before a request counts as hung",
        ));
    }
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
    validate_windows_sensor(&ep.windows_sensor)?;
    crate::limits_local_identity::validate_local_identity(&ep.local_identity)?;
    crate::limits_hook::validate_hook(&ep.hook)?;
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
