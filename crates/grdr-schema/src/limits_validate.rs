// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_checkin::validate_checkin;
use crate::limits_egress::validate_egress;
use crate::limits_parse::validate_broker;
use crate::limits_proxy_mitm::validate_proxy_mitm;
use crate::limits_types::{
    EndpointLimits, LIMITS_SCHEMA_V1ALPHA1, LimitsConfig, LimitsError, PackLimits, RetryLimits,
    ServerLimits, UplinkLimits,
};
use crate::limits_validate_outbox::validate_outbox;
use crate::limits_validate_windows::validate_windows_sensor;

pub fn validate_limits(cfg: &LimitsConfig) -> Result<(), LimitsError> {
    if cfg.schema != LIMITS_SCHEMA_V1ALPHA1 {
        return Err(LimitsError::UnsupportedSchema {
            found: cfg.schema.clone(),
        });
    }
    validate_endpoint(&cfg.endpoint)?;
    validate_packs(&cfg.packs)?;
    validate_uplink(&cfg.uplink)?;
    validate_retry(&cfg.retry)?;
    validate_server(&cfg.server)?;
    validate_broker(&cfg.broker)?;
    validate_egress(&cfg.egress)?;
    Ok(())
}

fn validate_endpoint(ep: &EndpointLimits) -> Result<(), LimitsError> {
    validate_proxy_mitm(&ep.proxy_mitm)?;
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
    ] {
        ensure_positive_u64(k, v)?;
    }
    validate_windows_sensor(&ep.windows_sensor)?;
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

fn validate_packs(p: &PackLimits) -> Result<(), LimitsError> {
    for (k, v) in [
        ("packs.essentials_max_kb", p.essentials_max_kb),
        ("packs.detections_max_mb", p.detections_max_mb),
        ("packs.intel_base_max_mb", p.intel_base_max_mb),
        (
            "packs.intel_daily_segment_max_kb",
            p.intel_daily_segment_max_kb,
        ),
        ("packs.max_pack_bundle_mb", p.max_pack_bundle_mb),
    ] {
        ensure_positive_u64(k, u64::from(v))?;
    }
    Ok(())
}

fn validate_uplink(u: &UplinkLimits) -> Result<(), LimitsError> {
    let s = &u.schedule;
    for (k, v) in [
        ("uplink.schedule.spine_interval_s", s.spine_interval_s),
        (
            "uplink.schedule.heartbeat_interval_s",
            s.heartbeat_interval_s,
        ),
        (
            "uplink.schedule.stale_after_days",
            u64::from(s.stale_after_days),
        ),
        (
            "uplink.schedule.destructive_cmds_per_10m_max",
            u64::from(s.destructive_cmds_per_10m_max),
        ),
        (
            "uplink.schedule.offline_renewal_days",
            u64::from(s.offline_renewal_days),
        ),
        (
            "uplink.schedule.fleet_response_key_hours",
            u64::from(s.fleet_response_key_hours),
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    ensure_le(
        "uplink.schedule.spine_interval_s",
        s.spine_interval_s,
        s.spine_max_interval_s,
    )?;
    ensure_le(
        "uplink.schedule.backfill_target_hours_low",
        u64::from(s.backfill_target_hours_low),
        u64::from(s.backfill_target_hours_high),
    )?;
    ensure_le(
        "uplink.schedule.kill_delivery_target_s",
        s.kill_delivery_target_s,
        s.kill_delivery_max_s,
    )?;
    if s.max_batch_bytes == 0 || s.max_batch_events == 0 {
        return Err(bound_err(
            "uplink.schedule",
            "max_batch_bytes and max_batch_events must be > 0",
        ));
    }
    validate_checkin(s)
}

fn validate_retry(r: &RetryLimits) -> Result<(), LimitsError> {
    for (name, pol) in [
        ("retry.uplink_reconnect", &r.uplink_reconnect),
        ("retry.ingest_flush", &r.ingest_flush),
        ("retry.kms_unwrap", &r.kms_unwrap),
        ("retry.webhook_deliver", &r.webhook_deliver),
    ] {
        ensure_positive_u64(name, u64::from(pol.max_attempts))?;
        ensure_positive_u64(name, pol.initial_backoff_ms)?;
        ensure_le(name, pol.initial_backoff_ms, pol.max_backoff_ms)?;
        if !(pol.multiplier.is_finite() && pol.multiplier >= 1.0) {
            return Err(bound_err(name, "multiplier must be >= 1.0"));
        }
        if !(pol.jitter.is_finite() && pol.jitter >= 0.0 && pol.jitter <= 1.0) {
            return Err(bound_err(name, "jitter must be in [0.0, 1.0]"));
        }
    }
    Ok(())
}

fn validate_server(s: &ServerLimits) -> Result<(), LimitsError> {
    if s.ingest.max_body_bytes == 0 {
        return Err(bound_err("server.ingest.max_body_bytes", "must be > 0"));
    }
    for (k, v) in [
        ("server.ingest.max_skew_seconds", s.ingest.max_skew_seconds),
        (
            "server.relational.transaction_life_ms",
            s.relational.transaction_life_ms,
        ),
        (
            "server.relational.set_transaction_life_ms",
            s.relational.set_transaction_life_ms,
        ),
        (
            "server.tenancy.structural_default_retention_days",
            u64::from(s.tenancy.structural_default_retention_days),
        ),
        (
            "server.lake.row_group_max_rows",
            u64::from(s.lake.row_group_max_rows),
        ),
        ("server.lake.segment_max_bytes", s.lake.segment_max_bytes),
        (
            "server.enrolment.max_devices_default",
            u64::from(s.enrolment.max_devices_default),
        ),
        (
            "server.enrolment.token_ttl_hours",
            u64::from(s.enrolment.token_ttl_hours),
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    ensure_le(
        "server.lake.agg_30d_low_s",
        u64::from(s.lake.agg_30d_low_s),
        u64::from(s.lake.agg_30d_high_s),
    )?;
    if !(s.lake.late_file_write_amp_max.is_finite() && s.lake.late_file_write_amp_max >= 1.0) {
        return Err(bound_err(
            "server.lake.late_file_write_amp_max",
            "must be >= 1.0",
        ));
    }
    for (k, v, min, max) in [
        (
            "server.preflight.backup_max_age_hours",
            u64::from(s.preflight.backup_max_age_hours),
            1,
            8_760,
        ),
        (
            "server.preflight.wal_lag_max_minutes",
            u64::from(s.preflight.wal_lag_max_minutes),
            1,
            10_080,
        ),
        (
            "server.preflight.sqlite_backup_max_age_minutes",
            u64::from(s.preflight.sqlite_backup_max_age_minutes),
            1,
            10_080,
        ),
        (
            "server.preflight.restore_drill_warn_days",
            u64::from(s.preflight.restore_drill_warn_days),
            1,
            3_650,
        ),
        (
            "server.preflight.restore_drill_fail_days",
            u64::from(s.preflight.restore_drill_fail_days),
            1,
            3_650,
        ),
        (
            "server.preflight.cert_min_validity_days",
            u64::from(s.preflight.cert_min_validity_days),
            1,
            3_650,
        ),
        (
            "server.preflight.clock_skew_pg_fail_s",
            s.preflight.clock_skew_pg_fail_s,
            1,
            86_400,
        ),
        (
            "server.preflight.clock_skew_http_warn_s",
            s.preflight.clock_skew_http_warn_s,
            1,
            86_400,
        ),
        (
            "server.preflight.clock_skew_http_fail_s",
            s.preflight.clock_skew_http_fail_s,
            1,
            86_400,
        ),
        (
            "server.preflight.disk_headroom_min_pct",
            u64::from(s.preflight.disk_headroom_min_pct),
            1,
            100,
        ),
        (
            "server.preflight.synthetic_alarm_max_age_days",
            u64::from(s.preflight.synthetic_alarm_max_age_days),
            1,
            3_650,
        ),
        (
            "server.preflight.tcp_probe_timeout_ms",
            s.preflight.tcp_probe_timeout_ms,
            1,
            300_000,
        ),
        (
            "server.preflight.tls_connect_timeout_ms",
            s.preflight.tls_connect_timeout_ms,
            1,
            300_000,
        ),
        (
            "server.preflight.tls_read_timeout_ms",
            s.preflight.tls_read_timeout_ms,
            1,
            300_000,
        ),
        (
            "server.preflight.nats_banner_read_timeout_ms",
            s.preflight.nats_banner_read_timeout_ms,
            1,
            300_000,
        ),
        (
            "server.preflight.pg_wire_timeout_ms",
            s.preflight.pg_wire_timeout_ms,
            1,
            300_000,
        ),
        (
            "server.preflight.probe_http_timeout_s",
            s.preflight.probe_http_timeout_s,
            1,
            300,
        ),
        (
            "server.preflight.max_pg_wire_frame_bytes",
            u64::try_from(s.preflight.max_pg_wire_frame_bytes).unwrap_or(u64::MAX),
            4,
            16_777_216,
        ),
        (
            "server.preflight.max_pg_frames",
            u64::try_from(s.preflight.max_pg_frames).unwrap_or(u64::MAX),
            1,
            4_096,
        ),
        (
            "server.preflight.max_ca_chain_depth",
            u64::try_from(s.preflight.max_ca_chain_depth).unwrap_or(u64::MAX),
            1,
            64,
        ),
        (
            "server.preflight.max_s3_response_bytes",
            u64::try_from(s.preflight.max_s3_response_bytes).unwrap_or(u64::MAX),
            1,
            16_777_216,
        ),
        (
            "server.preflight.max_cert_pem_bytes",
            u64::try_from(s.preflight.max_cert_pem_bytes).unwrap_or(u64::MAX),
            1,
            16_777_216,
        ),
        (
            "server.preflight.max_drill_marker_bytes",
            u64::try_from(s.preflight.max_drill_marker_bytes).unwrap_or(u64::MAX),
            1,
            4_194_304,
        ),
    ] {
        ensure_range(k, v, min, max)?;
    }
    ensure_le(
        "server.preflight.restore_drill_warn_days",
        u64::from(s.preflight.restore_drill_warn_days),
        u64::from(s.preflight.restore_drill_fail_days),
    )?;
    ensure_le(
        "server.preflight.clock_skew_http_warn_s",
        s.preflight.clock_skew_http_warn_s,
        s.preflight.clock_skew_http_fail_s,
    )?;
    validate_outbox(&s.outbox)?;
    ensure_le(
        "server.operator.rollback_circuit_breaker_pct",
        u64::from(s.operator.rollback_circuit_breaker_pct),
        100,
    )?;
    Ok(())
}

fn bound_err(key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: key.to_string(),
        reason: reason.to_string(),
    }
}

fn ensure_range(key: &str, value: u64, min: u64, max: u64) -> Result<(), LimitsError> {
    if !(min..=max).contains(&value) {
        return Err(bound_err(key, &format!("must be in {min}..={max}")));
    }
    Ok(())
}

pub(crate) fn ensure_positive_u64(key: &str, value: u64) -> Result<(), LimitsError> {
    if value == 0 {
        return Err(bound_err(key, "must be > 0"));
    }
    Ok(())
}

pub(crate) fn ensure_le(key: &str, low: u64, high: u64) -> Result<(), LimitsError> {
    if low > high {
        return Err(bound_err(key, &format!("{low} exceeds upper bound {high}")));
    }
    Ok(())
}
