// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_airgap::validate_airgap;
use crate::limits_checkin::validate_checkin;
use crate::limits_egress::validate_egress;
use crate::limits_parse::validate_broker;
use crate::limits_types::{
    LIMITS_SCHEMA_V1ALPHA1, LimitsConfig, LimitsError, PackLimits, ServerLimits, UplinkLimits,
};
use crate::limits_types_ops::validate_support_access;
use crate::limits_updater::validate_updater;
use crate::limits_validate_endpoint::validate_endpoint;
use crate::limits_validate_outbox::{validate_integrations, validate_outbox, validate_retry};

pub fn validate_limits(cfg: &LimitsConfig) -> Result<(), LimitsError> {
    if cfg.schema != LIMITS_SCHEMA_V1ALPHA1 {
        return Err(LimitsError::UnsupportedSchema {
            found: cfg.schema.clone(),
        });
    }
    validate_endpoint(&cfg.endpoint)?;
    validate_packs(&cfg.packs, cfg.endpoint.ipc.max_frame_bytes)?;
    validate_uplink(&cfg.uplink)?;
    validate_retry(&cfg.retry)?;
    validate_server(&cfg.server)?;
    validate_broker(&cfg.broker)?;
    validate_airgap(&cfg.airgap)?;
    validate_updater(&cfg.updater)?;
    validate_egress(&cfg.egress)?;
    crate::limits_detect::validate_detect(&cfg.detect)?;
    crate::limits_cli::validate_cli(&cfg.cli)?;
    crate::limits_activity::validate_activity(&cfg.activity)?;
    crate::limits_filter::validate_filter_limits(&cfg.filter)?;
    crate::limits_model::validate_model(&cfg.model)?;
    crate::limits_docs::validate_docs(&cfg.docs)?;
    crate::limits_workspace_baseline::validate_workspace_baseline(&cfg.workspace_baseline)?;
    crate::limits_release_tuf::validate_release_tuf(&cfg.release_tuf)?;
    Ok(())
}

fn validate_packs(p: &PackLimits, max_frame_bytes: usize) -> Result<(), LimitsError> {
    for (k, v) in [
        ("packs.essentials_max_kb", u64::from(p.essentials_max_kb)),
        ("packs.detections_max_mb", u64::from(p.detections_max_mb)),
        ("packs.intel_base_max_mb", u64::from(p.intel_base_max_mb)),
        (
            "packs.intel_daily_segment_max_kb",
            u64::from(p.intel_daily_segment_max_kb),
        ),
        ("packs.max_pack_bundle_mb", u64::from(p.max_pack_bundle_mb)),
        (
            "packs.schedule_windows_per_layer_max",
            u64::try_from(p.schedule_windows_per_layer_max).unwrap_or(u64::MAX),
        ),
        (
            "packs.schedule_ranges_per_window_max",
            u64::try_from(p.schedule_ranges_per_window_max).unwrap_or(u64::MAX),
        ),
        (
            "packs.schedule_windows_per_bundle_max",
            u64::try_from(p.schedule_windows_per_bundle_max).unwrap_or(u64::MAX),
        ),
        ("packs.org_intel_max_kb", u64::from(p.org_intel_max_kb)),
        (
            "packs.org_intel_max_files",
            u64::from(p.org_intel_max_files),
        ),
        (
            "packs.artifact_inspection_max_kb",
            u64::from(p.artifact_inspection_max_kb),
        ),
        (
            "packs.artifact_scan_max_mb",
            u64::from(p.artifact_scan_max_mb),
        ),
        (
            "packs.artifact_scan_max_files",
            u64::from(p.artifact_scan_max_files),
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    ensure_le(
        "packs.schedule_windows_per_layer_max",
        u64::try_from(p.schedule_windows_per_layer_max).unwrap_or(u64::MAX),
        u64::try_from(p.schedule_windows_per_bundle_max).unwrap_or(u64::MAX),
    )?;
    let org_intel_bytes = u64::from(p.org_intel_max_kb).saturating_mul(1024);
    let frame_cap = u64::try_from(max_frame_bytes).unwrap_or(u64::MAX);
    ensure_le("packs.org_intel_max_kb * 1024", org_intel_bytes, frame_cap)?;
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

fn validate_server(s: &ServerLimits) -> Result<(), LimitsError> {
    crate::limits_federation::validate_federation(&s.federation)?;
    crate::limits_connector_wasm::validate(&s.connector_wasm)?;
    crate::limits_rest::validate_rest(&s.rest)?;
    crate::limits_rest::validate_mcp(&s.mcp)?;
    crate::limits_rpc::validate_rpc(&s.rpc)?;
    crate::limits_scale::validate_scale(&s.tiers, &s.router, &s.scale)?;
    crate::limits_rest::validate_ingest(&s.ingest)?;
    crate::limits_types_ops::validate_detect(&s.detect)?;
    crate::limits_tls::validate_tls(&s.tls)?;
    crate::limits_keys::validate_keys(&s.keys)?;
    crate::limits_judge::validate_judge(&s.judge)?;
    crate::limits_validate_enrolment::validate_server_enrolment(&s.enrolment)?;
    for (k, v) in [
        (
            "server.relational.transaction_life_ms",
            s.relational.transaction_life_ms,
        ),
        (
            "server.relational.set_transaction_life_ms",
            s.relational.set_transaction_life_ms,
        ),
        (
            "server.tenancy.custom_role_name_max_chars",
            u64::from(s.tenancy.custom_role_name_max_chars),
        ),
        (
            "server.tenancy.service_accounts_max",
            u64::from(s.tenancy.service_accounts_max),
        ),
        (
            "server.tenancy.service_account_name_max_chars",
            u64::from(s.tenancy.service_account_name_max_chars),
        ),
        (
            "server.tenancy.service_account_token_default_days",
            u64::from(s.tenancy.service_account_token_default_days),
        ),
        (
            "server.lake.row_group_max_rows",
            u64::from(s.lake.row_group_max_rows),
        ),
        ("server.lake.segment_max_bytes", s.lake.segment_max_bytes),
        (
            "server.lake.memtable_budget_bytes",
            s.lake.memtable_budget_bytes,
        ),
        (
            "server.lake.flush_trigger_bytes",
            s.lake.flush_trigger_bytes,
        ),
        ("server.lake.flush_max_age_s", s.lake.flush_max_age_s),
        (
            "server.lake.store_poll_interval_ms",
            s.lake.store_poll_interval_ms,
        ),
        (
            "server.lake.store_fetch_max_messages",
            s.lake.store_fetch_max_messages,
        ),
        (
            "server.lake.compaction_day_end_delay_s",
            s.lake.compaction_day_end_delay_s,
        ),
        (
            "server.lake.compaction_spread_s",
            s.lake.compaction_spread_s,
        ),
        (
            "server.lake.compaction_retry_backoff_s",
            s.lake.compaction_retry_backoff_s,
        ),
        (
            "server.lake.ingest_max_store_lag_messages",
            s.lake.ingest_max_store_lag_messages,
        ),
        (
            "server.lake.ingest_retry_after_s",
            s.lake.ingest_retry_after_s,
        ),
        (
            "server.lake.session_history_max_rows",
            s.lake.session_history_max_rows,
        ),
        (
            "server.lake.session_history_timeout_ms",
            s.lake.session_history_timeout_ms,
        ),
        (
            "server.lake.segment_max_rows",
            u64::from(s.lake.segment_max_rows),
        ),
        ("server.lake.zstd_level", u64::from(s.lake.zstd_level)),
        (
            "server.lake.bloom_filter_min_rows",
            u64::from(s.lake.bloom_filter_min_rows),
        ),
        ("server.lake.query_memory_bytes", s.lake.query_memory_bytes),
        (
            "server.lake.query_prefetch_batches",
            u64::from(s.lake.query_prefetch_batches),
        ),
        (
            "server.lake.query_batch_rows",
            u64::from(s.lake.query_batch_rows),
        ),
        (
            "server.lake.read_merge_gap_bytes",
            u64::from(s.lake.read_merge_gap_bytes),
        ),
        (
            "server.lake.query_default_rows",
            u64::from(s.lake.query_default_rows),
        ),
        (
            "server.lake.query_max_rows",
            u64::from(s.lake.query_max_rows),
        ),
        (
            "server.lake.query_max_group_by_keys",
            u64::from(s.lake.query_max_group_by_keys),
        ),
        (
            "server.lake.compaction_merge_buffer_rows",
            u64::from(s.lake.compaction_merge_buffer_rows),
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    ensure_le(
        "server.lake.flush_trigger_bytes",
        s.lake.flush_trigger_bytes,
        s.lake.memtable_budget_bytes,
    )?;
    ensure_le(
        "server.lake.query_default_rows",
        u64::from(s.lake.query_default_rows),
        u64::from(s.lake.query_max_rows),
    )?;
    ensure_le(
        "server.lake.row_group_max_rows",
        u64::from(s.lake.row_group_max_rows),
        u64::from(s.lake.segment_max_rows),
    )?;
    ensure_le(
        "server.tenancy.service_account_token_default_days",
        u64::from(s.tenancy.service_account_token_default_days),
        u64::from(s.tenancy.service_account_token_max_days),
    )?;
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
    if !(s.lake.bloom_filter_fpp.is_finite()
        && s.lake.bloom_filter_fpp > 0.0
        && s.lake.bloom_filter_fpp < 1.0)
    {
        return Err(bound_err(
            "server.lake.bloom_filter_fpp",
            "must be in (0.0, 1.0)",
        ));
    }
    ensure_range(
        "server.lake.zstd_level",
        u64::from(s.lake.zstd_level),
        1,
        22,
    )?;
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
            "server.preflight.s3_data_probe_timeout_s",
            s.preflight.s3_data_probe_timeout_s,
            1,
            600,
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
            "server.preflight.max_pg_query_rows",
            u64::try_from(s.preflight.max_pg_query_rows).unwrap_or(u64::MAX),
            1,
            65_536,
        ),
        (
            "server.relational.sqlite_busy_timeout_ms",
            s.relational.sqlite_busy_timeout_ms,
            100,
            300_000,
        ),
        (
            "server.relational.migration_copy_chunk_bytes",
            u64::try_from(s.relational.migration_copy_chunk_bytes).unwrap_or(u64::MAX),
            4_096,
            67_108_864,
        ),
        (
            "server.relational.migration_bus_batch",
            u64::try_from(s.relational.migration_bus_batch).unwrap_or(u64::MAX),
            1,
            65_536,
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
        (
            "server.relational.writer_lease_ttl_ms",
            s.relational.writer_lease_ttl_ms,
            1_000,
            300_000,
        ),
        (
            "server.relational.writer_lease_renew_ms",
            s.relational.writer_lease_renew_ms,
            100,
            100_000,
        ),
    ] {
        ensure_range(k, v, min, max)?;
    }
    // Renewing at most every third of the expiry leaves two attempts before the lease lapses.
    ensure_le(
        "server.relational.writer_lease_renew_ms",
        s.relational.writer_lease_renew_ms.saturating_mul(3),
        s.relational.writer_lease_ttl_ms,
    )?;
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
    validate_integrations(&s.integrations)?;
    ensure_le(
        "server.operator.rollback_circuit_breaker_pct",
        u64::from(s.operator.rollback_circuit_breaker_pct),
        100,
    )?;
    ensure_range(
        "server.operator.boot_file_max_bytes",
        s.operator.boot_file_max_bytes,
        1,
        4_194_304,
    )?;
    ensure_range(
        "server.operator.bootstrap_ttl_s",
        s.operator.bootstrap_ttl_s,
        60,
        604_800,
    )?;
    ensure_range(
        "server.operator.bootstrap_holder_lease_s",
        s.operator.bootstrap_holder_lease_s,
        15,
        3_600,
    )?;
    for (k, v, min, max) in [
        (
            "server.operator.max_config_revisions",
            u64::try_from(s.operator.max_config_revisions).unwrap_or(u64::MAX),
            3,
            4_096,
        ),
        (
            "server.operator.max_backup_drills",
            u64::try_from(s.operator.max_backup_drills).unwrap_or(u64::MAX),
            1,
            4_096,
        ),
        // 512 chars stay within the 4,096-byte KMS plaintext limit even after UTF-8 and JSON escaping.
        (
            "server.operator.max_release_manifests",
            u64::try_from(s.operator.max_release_manifests).unwrap_or(u64::MAX),
            1,
            4_096,
        ),
        (
            "server.operator.max_release_manifest_bytes",
            s.operator.max_release_manifest_bytes,
            1_024,
            16_777_216,
        ),
        (
            "server.operator.max_operator_note_chars",
            u64::try_from(s.operator.max_operator_note_chars).unwrap_or(u64::MAX),
            32,
            512,
        ),
        (
            "server.operator.max_audit_entries",
            u64::try_from(s.operator.max_audit_entries).unwrap_or(u64::MAX),
            1,
            100_000,
        ),
        (
            "server.operator.audit_archive_segment_entries",
            u64::try_from(s.operator.audit_archive_segment_entries).unwrap_or(u64::MAX),
            1,
            100_000,
        ),
        (
            "server.operator.ceiling_refresh_interval_ms",
            s.operator.ceiling_refresh_interval_ms,
            100,
            60_000,
        ),
        (
            "server.operator.ceiling_stale_after_ms",
            s.operator.ceiling_stale_after_ms,
            200,
            600_000,
        ),
        (
            "server.operator.cas_attempts",
            u64::try_from(s.operator.cas_attempts).unwrap_or(u64::MAX),
            1,
            64,
        ),
    ] {
        ensure_range(k, v, min, max)?;
    }
    ensure_le(
        "server.operator.audit_archive_segment_entries",
        u64::try_from(s.operator.audit_archive_segment_entries).unwrap_or(u64::MAX),
        u64::try_from(s.operator.max_audit_entries).unwrap_or(u64::MAX),
    )?;
    ensure_le(
        "server.operator.ceiling_refresh_interval_ms",
        s.operator.ceiling_refresh_interval_ms.saturating_mul(2),
        s.operator.ceiling_stale_after_ms,
    )?;
    validate_support_access(&s.operator)
}

pub(crate) fn bound_err(key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: key.to_string(),
        reason: reason.to_string(),
    }
}

pub(crate) fn ensure_range(key: &str, value: u64, min: u64, max: u64) -> Result<(), LimitsError> {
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
