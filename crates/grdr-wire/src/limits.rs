// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Embedded operational limits loaded from `contracts/limits.toml` (`ADR-0022`, `P14`).

use std::sync::OnceLock;

use crate::frame::IpcFrameError;

const MIB_U64: u64 = 1024 * 1024;
const MIB_USIZE: usize = 1024 * 1024;
const KIB_USIZE: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmbeddedLimits {
    pub discovery: grdr_schema::limits::EndpointDiscoveryLimits,
    pub process_snapshot_max: usize,
    pub max_frame_bytes: usize,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub child_startup_timeout_ms: u64,
    pub command_hold_max_ms: u64,
    pub child_queue_max: u32,
    pub child_required_queue_max: u32,
    pub child_hang_factor: u32,
    pub child_credit_skip_max: u32,
    pub decide_field_max_bytes: usize,
    pub bundle_resend_initial_backoff_ms: u64,
    pub bundle_resend_max_backoff_ms: u64,
    pub bundle_resend_max_attempts: u32,
    pub proxy_restart_exit_backoff_s: u64,
    pub proxy_restart_spawn_backoff_s: u64,
    pub enrolment_record_max_bytes: u64,
    pub enrolment_credential_max_bytes: u64,
    pub enrolment_audit_scan_max_bytes: u64,
    pub enrolment_verify_timeout_ms: u64,
    pub enrolment_join_timeout_ms: u64,
    pub enrolment_join_checkin_interval_ms: u64,
    pub enrolment_join_poll_interval_ms: u64,
    pub enrolment_service_wait_ms: u64,
    pub enrolment_key_min_chars: u64,
    pub enrolment_key_max_chars: u64,
    pub state_reset_request_ttl_s: u64,
    pub state_reset_request_max_future_s: u64,
    pub install_mode_max_bytes: u64,
    pub server_tls_max_pem_bytes: u64,
    pub shim_hang_max_ms: u64,
    pub watchdog_margin_ms: u64,
    pub spool_cap_bytes: u64,
    pub decision_reserve_bytes: u64,
    pub cache_cap_bytes: u64,
    pub daemon_memory_mb: u32,
    pub engine_memory_mb: u32,
    pub uplink_memory_mb: u32,
    pub updater_memory_mb: u32,
    pub proxy_memory_mb: u32,
    pub essentials_max_bytes: usize,
    pub detections_max_bytes: usize,
    pub max_pack_bundle_bytes: usize,
    pub org_intel_max_bytes: usize,
    pub org_intel_max_files: usize,
    pub max_batch_bytes: usize,
    pub max_batch_events: usize,
    pub tuf_timestamp_stale_s: u64,
    pub max_root_metadata_bytes: u64,
    pub stale_after_days: u32,
    pub fleet_response_key_hours: u32,
    pub fleet_response_signature_ttl_s: u64,
    pub fleet_response_signature_max_ttl_s: u64,
    pub checkin_reply_max_skew_s: u64,
    pub checkin_key_id_max_chars: u32,
    pub spine_interval_s: u64,
    pub heartbeat_interval_s: u64,
    pub reconnect_spread_ms: u64,
    pub catalogue_file_max_bytes: u64,
    pub seccheck_line_max_bytes: usize,
    pub cri_field_max_bytes: usize,
    pub cri_annotations_max: usize,
    pub trampoline_cap: u16,
    pub trampoline_slots_enforce: u16,
    pub floor_pubkey_max_bytes: usize,
    pub seccomp_denied_rules_max: usize,
    pub default_memory_limit_bytes: u64,
    pub default_cgroup_pids_max: u32,
    pub prompt_arm_default_ms: u64,
    pub prompt_arm_irreversible_ms: u64,
    pub user_widening_timelock_s: u64,
    pub block_toast_cooldown_s: u64,
    pub step_up_timeout_s: u64,
    pub local_approval_queue_max: usize,
    pub local_approval_sessions_max: usize,
    pub local_approval_ttl_s: u64,
    pub local_session_owners_max: usize,
    pub local_session_owners_per_principal_max: usize,
    pub admin_sids_retry_s: u64,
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
    pub dialog_call_preview_max_chars: u64,
    pub dialog_short_max_chars: u64,
    pub dialog_medium_max_chars: u64,
    pub dialog_long_max_chars: u64,
    pub dialog_reference_chars: u64,
    pub once_grant_ttl_s: u64,
    pub lineage_query_timeout_ms: u64,
    pub service_confirm_attempts: usize,
    pub service_confirm_poll_delay_ms: u64,
    pub hook_json_max_depth: usize,
    pub hook_offline_spool_cap_bytes: u64,
    pub hook_offline_ingest_cadence_s: u64,
    pub hook_offline_ingest_records_per_lock: usize,
    pub hook_offline_ingest_records_per_pass: usize,
    pub hook_offline_ingest_max_buckets_per_pass: usize,
    pub hook_offline_ingest_max_buckets_per_owner: usize,
    pub hook_offline_ingest_max_scan_entries: usize,
    pub hook_offline_ingest_pass_budget_ms: u64,
    pub hook_offline_fallback_alloc_rounds: usize,
    pub hook_offline_bucket_pointer_max_bytes: u64,
    pub hook_offline_write_max_attempts: usize,
    pub hook_offline_lock_timeout_ms: u64,
    pub hook_offline_lock_poll_ms: u64,
    pub discovery_artifact_max_bytes: u64,
    pub discovery_artifact_max_files: usize,
    pub discovery_artifact_read_chunk_bytes: usize,
    pub discovery_artifact_max_skill_depth: usize,
    pub discovery_artifact_max_dir_entries: usize,
    pub discovery_artifact_manifest_max_bytes: u64,
    pub discovery_artifact_max_referenced_files: usize,
    pub discovery_artifact_max_workspace_cache_entries: usize,
    pub browser_field_max_bytes: usize,
    pub browser_url_path_max_bytes: usize,
    pub browser_list_max_items: usize,
    pub browser_event_dedup_max: usize,
}

static CACHED_LIMITS: OnceLock<Result<EmbeddedLimits, String>> = OnceLock::new();

pub fn embedded_limits() -> Result<EmbeddedLimits, IpcFrameError> {
    let cached = CACHED_LIMITS.get_or_init(load_from_schema);
    match cached {
        Ok(limits) => Ok(*limits),
        Err(detail) => Err(IpcFrameError::LimitsUnavailable {
            detail: detail.clone(),
        }),
    }
}

fn load_from_schema() -> Result<EmbeddedLimits, String> {
    let cfg = grdr_schema::limits::load_embedded_limits().map_err(|err| err.to_string())?;
    let max_frame_bytes = cfg.endpoint.ipc.max_frame_bytes;
    if max_frame_bytes == 0 {
        return Err("endpoint.ipc.max_frame_bytes must be > 0".to_string());
    }
    let essentials_max_bytes = usize::try_from(cfg.packs.essentials_max_kb)
        .ok()
        .and_then(|v| v.checked_mul(KIB_USIZE))
        .ok_or_else(|| "packs.essentials_max_kb overflow".to_string())?;
    let detections_max_bytes = usize::try_from(cfg.packs.detections_max_mb)
        .ok()
        .and_then(|v| v.checked_mul(MIB_USIZE))
        .ok_or_else(|| "packs.detections_max_mb overflow".to_string())?;
    let max_pack_bundle_bytes = usize::try_from(cfg.packs.max_pack_bundle_mb)
        .ok()
        .and_then(|v| v.checked_mul(MIB_USIZE))
        .ok_or_else(|| "packs.max_pack_bundle_mb overflow".to_string())?;
    let org_intel_max_bytes = usize::try_from(cfg.packs.org_intel_max_kb)
        .ok()
        .and_then(|v| v.checked_mul(KIB_USIZE))
        .ok_or_else(|| "packs.org_intel_max_kb overflow".to_string())?;
    if org_intel_max_bytes > max_frame_bytes {
        return Err(
            "packs.org_intel_max_kb * 1024 exceeds endpoint.ipc.max_frame_bytes".to_string(),
        );
    }
    let org_intel_max_files = usize::try_from(cfg.packs.org_intel_max_files)
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| "packs.org_intel_max_files must fit usize and be > 0".to_string())?;
    let max_batch_bytes = cfg.uplink.schedule.max_batch_bytes;
    let max_batch_events = cfg.uplink.schedule.max_batch_events;
    let signature_ttl_s = cfg.uplink.schedule.fleet_response_signature_ttl_s;
    let signature_max_ttl_s = cfg.uplink.schedule.fleet_response_signature_max_ttl_s;

    Ok(EmbeddedLimits {
        discovery: cfg.endpoint.discovery,
        process_snapshot_max: cfg.endpoint.windows_sensor.process_snapshot_max,
        max_frame_bytes,
        connect_timeout_ms: cfg.endpoint.ipc.connect_timeout_ms,
        read_timeout_ms: cfg.endpoint.ipc.read_timeout_ms,
        child_startup_timeout_ms: cfg.endpoint.ipc.child_startup_timeout_ms,
        command_hold_max_ms: cfg.endpoint.ipc.command_hold_max_ms,
        child_queue_max: cfg.endpoint.ipc.child_queue_max,
        child_required_queue_max: cfg.endpoint.ipc.child_required_queue_max,
        child_hang_factor: cfg.endpoint.ipc.child_hang_factor,
        child_credit_skip_max: cfg.endpoint.ipc.child_credit_skip_max,
        decide_field_max_bytes: cfg.endpoint.ipc.decide_field_max_bytes,
        bundle_resend_initial_backoff_ms: cfg.endpoint.ipc.bundle_resend_initial_backoff_ms,
        bundle_resend_max_backoff_ms: cfg.endpoint.ipc.bundle_resend_max_backoff_ms,
        bundle_resend_max_attempts: cfg.endpoint.ipc.bundle_resend_max_attempts,
        proxy_restart_exit_backoff_s: cfg.endpoint.ipc.proxy_restart_exit_backoff_s,
        proxy_restart_spawn_backoff_s: cfg.endpoint.ipc.proxy_restart_spawn_backoff_s,
        enrolment_record_max_bytes: cfg.endpoint.enrolment.record_max_bytes,
        enrolment_credential_max_bytes: cfg.endpoint.enrolment.credential_file_max_bytes,
        enrolment_audit_scan_max_bytes: cfg.endpoint.enrolment.audit_scan_max_bytes,
        enrolment_verify_timeout_ms: cfg.endpoint.enrolment.verify_timeout_ms,
        enrolment_join_timeout_ms: cfg.endpoint.enrolment.join_timeout_ms,
        enrolment_join_checkin_interval_ms: cfg.endpoint.enrolment.join_checkin_interval_ms,
        enrolment_join_poll_interval_ms: cfg.endpoint.enrolment.join_poll_interval_ms,
        enrolment_service_wait_ms: cfg.endpoint.enrolment.service_wait_ms,
        enrolment_key_min_chars: cfg.endpoint.enrolment.key_min_chars,
        enrolment_key_max_chars: cfg.endpoint.enrolment.key_max_chars,
        state_reset_request_ttl_s: cfg.endpoint.enrolment.state_reset_request_ttl_s,
        state_reset_request_max_future_s: cfg.endpoint.enrolment.state_reset_request_max_future_s,
        install_mode_max_bytes: cfg.endpoint.enrolment.install_mode_max_bytes,
        server_tls_max_pem_bytes: cfg.server.tls.max_pem_bytes,
        shim_hang_max_ms: u64::from(cfg.endpoint.latency_ms.shim_hang_max),
        watchdog_margin_ms: u64::from(cfg.endpoint.latency_ms.watchdog_margin),
        spool_cap_bytes: u64::from(cfg.endpoint.disk_mb.spool_cap).saturating_mul(MIB_U64),
        decision_reserve_bytes: u64::from(cfg.endpoint.disk_mb.decision_reserve)
            .saturating_mul(MIB_U64),
        cache_cap_bytes: u64::from(cfg.endpoint.disk_mb.cache_cap).saturating_mul(MIB_U64),
        daemon_memory_mb: cfg.endpoint.memory_mb.daemon,
        engine_memory_mb: cfg.endpoint.memory_mb.engine,
        uplink_memory_mb: cfg.endpoint.memory_mb.uplink,
        updater_memory_mb: cfg.endpoint.memory_mb.updater,
        proxy_memory_mb: cfg.endpoint.memory_mb.proxy,
        essentials_max_bytes,
        detections_max_bytes,
        max_pack_bundle_bytes,
        org_intel_max_bytes,
        org_intel_max_files,
        max_batch_bytes,
        max_batch_events,
        tuf_timestamp_stale_s: cfg.uplink.schedule.tuf_timestamp_stale_s,
        max_root_metadata_bytes: cfg.airgap.max_root_metadata_bytes,
        stale_after_days: cfg.uplink.schedule.stale_after_days,
        fleet_response_key_hours: cfg.uplink.schedule.fleet_response_key_hours,
        fleet_response_signature_ttl_s: signature_ttl_s,
        fleet_response_signature_max_ttl_s: signature_max_ttl_s,
        checkin_reply_max_skew_s: cfg.uplink.schedule.checkin_reply_max_skew_s,
        checkin_key_id_max_chars: cfg.uplink.schedule.checkin_key_id_max_chars,
        spine_interval_s: cfg.uplink.schedule.spine_interval_s,
        heartbeat_interval_s: cfg.uplink.schedule.heartbeat_interval_s,
        reconnect_spread_ms: cfg.uplink.schedule.reconnect_spread_ms,
        catalogue_file_max_bytes: cfg.endpoint.linux_sensor.catalogue_file_max_bytes,
        seccheck_line_max_bytes: cfg.endpoint.linux_sensor.seccheck_line_max_bytes,
        cri_field_max_bytes: cfg.endpoint.linux_sensor.cri_field_max_bytes,
        cri_annotations_max: cfg.endpoint.linux_sensor.cri_annotations_max,
        trampoline_cap: cfg.endpoint.linux_sensor.trampoline_cap,
        trampoline_slots_enforce: cfg.endpoint.linux_sensor.trampoline_slots_enforce,
        floor_pubkey_max_bytes: cfg.endpoint.sandbox.floor_pubkey_max_bytes,
        seccomp_denied_rules_max: cfg.endpoint.sandbox.seccomp_denied_rules_max,
        default_memory_limit_bytes: cfg.endpoint.sandbox.default_memory_limit_bytes,
        default_cgroup_pids_max: cfg.endpoint.sandbox.default_cgroup_pids_max,
        prompt_arm_default_ms: cfg.endpoint.prompts.arm_default_ms,
        prompt_arm_irreversible_ms: cfg.endpoint.prompts.arm_irreversible_ms,
        user_widening_timelock_s: cfg.endpoint.prompts.user_widening_timelock_s,
        block_toast_cooldown_s: cfg.endpoint.prompts.block_toast_cooldown_s,
        step_up_timeout_s: cfg.endpoint.prompts.step_up_timeout_s,
        local_approval_queue_max: cfg.endpoint.prompts.local_approval_queue_max,
        local_approval_sessions_max: cfg.endpoint.prompts.local_approval_sessions_max,
        local_approval_ttl_s: cfg.endpoint.prompts.local_approval_ttl_s,
        local_session_owners_max: cfg.endpoint.local_identity.session_owners_max,
        local_session_owners_per_principal_max: cfg
            .endpoint
            .local_identity
            .session_owners_per_principal_max,
        admin_sids_retry_s: cfg.endpoint.local_identity.admin_sids_retry_s,
        tray_poll_min_s: cfg.endpoint.ui.tray_poll_min_s,
        tray_poll_max_s: cfg.endpoint.ui.tray_poll_max_s,
        desktop_poll_connected_ms: cfg.endpoint.ui.desktop_poll_connected_ms,
        desktop_poll_max_backoff_ms: cfg.endpoint.ui.desktop_poll_max_backoff_ms,
        tray_snooze_short_min: cfg.endpoint.ui.tray_snooze_short_min,
        tray_snooze_medium_min: cfg.endpoint.ui.tray_snooze_medium_min,
        tray_snooze_long_min: cfg.endpoint.ui.tray_snooze_long_min,
        tray_max_pending_menu_items: cfg.endpoint.ui.tray_max_pending_menu_items,
        tray_host_timer_ms: cfg.endpoint.ui.tray_host_timer_ms,
        tray_menu_wrap_px: cfg.endpoint.ui.tray_menu_wrap_px,
        desktop_receipt_fetch_limit: cfg.endpoint.ui.desktop_receipt_fetch_limit,
        desktop_cluster_cap: cfg.endpoint.ui.desktop_cluster_cap,
        desktop_chip_max_chars: cfg.endpoint.ui.desktop_chip_max_chars,
        dialog_call_preview_max_chars: cfg.endpoint.prompts.dialog_call_preview_max_chars,
        dialog_short_max_chars: cfg.endpoint.prompts.dialog_short_max_chars,
        dialog_medium_max_chars: cfg.endpoint.prompts.dialog_medium_max_chars,
        dialog_long_max_chars: cfg.endpoint.prompts.dialog_long_max_chars,
        dialog_reference_chars: cfg.endpoint.prompts.dialog_reference_chars,
        once_grant_ttl_s: cfg.endpoint.prompts.once_grant_ttl_s,
        lineage_query_timeout_ms: cfg.cli.lineage_query_timeout_ms,
        service_confirm_attempts: cfg.cli.service_confirm_attempts,
        service_confirm_poll_delay_ms: cfg.cli.service_confirm_poll_delay_ms,
        hook_json_max_depth: cfg.endpoint.hook.json_max_depth,
        hook_offline_spool_cap_bytes: cfg.endpoint.hook.offline_spool_cap_bytes,
        hook_offline_ingest_cadence_s: cfg.endpoint.hook.offline_ingest_cadence_s,
        hook_offline_ingest_records_per_lock: cfg.endpoint.hook.offline_ingest_records_per_lock,
        hook_offline_ingest_records_per_pass: cfg.endpoint.hook.offline_ingest_records_per_pass,
        hook_offline_ingest_max_buckets_per_pass: cfg
            .endpoint
            .hook
            .offline_ingest_max_buckets_per_pass,
        hook_offline_ingest_max_buckets_per_owner: cfg
            .endpoint
            .hook
            .offline_ingest_max_buckets_per_owner,
        hook_offline_ingest_max_scan_entries: cfg.endpoint.hook.offline_ingest_max_scan_entries,
        hook_offline_ingest_pass_budget_ms: cfg.endpoint.hook.offline_ingest_pass_budget_ms,
        hook_offline_fallback_alloc_rounds: cfg.endpoint.hook.offline_fallback_alloc_rounds,
        hook_offline_bucket_pointer_max_bytes: cfg.endpoint.hook.offline_bucket_pointer_max_bytes,
        hook_offline_write_max_attempts: cfg.endpoint.hook.offline_write_max_attempts,
        hook_offline_lock_timeout_ms: cfg.endpoint.hook.offline_lock_timeout_ms,
        hook_offline_lock_poll_ms: cfg.endpoint.hook.offline_lock_poll_ms,
        discovery_artifact_max_bytes: cfg.endpoint.discovery.artifact_max_bytes,
        discovery_artifact_max_files: cfg.endpoint.discovery.artifact_max_files,
        discovery_artifact_read_chunk_bytes: cfg.endpoint.discovery.artifact_read_chunk_bytes,
        discovery_artifact_max_skill_depth: cfg.endpoint.discovery.artifact_max_skill_depth,
        discovery_artifact_max_dir_entries: cfg.endpoint.discovery.artifact_max_dir_entries,
        discovery_artifact_manifest_max_bytes: cfg.endpoint.discovery.artifact_manifest_max_bytes,
        discovery_artifact_max_referenced_files: cfg
            .endpoint
            .discovery
            .artifact_max_referenced_files,
        discovery_artifact_max_workspace_cache_entries: cfg
            .endpoint
            .discovery
            .artifact_max_workspace_cache_entries,
        browser_field_max_bytes: cfg.endpoint.hook.browser_field_max_bytes,
        browser_url_path_max_bytes: cfg.endpoint.hook.browser_url_path_max_bytes,
        browser_list_max_items: cfg.endpoint.hook.browser_list_max_items,
        browser_event_dedup_max: cfg.endpoint.hook.browser_event_dedup_max,
    })
}

#[cfg(test)]
mod tests {
    use super::embedded_limits;

    #[test]
    fn loads_watchdog_margin_from_contract() {
        let contract = grdr_schema::limits::load_embedded_limits().expect("limits contract");
        let limits = embedded_limits().expect("embedded wire limits");

        assert_eq!(
            limits.watchdog_margin_ms,
            u64::from(contract.endpoint.latency_ms.watchdog_margin)
        );
        assert_eq!(
            limits.lineage_query_timeout_ms,
            contract.cli.lineage_query_timeout_ms
        );
        assert_eq!(
            limits.service_confirm_attempts,
            contract.cli.service_confirm_attempts
        );
        assert_eq!(
            limits.service_confirm_poll_delay_ms,
            contract.cli.service_confirm_poll_delay_ms
        );
        assert_eq!(
            limits.install_mode_max_bytes,
            contract.endpoint.enrolment.install_mode_max_bytes
        );
        assert_eq!(
            limits.child_startup_timeout_ms,
            contract.endpoint.ipc.child_startup_timeout_ms
        );
        assert_eq!(
            limits.hook_offline_ingest_max_buckets_per_pass,
            contract.endpoint.hook.offline_ingest_max_buckets_per_pass
        );
        assert_eq!(
            limits.hook_offline_ingest_max_buckets_per_owner,
            contract.endpoint.hook.offline_ingest_max_buckets_per_owner
        );
        assert_eq!(
            limits.hook_offline_ingest_max_scan_entries,
            contract.endpoint.hook.offline_ingest_max_scan_entries
        );
        assert_eq!(
            limits.hook_offline_ingest_pass_budget_ms,
            contract.endpoint.hook.offline_ingest_pass_budget_ms
        );
        assert_eq!(
            limits.hook_offline_fallback_alloc_rounds,
            contract.endpoint.hook.offline_fallback_alloc_rounds
        );
        assert_eq!(
            limits.hook_offline_bucket_pointer_max_bytes,
            contract.endpoint.hook.offline_bucket_pointer_max_bytes
        );
        assert_eq!(
            limits.hook_offline_write_max_attempts,
            contract.endpoint.hook.offline_write_max_attempts
        );
        assert_eq!(
            limits.hook_offline_lock_timeout_ms,
            contract.endpoint.hook.offline_lock_timeout_ms
        );
        assert_eq!(
            limits.hook_offline_lock_poll_ms,
            contract.endpoint.hook.offline_lock_poll_ms
        );
        assert_eq!(
            limits.discovery_artifact_max_bytes,
            contract.endpoint.discovery.artifact_max_bytes
        );
        assert_eq!(
            limits.discovery_artifact_max_files,
            contract.endpoint.discovery.artifact_max_files
        );
        assert_eq!(
            limits.discovery_artifact_read_chunk_bytes,
            contract.endpoint.discovery.artifact_read_chunk_bytes
        );
        assert_eq!(
            limits.discovery_artifact_max_skill_depth,
            contract.endpoint.discovery.artifact_max_skill_depth
        );
        assert_eq!(
            limits.discovery_artifact_max_dir_entries,
            contract.endpoint.discovery.artifact_max_dir_entries
        );
        assert_eq!(
            limits.discovery_artifact_manifest_max_bytes,
            contract.endpoint.discovery.artifact_manifest_max_bytes
        );
        assert_eq!(
            limits.discovery_artifact_max_referenced_files,
            contract.endpoint.discovery.artifact_max_referenced_files
        );
        assert_eq!(
            limits.discovery_artifact_max_workspace_cache_entries,
            contract
                .endpoint
                .discovery
                .artifact_max_workspace_cache_entries
        );
        assert_eq!(
            limits.browser_field_max_bytes,
            contract.endpoint.hook.browser_field_max_bytes
        );
        assert_eq!(
            limits.browser_url_path_max_bytes,
            contract.endpoint.hook.browser_url_path_max_bytes
        );
        assert_eq!(
            limits.browser_list_max_items,
            contract.endpoint.hook.browser_list_max_items
        );
        assert_eq!(
            limits.browser_event_dedup_max,
            contract.endpoint.hook.browser_event_dedup_max
        );
    }
}
