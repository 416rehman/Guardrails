// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_parse::{SectionMap, req_u16, req_u32, req_u64, req_usize};
use crate::limits_types::{EndpointWindowsSensorLimits, LimitsError};
use crate::limits_validate::{ensure_le, ensure_positive_u64};

pub(crate) const WINDOWS_SENSOR_SECTION: &str = "endpoint.windows_sensor";
pub(crate) const WINDOWS_SENSOR_KEYS: &[&str] = &[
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
    "wfp_bfe_lag_rearm_max_attempts",
    "wsl_enroll_token_ttl_s",
    "wsl_max_pending_tokens",
    "wsl_guest_io_timeout_ms",
    "wsl_guest_max_connections",
    "wsl_guest_max_connections_per_vm",
    "wsl_pipe_poll_ms",
    "wsl_stream_max_payload_bytes",
    "wsl_stream_max_frames_per_s",
    "wsl_stream_heartbeat_ms",
    "wsl_guest_poll_ms",
    "wsl_stream_heartbeat_timeout_ms",
    "wsl_stream_queue_events",
    "wsl_guest_gap_retention_s",
    "eventlog_xml_queue_max",
    "ai_payload_max_chars",
    "odr_output_max_bytes",
    "odr_timeout_ms",
    "odr_dollar_accounts_max",
    "process_snapshot_max",
];
pub(crate) const WINDOWS_SENSOR_ALLOWED_SECTION: (&str, &[&str]) =
    (WINDOWS_SENSOR_SECTION, WINDOWS_SENSOR_KEYS);

pub(crate) fn parse_windows_sensor(
    sections: &SectionMap<'_>,
) -> Result<EndpointWindowsSensorLimits, LimitsError> {
    let ws = WINDOWS_SENSOR_SECTION;
    Ok(EndpointWindowsSensorLimits {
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
        driver_floor_pattern_max_chars: req_usize(sections, ws, "driver_floor_pattern_max_chars")?,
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
        wfp_bfe_lag_rearm_max_attempts: req_u32(sections, ws, "wfp_bfe_lag_rearm_max_attempts")?,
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
        wsl_stream_max_payload_bytes: req_usize(sections, ws, "wsl_stream_max_payload_bytes")?,
        wsl_stream_max_frames_per_s: req_u32(sections, ws, "wsl_stream_max_frames_per_s")?,
        wsl_stream_heartbeat_ms: req_u32(sections, ws, "wsl_stream_heartbeat_ms")?,
        wsl_guest_poll_ms: req_u32(sections, ws, "wsl_guest_poll_ms")?,
        wsl_stream_heartbeat_timeout_ms: req_u32(sections, ws, "wsl_stream_heartbeat_timeout_ms")?,
        wsl_stream_queue_events: req_usize(sections, ws, "wsl_stream_queue_events")?,
        wsl_guest_gap_retention_s: req_u64(sections, ws, "wsl_guest_gap_retention_s")?,
        eventlog_xml_queue_max: req_usize(sections, ws, "eventlog_xml_queue_max")?,
        ai_payload_max_chars: req_usize(sections, ws, "ai_payload_max_chars")?,
        odr_output_max_bytes: req_usize(sections, ws, "odr_output_max_bytes")?,
        odr_timeout_ms: req_u32(sections, ws, "odr_timeout_ms")?,
        odr_dollar_accounts_max: req_usize(sections, ws, "odr_dollar_accounts_max")?,
        process_snapshot_max: req_usize(sections, ws, "process_snapshot_max")?,
    })
}

pub(crate) fn validate_windows_sensor(ws: &EndpointWindowsSensorLimits) -> Result<(), LimitsError> {
    for (k, v) in [
        (
            "endpoint.windows_sensor.etw_buffer_size_kb",
            u64::from(ws.etw_buffer_size_kb),
        ),
        (
            "endpoint.windows_sensor.etw_min_buffers",
            u64::from(ws.etw_min_buffers),
        ),
        (
            "endpoint.windows_sensor.etw_max_buffers",
            u64::from(ws.etw_max_buffers),
        ),
        (
            "endpoint.windows_sensor.etw_flush_timer_secs",
            u64::from(ws.etw_flush_timer_secs),
        ),
        (
            "endpoint.windows_sensor.etw_channel_cap",
            ws.etw_channel_cap as u64,
        ),
        (
            "endpoint.windows_sensor.etw_agent_keys_max",
            ws.etw_agent_keys_max as u64,
        ),
        (
            "endpoint.windows_sensor.etw_member_handles_max",
            ws.etw_member_handles_max as u64,
        ),
        (
            "endpoint.windows_sensor.etw_delivery_horizon_s",
            ws.etw_delivery_horizon_s,
        ),
        (
            "endpoint.windows_sensor.amsi_client_timeout_ms",
            u64::from(ws.amsi_client_timeout_ms),
        ),
        (
            "endpoint.windows_sensor.amsi_server_io_timeout_ms",
            u64::from(ws.amsi_server_io_timeout_ms),
        ),
        (
            "endpoint.windows_sensor.amsi_server_max_clients",
            u64::from(ws.amsi_server_max_clients),
        ),
        (
            "endpoint.windows_sensor.amsi_fault_trip_count",
            u64::from(ws.amsi_fault_trip_count),
        ),
        (
            "endpoint.windows_sensor.amsi_fault_window_s",
            ws.amsi_fault_window_s,
        ),
        (
            "endpoint.windows_sensor.amsi_max_stream_bytes",
            ws.amsi_max_stream_bytes as u64,
        ),
        (
            "endpoint.windows_sensor.amsi_stream_overlap_bytes",
            ws.amsi_stream_overlap_bytes as u64,
        ),
        (
            "endpoint.windows_sensor.amsi_lineage_max_processes",
            ws.amsi_lineage_max_processes as u64,
        ),
        (
            "endpoint.windows_sensor.driver_reply_deadline_ms",
            u64::from(ws.driver_reply_deadline_ms),
        ),
        (
            "endpoint.windows_sensor.max_buffered_findings",
            ws.max_buffered_findings as u64,
        ),
        (
            "endpoint.windows_sensor.wfp_sublayer_weight",
            u64::from(ws.wfp_sublayer_weight),
        ),
        (
            "endpoint.windows_sensor.wfp_weight_block_all",
            ws.wfp_weight_block_all,
        ),
        (
            "endpoint.windows_sensor.wsl_enroll_token_ttl_s",
            ws.wsl_enroll_token_ttl_s,
        ),
        (
            "endpoint.windows_sensor.wsl_max_pending_tokens",
            ws.wsl_max_pending_tokens as u64,
        ),
        (
            "endpoint.windows_sensor.driver_reply_deadline_max_ms",
            u64::from(ws.driver_reply_deadline_max_ms),
        ),
        (
            "endpoint.windows_sensor.driver_clean_uptime_reset_s",
            ws.driver_clean_uptime_reset_s,
        ),
        (
            "endpoint.windows_sensor.driver_max_early_bugchecks",
            u64::from(ws.driver_max_early_bugchecks),
        ),
        (
            "endpoint.windows_sensor.driver_tracked_pids_max",
            ws.driver_tracked_pids_max as u64,
        ),
        (
            "endpoint.windows_sensor.driver_floor_patterns_max",
            ws.driver_floor_patterns_max as u64,
        ),
        (
            "endpoint.windows_sensor.driver_floor_pattern_max_chars",
            ws.driver_floor_pattern_max_chars as u64,
        ),
        (
            "endpoint.windows_sensor.driver_max_payload_bytes",
            u64::from(ws.driver_max_payload_bytes),
        ),
        (
            "endpoint.windows_sensor.wfp_weight_allow_proxy",
            ws.wfp_weight_allow_proxy,
        ),
        (
            "endpoint.windows_sensor.wfp_weight_block_console_loopback",
            ws.wfp_weight_block_console_loopback,
        ),
        (
            "endpoint.windows_sensor.wfp_bfe_lag_rearm_max_attempts",
            u64::from(ws.wfp_bfe_lag_rearm_max_attempts),
        ),
        (
            "endpoint.windows_sensor.wsl_guest_io_timeout_ms",
            u64::from(ws.wsl_guest_io_timeout_ms),
        ),
        (
            "endpoint.windows_sensor.wsl_guest_max_connections",
            ws.wsl_guest_max_connections as u64,
        ),
        (
            "endpoint.windows_sensor.wsl_guest_max_connections_per_vm",
            ws.wsl_guest_max_connections_per_vm as u64,
        ),
        (
            "endpoint.windows_sensor.wsl_pipe_poll_ms",
            u64::from(ws.wsl_pipe_poll_ms),
        ),
        (
            "endpoint.windows_sensor.wsl_stream_max_payload_bytes",
            ws.wsl_stream_max_payload_bytes as u64,
        ),
        (
            "endpoint.windows_sensor.wsl_stream_max_frames_per_s",
            u64::from(ws.wsl_stream_max_frames_per_s),
        ),
        (
            "endpoint.windows_sensor.wsl_stream_heartbeat_ms",
            u64::from(ws.wsl_stream_heartbeat_ms),
        ),
        (
            "endpoint.windows_sensor.wsl_guest_poll_ms",
            u64::from(ws.wsl_guest_poll_ms),
        ),
        (
            "endpoint.windows_sensor.wsl_stream_heartbeat_timeout_ms",
            u64::from(ws.wsl_stream_heartbeat_timeout_ms),
        ),
        (
            "endpoint.windows_sensor.wsl_stream_queue_events",
            ws.wsl_stream_queue_events as u64,
        ),
        (
            "endpoint.windows_sensor.wsl_guest_gap_retention_s",
            ws.wsl_guest_gap_retention_s,
        ),
        (
            "endpoint.windows_sensor.eventlog_xml_queue_max",
            ws.eventlog_xml_queue_max as u64,
        ),
        (
            "endpoint.windows_sensor.ai_payload_max_chars",
            ws.ai_payload_max_chars as u64,
        ),
        (
            "endpoint.windows_sensor.odr_output_max_bytes",
            ws.odr_output_max_bytes as u64,
        ),
        (
            "endpoint.windows_sensor.odr_timeout_ms",
            u64::from(ws.odr_timeout_ms),
        ),
        (
            "endpoint.windows_sensor.odr_dollar_accounts_max",
            ws.odr_dollar_accounts_max as u64,
        ),
        (
            "endpoint.windows_sensor.process_snapshot_max",
            ws.process_snapshot_max as u64,
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    ensure_le(
        "endpoint.windows_sensor.etw_agent_keys_max (two handles per key: member and refused)",
        (ws.etw_agent_keys_max as u64).saturating_mul(2),
        ws.etw_member_handles_max as u64,
    )?;
    ensure_le(
        "endpoint.windows_sensor.amsi_stream_overlap_bytes",
        (ws.amsi_stream_overlap_bytes as u64).saturating_add(1),
        ws.amsi_max_stream_bytes as u64,
    )?;
    ensure_le(
        "endpoint.windows_sensor.etw_min_buffers",
        u64::from(ws.etw_min_buffers),
        u64::from(ws.etw_max_buffers),
    )?;
    ensure_le(
        "endpoint.windows_sensor.driver_reply_deadline_ms",
        u64::from(ws.driver_reply_deadline_ms),
        u64::from(ws.driver_reply_deadline_max_ms),
    )?;
    ensure_le(
        "endpoint.windows_sensor.wfp_weight_block_all",
        ws.wfp_weight_block_all,
        ws.wfp_weight_allow_proxy,
    )?;
    ensure_le(
        "endpoint.windows_sensor.wfp_weight_allow_proxy",
        ws.wfp_weight_allow_proxy,
        ws.wfp_weight_block_console_loopback,
    )?;
    ensure_le(
        "endpoint.windows_sensor.wsl_guest_max_connections_per_vm",
        ws.wsl_guest_max_connections_per_vm as u64,
        ws.wsl_guest_max_connections as u64,
    )?;
    ensure_le(
        "endpoint.windows_sensor.wsl_stream_max_payload_bytes (minimum usable event payload)",
        256,
        ws.wsl_stream_max_payload_bytes as u64,
    )?;
    ensure_le(
        "endpoint.windows_sensor.wsl_stream_max_payload_bytes (the 16-bit frame length field)",
        ws.wsl_stream_max_payload_bytes as u64,
        u64::from(u16::MAX),
    )?;
    ensure_le(
        "endpoint.windows_sensor.wsl_stream_max_frames_per_s",
        u64::from(ws.wsl_stream_max_frames_per_s),
        4_096,
    )?;
    ensure_le(
        "endpoint.windows_sensor.wsl_stream_queue_events",
        ws.wsl_stream_queue_events as u64,
        65_536,
    )?;
    ensure_le(
        "endpoint.windows_sensor.wsl_guest_poll_ms (must poll within heartbeat timeout)",
        u64::from(ws.wsl_guest_poll_ms).saturating_add(1),
        u64::from(ws.wsl_stream_heartbeat_timeout_ms),
    )?;
    ensure_le(
        "endpoint.windows_sensor.wsl_stream_heartbeat_ms (needs at least 2x headroom before timeout)",
        u64::from(ws.wsl_stream_heartbeat_ms).saturating_mul(2),
        u64::from(ws.wsl_stream_heartbeat_timeout_ms),
    )?;
    Ok(())
}
