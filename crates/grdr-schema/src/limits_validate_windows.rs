// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_types::{EndpointWindowsSensorLimits, LimitsError};
use crate::limits_validate::{ensure_le, ensure_positive_u64};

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
    Ok(())
}
