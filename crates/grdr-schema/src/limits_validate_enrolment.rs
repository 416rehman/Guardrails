// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::{EndpointEnrolmentLimits, LimitsError, ServerEnrolmentLimits};

pub(crate) const ENDPOINT_ENROLMENT_SECTION: &str = "endpoint.enrolment";
pub(crate) const ENDPOINT_ENROLMENT_KEYS: &[&str] = &[
    "record_max_bytes",
    "credential_file_max_bytes",
    "audit_scan_max_bytes",
    "verify_timeout_ms",
    "join_timeout_ms",
    "join_checkin_interval_ms",
    "join_poll_interval_ms",
    "service_wait_ms",
    "key_min_chars",
    "key_max_chars",
    "state_reset_request_ttl_s",
    "state_reset_request_max_future_s",
    "install_mode_max_bytes",
    "server_list_max_items",
    "server_text_max_chars",
];

pub(crate) const SERVER_ENROLMENT_SECTION: &str = "server.enrolment";
pub(crate) const SERVER_ENROLMENT_KEYS: &[&str] = &[
    "default_rate_per_hour",
    "vdi_pool_rate_per_hour",
    "max_devices_default",
    "token_ttl_hours",
    "verify_rate_per_min_per_ip",
    "device_request_nonces",
    "retire_batch_max",
    "stale_after_days_max",
    "retire_after_stale_days_max",
    "silent_sweep_interval_secs",
    "deployment_id_max_chars",
];

pub(crate) fn parse_endpoint_enrolment(
    sections: &SectionMap<'_>,
) -> Result<EndpointEnrolmentLimits, LimitsError> {
    let en = ENDPOINT_ENROLMENT_SECTION;
    Ok(EndpointEnrolmentLimits {
        record_max_bytes: req_u64(sections, en, "record_max_bytes")?,
        credential_file_max_bytes: req_u64(sections, en, "credential_file_max_bytes")?,
        audit_scan_max_bytes: req_u64(sections, en, "audit_scan_max_bytes")?,
        verify_timeout_ms: req_u64(sections, en, "verify_timeout_ms")?,
        join_timeout_ms: req_u64(sections, en, "join_timeout_ms")?,
        join_checkin_interval_ms: req_u64(sections, en, "join_checkin_interval_ms")?,
        join_poll_interval_ms: req_u64(sections, en, "join_poll_interval_ms")?,
        service_wait_ms: req_u64(sections, en, "service_wait_ms")?,
        key_min_chars: req_u64(sections, en, "key_min_chars")?,
        key_max_chars: req_u64(sections, en, "key_max_chars")?,
        state_reset_request_ttl_s: req_u64(sections, en, "state_reset_request_ttl_s")?,
        state_reset_request_max_future_s: req_u64(
            sections,
            en,
            "state_reset_request_max_future_s",
        )?,
        install_mode_max_bytes: req_u64(sections, en, "install_mode_max_bytes")?,
        server_list_max_items: req_usize(sections, en, "server_list_max_items")?,
        server_text_max_chars: req_usize(sections, en, "server_text_max_chars")?,
    })
}

pub(crate) fn parse_server_enrolment(
    sections: &SectionMap<'_>,
) -> Result<ServerEnrolmentLimits, LimitsError> {
    let e = SERVER_ENROLMENT_SECTION;
    Ok(ServerEnrolmentLimits {
        default_rate_per_hour: req_u32(sections, e, "default_rate_per_hour")?,
        vdi_pool_rate_per_hour: req_u32(sections, e, "vdi_pool_rate_per_hour")?,
        max_devices_default: req_u32(sections, e, "max_devices_default")?,
        token_ttl_hours: req_u32(sections, e, "token_ttl_hours")?,
        verify_rate_per_min_per_ip: req_u32(sections, e, "verify_rate_per_min_per_ip")?,
        device_request_nonces: req_u32(sections, e, "device_request_nonces")?,
        retire_batch_max: req_usize(sections, e, "retire_batch_max")?,
        stale_after_days_max: req_u32(sections, e, "stale_after_days_max")?,
        retire_after_stale_days_max: req_u32(sections, e, "retire_after_stale_days_max")?,
        silent_sweep_interval_secs: req_u64(sections, e, "silent_sweep_interval_secs")?,
        deployment_id_max_chars: req_usize(sections, e, "deployment_id_max_chars")?,
    })
}

pub(crate) fn validate_enrolment(e: &EndpointEnrolmentLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        (
            "endpoint.enrolment.record_max_bytes",
            e.record_max_bytes,
            1_024,
            1_048_576,
        ),
        (
            "endpoint.enrolment.credential_file_max_bytes",
            e.credential_file_max_bytes,
            1_024,
            1_048_576,
        ),
        (
            "endpoint.enrolment.audit_scan_max_bytes",
            e.audit_scan_max_bytes,
            1_048_576,
            268_435_456,
        ),
        (
            "endpoint.enrolment.verify_timeout_ms",
            e.verify_timeout_ms,
            1_000,
            120_000,
        ),
        (
            "endpoint.enrolment.join_timeout_ms",
            e.join_timeout_ms,
            5_000,
            300_000,
        ),
        (
            "endpoint.enrolment.join_checkin_interval_ms",
            e.join_checkin_interval_ms,
            500,
            30_000,
        ),
        (
            "endpoint.enrolment.join_poll_interval_ms",
            e.join_poll_interval_ms,
            100,
            5_000,
        ),
        (
            "endpoint.enrolment.service_wait_ms",
            e.service_wait_ms,
            1_000,
            600_000,
        ),
        ("endpoint.enrolment.key_min_chars", e.key_min_chars, 8, 256),
        (
            "endpoint.enrolment.key_max_chars",
            e.key_max_chars,
            64,
            4_096,
        ),
        (
            "endpoint.enrolment.state_reset_request_ttl_s",
            e.state_reset_request_ttl_s,
            60,
            604_800,
        ),
        (
            "endpoint.enrolment.state_reset_request_max_future_s",
            e.state_reset_request_max_future_s,
            0,
            3_600,
        ),
        (
            "endpoint.enrolment.install_mode_max_bytes",
            e.install_mode_max_bytes,
            1_024,
            1_048_576,
        ),
        (
            "endpoint.enrolment.server_list_max_items",
            as_u64(e.server_list_max_items),
            1,
            16_384,
        ),
        (
            "endpoint.enrolment.server_text_max_chars",
            as_u64(e.server_text_max_chars),
            16,
            4_096,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: key.to_owned(),
                reason: format!("must be in [{min}, {max}]"),
            });
        }
    }
    if e.key_min_chars > e.key_max_chars {
        return Err(LimitsError::InvalidBound {
            key: "endpoint.enrolment.key_min_chars".to_owned(),
            reason: "must not exceed endpoint.enrolment.key_max_chars".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_server_enrolment(e: &ServerEnrolmentLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        (
            "server.enrolment.verify_rate_per_min_per_ip",
            u64::from(e.verify_rate_per_min_per_ip),
            1,
            60_000,
        ),
        (
            "server.enrolment.max_devices_default",
            u64::from(e.max_devices_default),
            1,
            u64::MAX,
        ),
        (
            "server.enrolment.token_ttl_hours",
            u64::from(e.token_ttl_hours),
            1,
            u64::MAX,
        ),
        (
            "server.enrolment.device_request_nonces",
            u64::from(e.device_request_nonces),
            1,
            u64::MAX,
        ),
        (
            "server.enrolment.deployment_id_max_chars",
            as_u64(e.deployment_id_max_chars),
            16,
            1_024,
        ),
        (
            "server.enrolment.retire_batch_max",
            as_u64(e.retire_batch_max),
            1,
            10_000,
        ),
        (
            "server.enrolment.stale_after_days_max",
            u64::from(e.stale_after_days_max),
            1,
            3_650,
        ),
        (
            "server.enrolment.retire_after_stale_days_max",
            u64::from(e.retire_after_stale_days_max),
            1,
            3_650,
        ),
        (
            "server.enrolment.silent_sweep_interval_secs",
            e.silent_sweep_interval_secs,
            60,
            86_400,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: key.to_owned(),
                reason: format!("must be in [{min}, {max}]"),
            });
        }
    }
    Ok(())
}
