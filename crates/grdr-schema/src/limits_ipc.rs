// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.ipc]` limits: frame size, helper timeouts, queue bounds, and bundle resend backoff.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;
use crate::limits_validate::{bound_err, ensure_le, ensure_positive_u64};

pub(crate) const IPC_SECTION: &str = "endpoint.ipc";
pub(crate) const IPC_KEYS: &[&str] = &[
    "max_frame_bytes",
    "connect_timeout_ms",
    "read_timeout_ms",
    "child_startup_timeout_ms",
    "command_hold_max_ms",
    "child_queue_max",
    "child_required_queue_max",
    "child_hang_factor",
    "child_credit_skip_max",
    "decide_field_max_bytes",
    "bundle_resend_initial_backoff_ms",
    "bundle_resend_max_backoff_ms",
    "bundle_resend_max_attempts",
    "proxy_restart_exit_backoff_s",
    "proxy_restart_spawn_backoff_s",
    "scm_min_wait_ms",
    "scm_max_wait_ms",
    "scm_poll_interval_ms",
    "scm_shutdown_poll_ms",
    "scm_max_start_args",
    "scm_max_arg_utf16",
];
pub(crate) const IPC_ALLOWED_SECTION: (&str, &[&str]) = (IPC_SECTION, IPC_KEYS);

const MIN_FRAME_BYTES: usize = 1024;
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointIpcLimits {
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
    pub scm_min_wait_ms: u64,
    pub scm_max_wait_ms: u64,
    pub scm_poll_interval_ms: u64,
    pub scm_shutdown_poll_ms: u64,
    pub scm_max_start_args: usize,
    pub scm_max_arg_utf16: usize,
}

pub(crate) fn parse_ipc(sections: &SectionMap<'_>) -> Result<EndpointIpcLimits, LimitsError> {
    Ok(EndpointIpcLimits {
        max_frame_bytes: req_usize(sections, IPC_SECTION, "max_frame_bytes")?,
        connect_timeout_ms: req_u64(sections, IPC_SECTION, "connect_timeout_ms")?,
        read_timeout_ms: req_u64(sections, IPC_SECTION, "read_timeout_ms")?,
        child_startup_timeout_ms: req_u64(sections, IPC_SECTION, "child_startup_timeout_ms")?,
        command_hold_max_ms: req_u64(sections, IPC_SECTION, "command_hold_max_ms")?,
        child_queue_max: req_u32(sections, IPC_SECTION, "child_queue_max")?,
        child_required_queue_max: req_u32(sections, IPC_SECTION, "child_required_queue_max")?,
        child_hang_factor: req_u32(sections, IPC_SECTION, "child_hang_factor")?,
        child_credit_skip_max: req_u32(sections, IPC_SECTION, "child_credit_skip_max")?,
        decide_field_max_bytes: req_usize(sections, IPC_SECTION, "decide_field_max_bytes")?,
        bundle_resend_initial_backoff_ms: req_u64(
            sections,
            IPC_SECTION,
            "bundle_resend_initial_backoff_ms",
        )?,
        bundle_resend_max_backoff_ms: req_u64(
            sections,
            IPC_SECTION,
            "bundle_resend_max_backoff_ms",
        )?,
        bundle_resend_max_attempts: req_u32(sections, IPC_SECTION, "bundle_resend_max_attempts")?,
        proxy_restart_exit_backoff_s: req_u64(
            sections,
            IPC_SECTION,
            "proxy_restart_exit_backoff_s",
        )?,
        proxy_restart_spawn_backoff_s: req_u64(
            sections,
            IPC_SECTION,
            "proxy_restart_spawn_backoff_s",
        )?,
        scm_min_wait_ms: req_u64(sections, IPC_SECTION, "scm_min_wait_ms")?,
        scm_max_wait_ms: req_u64(sections, IPC_SECTION, "scm_max_wait_ms")?,
        scm_poll_interval_ms: req_u64(sections, IPC_SECTION, "scm_poll_interval_ms")?,
        scm_shutdown_poll_ms: req_u64(sections, IPC_SECTION, "scm_shutdown_poll_ms")?,
        scm_max_start_args: req_usize(sections, IPC_SECTION, "scm_max_start_args")?,
        scm_max_arg_utf16: req_usize(sections, IPC_SECTION, "scm_max_arg_utf16")?,
    })
}

pub(crate) fn validate_ipc(ipc: &EndpointIpcLimits) -> Result<(), LimitsError> {
    if ipc.max_frame_bytes < MIN_FRAME_BYTES || ipc.max_frame_bytes > MAX_FRAME_BYTES {
        return Err(bound_err(
            "endpoint.ipc.max_frame_bytes",
            "must be in [1024, 67108864]",
        ));
    }
    if ipc.decide_field_max_bytes == 0
        || ipc.decide_field_max_bytes > ipc.max_frame_bytes.saturating_div(4)
    {
        return Err(bound_err(
            "endpoint.ipc.decide_field_max_bytes",
            "must be in [1, max_frame_bytes / 4] so a whole decision request fits one frame",
        ));
    }
    for (k, v) in [
        ("endpoint.ipc.connect_timeout_ms", ipc.connect_timeout_ms),
        ("endpoint.ipc.read_timeout_ms", ipc.read_timeout_ms),
        (
            "endpoint.ipc.child_startup_timeout_ms",
            ipc.child_startup_timeout_ms,
        ),
        ("endpoint.ipc.command_hold_max_ms", ipc.command_hold_max_ms),
        (
            "endpoint.ipc.child_queue_max",
            u64::from(ipc.child_queue_max),
        ),
        (
            "endpoint.ipc.child_required_queue_max",
            u64::from(ipc.child_required_queue_max),
        ),
        (
            "endpoint.ipc.child_credit_skip_max",
            u64::from(ipc.child_credit_skip_max),
        ),
        (
            "endpoint.ipc.bundle_resend_initial_backoff_ms",
            ipc.bundle_resend_initial_backoff_ms,
        ),
        (
            "endpoint.ipc.bundle_resend_max_backoff_ms",
            ipc.bundle_resend_max_backoff_ms,
        ),
        (
            "endpoint.ipc.bundle_resend_max_attempts",
            u64::from(ipc.bundle_resend_max_attempts),
        ),
        (
            "endpoint.ipc.proxy_restart_exit_backoff_s",
            ipc.proxy_restart_exit_backoff_s,
        ),
        (
            "endpoint.ipc.proxy_restart_spawn_backoff_s",
            ipc.proxy_restart_spawn_backoff_s,
        ),
        ("endpoint.ipc.scm_min_wait_ms", ipc.scm_min_wait_ms),
        ("endpoint.ipc.scm_max_wait_ms", ipc.scm_max_wait_ms),
        (
            "endpoint.ipc.scm_poll_interval_ms",
            ipc.scm_poll_interval_ms,
        ),
        (
            "endpoint.ipc.scm_shutdown_poll_ms",
            ipc.scm_shutdown_poll_ms,
        ),
        (
            "endpoint.ipc.scm_max_start_args",
            u64::try_from(ipc.scm_max_start_args).unwrap_or(u64::MAX),
        ),
        (
            "endpoint.ipc.scm_max_arg_utf16",
            u64::try_from(ipc.scm_max_arg_utf16).unwrap_or(u64::MAX),
        ),
    ] {
        ensure_positive_u64(k, v)?;
    }
    ensure_le(
        "endpoint.ipc.scm_min_wait_ms",
        ipc.scm_min_wait_ms,
        ipc.scm_max_wait_ms,
    )?;
    ensure_le(
        "endpoint.ipc.scm_poll_interval_ms",
        ipc.scm_poll_interval_ms,
        ipc.scm_max_wait_ms,
    )?;
    ensure_le(
        "endpoint.ipc.scm_shutdown_poll_ms",
        ipc.scm_shutdown_poll_ms,
        ipc.scm_max_wait_ms,
    )?;
    ensure_le(
        "endpoint.ipc.child_startup_timeout_ms",
        ipc.child_startup_timeout_ms,
        ipc.scm_max_wait_ms,
    )?;
    ensure_le(
        "endpoint.ipc.read_timeout_ms",
        ipc.read_timeout_ms,
        ipc.child_startup_timeout_ms,
    )?;
    ensure_le(
        "endpoint.ipc.bundle_resend_initial_backoff_ms",
        ipc.bundle_resend_initial_backoff_ms,
        ipc.bundle_resend_max_backoff_ms,
    )?;
    if ipc.child_hang_factor < 2 {
        return Err(bound_err(
            "endpoint.ipc.child_hang_factor",
            "must be >= 2 so one write and one read fit before a request counts as hung",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_limits_reject_zero_and_inverted_resend_backoff() {
        let good = EndpointIpcLimits {
            max_frame_bytes: 1_048_576,
            connect_timeout_ms: 500,
            read_timeout_ms: 1_500,
            child_startup_timeout_ms: 15_000,
            command_hold_max_ms: 1_000,
            child_queue_max: 64,
            child_required_queue_max: 64,
            child_hang_factor: 3,
            child_credit_skip_max: 16,
            decide_field_max_bytes: 262_144,
            bundle_resend_initial_backoff_ms: 1_000,
            bundle_resend_max_backoff_ms: 30_000,
            bundle_resend_max_attempts: 6,
            proxy_restart_exit_backoff_s: 2,
            proxy_restart_spawn_backoff_s: 5,
            scm_min_wait_ms: 100,
            scm_max_wait_ms: 60_000,
            scm_poll_interval_ms: 25,
            scm_shutdown_poll_ms: 100,
            scm_max_start_args: 64,
            scm_max_arg_utf16: 32_768,
        };
        assert!(validate_ipc(&good).is_ok());
        for bad in [
            EndpointIpcLimits {
                decide_field_max_bytes: 0,
                ..good.clone()
            },
            EndpointIpcLimits {
                decide_field_max_bytes: good.max_frame_bytes.saturating_div(4).saturating_add(1),
                ..good.clone()
            },
            EndpointIpcLimits {
                bundle_resend_initial_backoff_ms: 0,
                ..good.clone()
            },
            EndpointIpcLimits {
                bundle_resend_max_backoff_ms: 0,
                ..good.clone()
            },
            EndpointIpcLimits {
                bundle_resend_initial_backoff_ms: 30_001,
                ..good.clone()
            },
            EndpointIpcLimits {
                bundle_resend_max_attempts: 0,
                ..good.clone()
            },
            EndpointIpcLimits {
                proxy_restart_exit_backoff_s: 0,
                ..good.clone()
            },
            EndpointIpcLimits {
                proxy_restart_spawn_backoff_s: 0,
                ..good.clone()
            },
            EndpointIpcLimits {
                child_startup_timeout_ms: 1_499,
                ..good.clone()
            },
            EndpointIpcLimits {
                child_hang_factor: 1,
                ..good
            },
        ] {
            assert!(validate_ipc(&bad).is_err(), "{bad:?}");
        }
    }
}
