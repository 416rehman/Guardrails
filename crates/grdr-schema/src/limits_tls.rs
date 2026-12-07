// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.tls]` limits: typed loading and bound validation (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const TLS_SECTION: &str = "server.tls";
pub(crate) const TLS_KEYS: &[&str] = &[
    "max_pem_bytes",
    "reload_interval_ms",
    "handshake_timeout_ms",
    "max_pending_handshakes",
    "max_pending_handshakes_per_ip",
    "rotation_min_ack_percent",
    "rotation_check_interval_ms",
    "rotation_report_refresh_ms",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTlsLimits {
    pub max_pem_bytes: u64,
    pub reload_interval_ms: u64,
    pub handshake_timeout_ms: u64,
    pub max_pending_handshakes: usize,
    pub max_pending_handshakes_per_ip: usize,
    pub rotation_min_ack_percent: u64,
    pub rotation_check_interval_ms: u64,
    pub rotation_report_refresh_ms: u64,
}

pub(crate) fn parse_tls(sections: &SectionMap<'_>) -> Result<ServerTlsLimits, LimitsError> {
    Ok(ServerTlsLimits {
        max_pem_bytes: req_u64(sections, TLS_SECTION, "max_pem_bytes")?,
        reload_interval_ms: req_u64(sections, TLS_SECTION, "reload_interval_ms")?,
        handshake_timeout_ms: req_u64(sections, TLS_SECTION, "handshake_timeout_ms")?,
        max_pending_handshakes: req_usize(sections, TLS_SECTION, "max_pending_handshakes")?,
        max_pending_handshakes_per_ip: req_usize(
            sections,
            TLS_SECTION,
            "max_pending_handshakes_per_ip",
        )?,
        rotation_min_ack_percent: req_u64(sections, TLS_SECTION, "rotation_min_ack_percent")?,
        rotation_check_interval_ms: req_u64(sections, TLS_SECTION, "rotation_check_interval_ms")?,
        rotation_report_refresh_ms: req_u64(sections, TLS_SECTION, "rotation_report_refresh_ms")?,
    })
}

pub(crate) fn validate_tls(tls: &ServerTlsLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        ("max_pem_bytes", tls.max_pem_bytes, 4_096, 16_777_216),
        ("reload_interval_ms", tls.reload_interval_ms, 250, 3_600_000),
        (
            "handshake_timeout_ms",
            tls.handshake_timeout_ms,
            1_000,
            120_000,
        ),
        (
            "max_pending_handshakes",
            as_u64(tls.max_pending_handshakes),
            4,
            65_536,
        ),
        (
            "max_pending_handshakes_per_ip",
            as_u64(tls.max_pending_handshakes_per_ip),
            1,
            as_u64(tls.max_pending_handshakes),
        ),
        (
            "rotation_min_ack_percent",
            tls.rotation_min_ack_percent,
            1,
            100,
        ),
        (
            "rotation_check_interval_ms",
            tls.rotation_check_interval_ms,
            250,
            3_600_000,
        ),
        (
            "rotation_report_refresh_ms",
            tls.rotation_report_refresh_ms,
            60_000,
            86_400_000,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: format!("{TLS_SECTION}.{key}"),
                reason: format!("must be in {min}..={max}"),
            });
        }
    }
    Ok(())
}
