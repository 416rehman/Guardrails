// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.latency_ms]` limits: hook ceilings, fast-path budgets, and proxy latency targets.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32};
use crate::limits_types::LimitsError;
use crate::limits_validate::{bound_err, ensure_le, ensure_positive_u64};

pub(crate) const LATENCY_SECTION: &str = "endpoint.latency_ms";
pub(crate) const LATENCY_KEYS: &[&str] = &[
    "hook_linux_p50",
    "hook_linux_p99",
    "hook_macos_p50",
    "hook_macos_p99",
    "hook_windows_p50",
    "hook_windows_p99",
    "shim_hang_max",
    "watchdog_margin",
    "policy_1000_p99",
    "hook_lookup_us",
    "fastpath_cached_us",
    "fastpath_uncached_us",
    "proxy_added_p99",
    "proxy_first_byte_p99",
];
pub(crate) const LATENCY_ALLOWED_SECTION: (&str, &[&str]) = (LATENCY_SECTION, LATENCY_KEYS);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointLatencyMs {
    pub hook_linux_p50: u32,
    pub hook_linux_p99: u32,
    pub hook_macos_p50: u32,
    pub hook_macos_p99: u32,
    pub hook_windows_p50: u32,
    pub hook_windows_p99: u32,
    pub shim_hang_max: u32,
    pub watchdog_margin: u32,
    pub policy_1000_p99: u32,
    pub hook_lookup_us: u32,
    pub fastpath_cached_us: u32,
    pub fastpath_uncached_us: u32,
    pub proxy_added_p99: u32,
    pub proxy_first_byte_p99: u32,
}

pub(crate) fn parse_latency_ms(
    sections: &SectionMap<'_>,
) -> Result<EndpointLatencyMs, LimitsError> {
    Ok(EndpointLatencyMs {
        hook_linux_p50: req_u32(sections, LATENCY_SECTION, "hook_linux_p50")?,
        hook_linux_p99: req_u32(sections, LATENCY_SECTION, "hook_linux_p99")?,
        hook_macos_p50: req_u32(sections, LATENCY_SECTION, "hook_macos_p50")?,
        hook_macos_p99: req_u32(sections, LATENCY_SECTION, "hook_macos_p99")?,
        hook_windows_p50: req_u32(sections, LATENCY_SECTION, "hook_windows_p50")?,
        hook_windows_p99: req_u32(sections, LATENCY_SECTION, "hook_windows_p99")?,
        shim_hang_max: req_u32(sections, LATENCY_SECTION, "shim_hang_max")?,
        watchdog_margin: req_u32(sections, LATENCY_SECTION, "watchdog_margin")?,
        policy_1000_p99: req_u32(sections, LATENCY_SECTION, "policy_1000_p99")?,
        hook_lookup_us: req_u32(sections, LATENCY_SECTION, "hook_lookup_us")?,
        fastpath_cached_us: req_u32(sections, LATENCY_SECTION, "fastpath_cached_us")?,
        fastpath_uncached_us: req_u32(sections, LATENCY_SECTION, "fastpath_uncached_us")?,
        proxy_added_p99: req_u32(sections, LATENCY_SECTION, "proxy_added_p99")?,
        proxy_first_byte_p99: req_u32(sections, LATENCY_SECTION, "proxy_first_byte_p99")?,
    })
}

pub(crate) fn validate_latency_ms(latency: &EndpointLatencyMs) -> Result<(), LimitsError> {
    for (k, v) in [
        ("endpoint.latency_ms.shim_hang_max", latency.shim_hang_max),
        (
            "endpoint.latency_ms.policy_1000_p99",
            latency.policy_1000_p99,
        ),
        ("endpoint.latency_ms.hook_lookup_us", latency.hook_lookup_us),
        (
            "endpoint.latency_ms.proxy_added_p99",
            latency.proxy_added_p99,
        ),
        (
            "endpoint.latency_ms.proxy_first_byte_p99",
            latency.proxy_first_byte_p99,
        ),
    ] {
        ensure_positive_u64(k, u64::from(v))?;
    }
    let margin = latency.watchdog_margin;
    if margin == 0 || margin >= latency.shim_hang_max.saturating_sub(margin) {
        return Err(bound_err(
            "endpoint.latency_ms.watchdog_margin",
            "must be positive and leave time for providers after reserving both margins",
        ));
    }
    for (k, low, high) in [
        (
            "endpoint.latency_ms.hook_linux_p50",
            latency.hook_linux_p50,
            latency.hook_linux_p99,
        ),
        (
            "endpoint.latency_ms.hook_macos_p50",
            latency.hook_macos_p50,
            latency.hook_macos_p99,
        ),
        (
            "endpoint.latency_ms.hook_windows_p50",
            latency.hook_windows_p50,
            latency.hook_windows_p99,
        ),
        (
            "endpoint.latency_ms.hook_lookup_us",
            latency.hook_lookup_us,
            latency.fastpath_cached_us,
        ),
        (
            "endpoint.latency_ms.fastpath_cached_us",
            latency.fastpath_cached_us,
            latency.fastpath_uncached_us,
        ),
    ] {
        ensure_le(k, u64::from(low), u64::from(high))?;
    }
    Ok(())
}
