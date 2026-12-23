// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[kit]`: bounds for the output-only Agent Telemetry Kit runtime (`docs/design/26`, `docs/spec/telemetry-kit/`).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;
use crate::limits_validate::{ensure_le, ensure_positive_u64};

pub(crate) const KIT_SECTION: &str = "kit";
pub(crate) const KIT_KEYS: &[&str] = &[
    "queue_capacity",
    "max_subscribers",
    "discovery_interval_ms",
    "discovery_min_interval_ms",
    "discovery_max_interval_ms",
    "max_config_bytes",
    "max_declaration_bytes",
    "max_declarations",
    "max_inventory_entries",
    "max_sources",
    "min_key_bytes",
    "kit_hook_send_timeout_ms",
    "mcp_dedupe_window_ms",
];

/// Operational bounds enforced by `grdr-kit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KitLimits {
    pub queue_capacity: usize,
    pub max_subscribers: usize,
    pub discovery_interval_ms: u64,
    pub discovery_min_interval_ms: u64,
    pub discovery_max_interval_ms: u64,
    pub max_config_bytes: usize,
    pub max_declaration_bytes: usize,
    pub max_declarations: usize,
    pub max_inventory_entries: usize,
    pub max_sources: usize,
    pub min_key_bytes: usize,
    pub kit_hook_send_timeout_ms: u64,
    pub mcp_dedupe_window_ms: u64,
}

pub(crate) fn parse_kit(sections: &SectionMap<'_>) -> Result<KitLimits, LimitsError> {
    let s = KIT_SECTION;
    Ok(KitLimits {
        queue_capacity: req_usize(sections, s, "queue_capacity")?,
        max_subscribers: req_usize(sections, s, "max_subscribers")?,
        discovery_interval_ms: req_u64(sections, s, "discovery_interval_ms")?,
        discovery_min_interval_ms: req_u64(sections, s, "discovery_min_interval_ms")?,
        discovery_max_interval_ms: req_u64(sections, s, "discovery_max_interval_ms")?,
        max_config_bytes: req_usize(sections, s, "max_config_bytes")?,
        max_declaration_bytes: req_usize(sections, s, "max_declaration_bytes")?,
        max_declarations: req_usize(sections, s, "max_declarations")?,
        max_inventory_entries: req_usize(sections, s, "max_inventory_entries")?,
        max_sources: req_usize(sections, s, "max_sources")?,
        min_key_bytes: req_usize(sections, s, "min_key_bytes")?,
        kit_hook_send_timeout_ms: req_u64(sections, s, "kit_hook_send_timeout_ms")?,
        mcp_dedupe_window_ms: req_u64(sections, s, "mcp_dedupe_window_ms")?,
    })
}

pub(crate) fn validate_kit(kit: &KitLimits) -> Result<(), LimitsError> {
    for (key, val) in [
        (
            "kit.queue_capacity",
            u64::try_from(kit.queue_capacity).unwrap_or(u64::MAX),
        ),
        (
            "kit.max_subscribers",
            u64::try_from(kit.max_subscribers).unwrap_or(u64::MAX),
        ),
        ("kit.discovery_interval_ms", kit.discovery_interval_ms),
        (
            "kit.discovery_min_interval_ms",
            kit.discovery_min_interval_ms,
        ),
        (
            "kit.discovery_max_interval_ms",
            kit.discovery_max_interval_ms,
        ),
        (
            "kit.max_config_bytes",
            u64::try_from(kit.max_config_bytes).unwrap_or(u64::MAX),
        ),
        (
            "kit.max_declaration_bytes",
            u64::try_from(kit.max_declaration_bytes).unwrap_or(u64::MAX),
        ),
        (
            "kit.max_declarations",
            u64::try_from(kit.max_declarations).unwrap_or(u64::MAX),
        ),
        (
            "kit.max_inventory_entries",
            u64::try_from(kit.max_inventory_entries).unwrap_or(u64::MAX),
        ),
        (
            "kit.max_sources",
            u64::try_from(kit.max_sources).unwrap_or(u64::MAX),
        ),
        (
            "kit.min_key_bytes",
            u64::try_from(kit.min_key_bytes).unwrap_or(u64::MAX),
        ),
        ("kit.kit_hook_send_timeout_ms", kit.kit_hook_send_timeout_ms),
        ("kit.mcp_dedupe_window_ms", kit.mcp_dedupe_window_ms),
    ] {
        ensure_positive_u64(key, val)?;
    }
    ensure_le(
        "kit.discovery_min_interval_ms",
        kit.discovery_min_interval_ms,
        kit.discovery_interval_ms,
    )?;
    ensure_le(
        "kit.discovery_interval_ms",
        kit.discovery_interval_ms,
        kit.discovery_max_interval_ms,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{
        EMBEDDED_LIMITS_TOML, LimitsConfig, load_embedded_limits, parse_limits_toml,
        validate_limits,
    };

    #[test]
    fn kit_limits_parse_and_reject_zero_inverted_or_missing() {
        let good = load_embedded_limits().expect("embedded limits parse");
        assert!(good.kit.queue_capacity > 0);
        assert!(good.kit.max_subscribers > 0);
        assert!(good.kit.discovery_min_interval_ms <= good.kit.discovery_interval_ms);

        let missing = EMBEDDED_LIMITS_TOML.replace("min_key_bytes =", "# removed =");
        assert!(parse_limits_toml(&missing).is_err());

        let mut zero_q: LimitsConfig = good.clone();
        zero_q.kit.queue_capacity = 0;
        assert!(validate_limits(&zero_q).is_err());

        let mut inverted: LimitsConfig = good;
        inverted.kit.discovery_min_interval_ms =
            inverted.kit.discovery_interval_ms.saturating_add(1);
        assert!(validate_limits(&inverted).is_err());
    }
}
