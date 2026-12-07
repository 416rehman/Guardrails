// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::sync::OnceLock;

use grdr_sensor_windows::{WindowsBrandConfig, windows_sensor_limits};

use crate::registry::read_string;
use crate::scan::StreamBudget;

const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";
const GLOBAL_MAP_PREFIX: &str = r"Global\";
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AmsiConfig {
    pub product_name: String,
    pub display_name: String,
    pub pipe_name: String,
    pub lineage_map_name: String,
    pub daemon_service: String,
    pub client_timeout_ms: u32,
    pub fault_trip_count: usize,
    pub fault_window_100ns: u64,
    pub stream: StreamBudget,
    pub lineage_slots: usize,
}

static CONFIG: OnceLock<Option<AmsiConfig>> = OnceLock::new();

impl AmsiConfig {
    /// Manifest names with HKLM overrides. Environment variables are never consulted: the
    /// provider loads into processes whose environment the user controls.
    pub(crate) fn current() -> Option<&'static AmsiConfig> {
        CONFIG.get_or_init(Self::load).as_ref()
    }

    pub(crate) fn state_subkey(&self) -> String {
        format!(r"SOFTWARE\{}\Amsi", self.product_name)
    }

    fn load() -> Option<AmsiConfig> {
        let brand = WindowsBrandConfig::from_manifest_defaults().ok()?;
        let limits = windows_sensor_limits().ok()?;
        let config_subkey = format!(r"SOFTWARE\{}\Config", brand.product_name);
        let pipe_name = read_string(&config_subkey, "AmsiPipeName")
            .filter(|name| is_valid_pipe_name(name))
            .unwrap_or(brand.amsi_pipe_name);
        let lineage_map_name = read_string(&config_subkey, "AmsiLineageMapName")
            .filter(|name| is_valid_global_map_name(name))
            .unwrap_or(brand.amsi_lineage_map_name);
        Some(AmsiConfig {
            display_name: read_string(&config_subkey, "AmsiDisplayName")
                .unwrap_or(brand.amsi_display_name),
            product_name: brand.product_name,
            pipe_name,
            lineage_map_name,
            daemon_service: brand.daemon_service_name,
            client_timeout_ms: limits.amsi_client_timeout_ms,
            fault_trip_count: usize::try_from(limits.amsi_fault_trip_count).ok()?,
            fault_window_100ns: limits
                .amsi_fault_window_s
                .checked_mul(FILETIME_TICKS_PER_SECOND)?,
            stream: StreamBudget {
                max_stream_bytes: limits.amsi_max_stream_bytes,
                overlap_bytes: limits.amsi_stream_overlap_bytes,
            },
            lineage_slots: limits.amsi_lineage_max_processes,
        })
    }
}

pub(crate) fn is_valid_pipe_name(name: &str) -> bool {
    name.strip_prefix(WINDOWS_PIPE_PREFIX)
        .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains("..") && !leaf.contains('\\'))
}

pub(crate) fn is_valid_global_map_name(name: &str) -> bool {
    name.strip_prefix(GLOBAL_MAP_PREFIX)
        .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains("..") && !leaf.contains('\\'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_names_must_stay_in_the_expected_namespaces() {
        assert!(is_valid_pipe_name(r"\\.\pipe\grdr-amsi-eval"));
        assert!(!is_valid_pipe_name(r"\\.\pipe\..\evil"));
        assert!(!is_valid_pipe_name(r"\\.\pipe\a\b"));
        assert!(!is_valid_pipe_name(r"\\host\pipe\x"));
        assert!(is_valid_global_map_name(r"Global\GrdrAmsiLineageBitmapV1"));
        assert!(!is_valid_global_map_name(r"Local\x"));
        assert!(!is_valid_global_map_name(r"Global\a\b"));
    }

    #[test]
    fn manifest_config_loads_with_budgets_from_limits() {
        let cfg = AmsiConfig::current().expect("config");
        assert!(cfg.pipe_name.starts_with(WINDOWS_PIPE_PREFIX));
        assert!(cfg.fault_trip_count > 0);
        assert!(cfg.client_timeout_ms > 0);
    }
}
