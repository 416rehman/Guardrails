// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.discovery]`: how often the daemon scans, and how much it reads and remembers.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const DISCOVERY_SECTION: &str = "endpoint.discovery";
pub(crate) const DISCOVERY_KEYS: &[&str] = &[
    "scan_interval_min_s",
    "scan_interval_default_s",
    "scan_interval_max_s",
    "watch_debounce_s",
    "full_resync_interval_s",
    "max_watched_routes",
    "max_probe_files",
    "max_probe_total_bytes",
    "max_probe_depth",
    "max_declaration_bytes",
    "behavior_window_s",
    "behavior_max_processes",
    "behavior_max_events_per_process",
];

const MAX_INTERVAL_S: u64 = 86_400;
const MAX_DEBOUNCE_S: u64 = 300;
const MAX_RESYNC_S: u64 = 604_800;
const MAX_ROUTES: usize = 4_096;
const MAX_PROBE_FILES: usize = 4_096;
const MAX_PROBE_BYTES: usize = 4_194_304;
const MAX_PROBE_DEPTH: usize = 32;
const MAX_DECLARATION_BYTES: usize = 1_048_576;
const MAX_BEHAVIOR_WINDOW_S: u64 = 86_400;
const MAX_BEHAVIOR_PROCESSES: usize = 16_384;
const MAX_BEHAVIOR_EVENTS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointDiscoveryLimits {
    /// Shortest gap between two scans an operator may configure.
    pub scan_interval_min_s: u64,
    /// Gap between scans when the operator sets none.
    pub scan_interval_default_s: u64,
    /// Longest gap between scans an operator may configure.
    pub scan_interval_max_s: u64,
    /// How long watched paths must stay unchanged before a change starts a scan.
    pub watch_debounce_s: u64,
    /// Longest the endpoint goes without resending its whole inventory; the digest it sends daily.
    pub full_resync_interval_s: u64,
    /// Catalogue paths the daemon looks at in one scan.
    pub max_watched_routes: usize,
    /// Files and directories one scan captures.
    pub max_probe_files: usize,
    /// Bytes of file content one scan captures; the engine request must fit one IPC frame.
    pub max_probe_total_bytes: usize,
    /// Directory levels walked below a catalogue route.
    pub max_probe_depth: usize,
    /// Largest `grdr-agent.toml` declaration read from disk.
    pub max_declaration_bytes: usize,
    /// How far back sensor activity counts towards classifying a program.
    pub behavior_window_s: u64,
    /// Programs whose activity is remembered at once.
    pub behavior_max_processes: usize,
    /// Events remembered per program, per kind.
    pub behavior_max_events_per_process: usize,
}

pub(crate) fn parse_discovery(
    sections: &SectionMap<'_>,
) -> Result<EndpointDiscoveryLimits, LimitsError> {
    let s = DISCOVERY_SECTION;
    Ok(EndpointDiscoveryLimits {
        scan_interval_min_s: req_u64(sections, s, "scan_interval_min_s")?,
        scan_interval_default_s: req_u64(sections, s, "scan_interval_default_s")?,
        scan_interval_max_s: req_u64(sections, s, "scan_interval_max_s")?,
        watch_debounce_s: req_u64(sections, s, "watch_debounce_s")?,
        full_resync_interval_s: req_u64(sections, s, "full_resync_interval_s")?,
        max_watched_routes: req_usize(sections, s, "max_watched_routes")?,
        max_probe_files: req_usize(sections, s, "max_probe_files")?,
        max_probe_total_bytes: req_usize(sections, s, "max_probe_total_bytes")?,
        max_probe_depth: req_usize(sections, s, "max_probe_depth")?,
        max_declaration_bytes: req_usize(sections, s, "max_declaration_bytes")?,
        behavior_window_s: req_u64(sections, s, "behavior_window_s")?,
        behavior_max_processes: req_usize(sections, s, "behavior_max_processes")?,
        behavior_max_events_per_process: req_usize(sections, s, "behavior_max_events_per_process")?,
    })
}

pub(crate) fn validate_discovery(limits: &EndpointDiscoveryLimits) -> Result<(), LimitsError> {
    let bad = |key: &str, reason: &str| LimitsError::InvalidBound {
        key: format!("{DISCOVERY_SECTION}.{key}"),
        reason: reason.to_string(),
    };
    if limits.scan_interval_min_s == 0 || limits.scan_interval_min_s > MAX_INTERVAL_S {
        return Err(bad("scan_interval_min_s", "must be in 1..=86400"));
    }
    if limits.scan_interval_max_s < limits.scan_interval_min_s
        || limits.scan_interval_max_s > MAX_INTERVAL_S
    {
        return Err(bad(
            "scan_interval_max_s",
            "must be in scan_interval_min_s..=86400",
        ));
    }
    if limits.scan_interval_default_s < limits.scan_interval_min_s
        || limits.scan_interval_default_s > limits.scan_interval_max_s
    {
        return Err(bad(
            "scan_interval_default_s",
            "must be in scan_interval_min_s..=scan_interval_max_s",
        ));
    }
    if limits.watch_debounce_s == 0 || limits.watch_debounce_s > MAX_DEBOUNCE_S {
        return Err(bad("watch_debounce_s", "must be in 1..=300"));
    }
    if limits.full_resync_interval_s == 0 || limits.full_resync_interval_s > MAX_RESYNC_S {
        return Err(bad("full_resync_interval_s", "must be in 1..=604800"));
    }
    for (key, value, max) in [
        ("max_watched_routes", limits.max_watched_routes, MAX_ROUTES),
        ("max_probe_files", limits.max_probe_files, MAX_PROBE_FILES),
        (
            "max_probe_total_bytes",
            limits.max_probe_total_bytes,
            MAX_PROBE_BYTES,
        ),
        ("max_probe_depth", limits.max_probe_depth, MAX_PROBE_DEPTH),
        (
            "max_declaration_bytes",
            limits.max_declaration_bytes,
            MAX_DECLARATION_BYTES,
        ),
        (
            "behavior_max_processes",
            limits.behavior_max_processes,
            MAX_BEHAVIOR_PROCESSES,
        ),
        (
            "behavior_max_events_per_process",
            limits.behavior_max_events_per_process,
            MAX_BEHAVIOR_EVENTS,
        ),
    ] {
        if value == 0 || value > max {
            return Err(bad(key, &format!("must be in 1..={max}")));
        }
    }
    if limits.behavior_window_s == 0 || limits.behavior_window_s > MAX_BEHAVIOR_WINDOW_S {
        return Err(bad("behavior_window_s", "must be in 1..=86400"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EndpointDiscoveryLimits {
        EndpointDiscoveryLimits {
            scan_interval_min_s: 15,
            scan_interval_default_s: 300,
            scan_interval_max_s: 21_600,
            watch_debounce_s: 2,
            full_resync_interval_s: 86_400,
            max_watched_routes: 256,
            max_probe_files: 512,
            max_probe_total_bytes: 393_216,
            max_probe_depth: 8,
            max_declaration_bytes: 131_072,
            behavior_window_s: 600,
            behavior_max_processes: 256,
            behavior_max_events_per_process: 512,
        }
    }

    #[test]
    fn the_shipped_values_are_valid() {
        assert!(validate_discovery(&sample()).is_ok());
    }

    #[test]
    fn every_bound_is_enforced() {
        type Mutate = fn(&mut EndpointDiscoveryLimits);
        let cases: [(&str, Mutate); 15] = [
            ("scan_interval_min_s", |l| l.scan_interval_min_s = 0),
            ("scan_interval_max_s", |l| l.scan_interval_max_s = 14),
            ("scan_interval_max_s", |l| l.scan_interval_max_s = 86_401),
            ("scan_interval_default_s", |l| {
                l.scan_interval_default_s = 14
            }),
            ("scan_interval_default_s", |l| {
                l.scan_interval_default_s = 21_601
            }),
            ("watch_debounce_s", |l| l.watch_debounce_s = 0),
            ("watch_debounce_s", |l| l.watch_debounce_s = 301),
            ("full_resync_interval_s", |l| l.full_resync_interval_s = 0),
            ("max_watched_routes", |l| l.max_watched_routes = 0),
            ("max_probe_files", |l| l.max_probe_files = 4_097),
            ("max_probe_total_bytes", |l| {
                l.max_probe_total_bytes = 4_194_305
            }),
            ("max_probe_depth", |l| l.max_probe_depth = 0),
            ("max_declaration_bytes", |l| l.max_declaration_bytes = 0),
            ("behavior_window_s", |l| l.behavior_window_s = 0),
            ("behavior_max_processes", |l| l.behavior_max_processes = 0),
        ];
        for (key, mutate) in cases {
            let mut limits = sample();
            mutate(&mut limits);
            let err = validate_discovery(&limits).unwrap_err().to_string();
            assert!(err.contains(key), "{key} not enforced: {err}");
        }
    }
}
