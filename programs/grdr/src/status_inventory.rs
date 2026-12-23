// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The inventory lines of `grdr status`: when this machine last looked for agents, skills and tool
//! servers, when it last told the server, and why either step failed.

use jiff::Timestamp;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Failure {
    at_unix_s: i64,
    code: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Deserialize)]
struct ScanSuccess {
    at_unix_s: i64,
    agents: usize,
    mcp_servers: usize,
    artifacts: usize,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Scan {
    NeverRun,
    Succeeded {
        last: ScanSuccess,
    },
    Failed {
        failure: Failure,
        last_success: Option<ScanSuccess>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Checkin {
    NeverTried,
    Delivered {
        at_unix_s: i64,
    },
    Failed {
        failure: Failure,
        last_delivered_unix_s: Option<i64>,
    },
}

#[derive(Debug, Deserialize)]
struct Inventory {
    scan: Scan,
    checkin: Checkin,
    /// Whether the engine has told the daemon where to look; a daemon without one cannot scan.
    #[serde(default = "loaded_by_default")]
    catalogue_loaded: bool,
}

const fn loaded_by_default() -> bool {
    true
}

fn when(unix_s: i64) -> String {
    Timestamp::from_second(unix_s).map_or_else(|_| "unknown".to_owned(), |at| at.to_string())
}

fn when_or_never(unix_s: Option<i64>) -> String {
    unix_s.map_or_else(|| "never".to_owned(), when)
}

fn failure_line(step: &str, failure: &Failure) -> String {
    let detail = if failure.reason.is_empty() {
        String::new()
    } else {
        format!(": {}", failure.reason)
    };
    format!(
        "{step} failed at {} ({}){detail}",
        when(failure.at_unix_s),
        failure.code
    )
}

/// The lines for the `inventory` object of the status reply; none when the daemon sent none.
pub(crate) fn lines(details: &serde_json::Value) -> Vec<String> {
    let Some(inventory) = details
        .get("inventory")
        .and_then(|value| serde_json::from_value::<Inventory>(value.clone()).ok())
    else {
        return Vec::new();
    };
    let (last_scan, counts, scan_failure) = match &inventory.scan {
        Scan::NeverRun => (None, None, None),
        Scan::Succeeded { last } => (Some(last.at_unix_s), Some(last), None),
        Scan::Failed {
            failure,
            last_success,
        } => (
            last_success.as_ref().map(|last| last.at_unix_s),
            last_success.as_ref(),
            Some(failure),
        ),
    };
    let (last_checkin, checkin_failure) = match &inventory.checkin {
        Checkin::NeverTried => (None, None),
        Checkin::Delivered { at_unix_s } => (Some(*at_unix_s), None),
        Checkin::Failed {
            failure,
            last_delivered_unix_s,
        } => (*last_delivered_unix_s, Some(failure)),
    };
    let found = counts.map_or_else(
        || {
            if inventory.catalogue_loaded {
                "not scanned yet".to_owned()
            } else {
                "waiting for the engine to load the agent catalogue".to_owned()
            }
        },
        |last| {
            format!(
                "{} agents, {} MCP servers, {} skills and other artifacts",
                last.agents, last.mcp_servers, last.artifacts
            )
        },
    );
    let mut out = vec![format!(
        "Inventory: {found} | Last scan: {} | Last check-in: {}",
        when_or_never(last_scan),
        when_or_never(last_checkin)
    )];
    out.extend(scan_failure.map(|failure| failure_line("Inventory scan", failure)));
    out.extend(checkin_failure.map(|failure| failure_line("Inventory check-in", failure)));
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_healthy_machine_shows_counts_and_both_times() {
        let lines = lines(&json!({"inventory": {
            "scan": {"state": "succeeded", "last": {"at_unix_s": 1_700_000_000, "agents": 3, "mcp_servers": 2, "artifacts": 5}},
            "checkin": {"state": "delivered", "at_unix_s": 1_700_000_060},
        }}));
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("3 agents, 2 MCP servers, 5 skills and other artifacts"));
        assert!(lines[0].contains("Last scan: 2023-11-14T22:13:20Z"));
        assert!(lines[0].contains("Last check-in: 2023-11-14T22:14:20Z"));
    }

    #[test]
    fn failures_show_their_code_and_reason_and_keep_the_last_good_time() {
        let lines = lines(&json!({"inventory": {
            "scan": {"state": "failed", "failure": {"at_unix_s": 1_700_000_100, "code": "GRDR-DAEM-0024", "reason": "the engine is not running"},
                     "last_success": {"at_unix_s": 1_700_000_000, "agents": 1, "mcp_servers": 0, "artifacts": 0}},
            "checkin": {"state": "failed", "failure": {"at_unix_s": 1_700_000_110, "code": "GRDR-DAEM-0002", "reason": "the uplink is not running yet"},
                        "last_delivered_unix_s": null},
        }}));
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("Last check-in: never"));
        assert!(lines[1].contains("Inventory scan failed") && lines[1].contains("GRDR-DAEM-0024"));
        assert!(lines[2].contains("the uplink is not running yet"));
    }

    #[test]
    fn a_daemon_without_an_engine_says_what_it_waits_for() {
        let lines = lines(&json!({"inventory": {
            "scan": {"state": "never_run"},
            "checkin": {"state": "never_tried"},
            "catalogue_loaded": false,
        }}));
        assert!(lines[0].contains("waiting for the engine to load the agent catalogue"));
    }

    #[test]
    fn a_daemon_that_sends_no_inventory_shows_nothing() {
        assert!(lines(&json!({})).is_empty());
        assert!(lines(&json!({"inventory": {"scan": {"state": "never_run"}, "checkin": {"state": "never_tried"}}})).len() == 1);
    }
}
