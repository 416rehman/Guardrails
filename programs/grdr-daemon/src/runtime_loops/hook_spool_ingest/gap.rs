// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The coverage-gap Finding a closed offline batch becomes. The shim decided from its offline
//! rules while the daemon was unreachable, so those decisions are unverified claims: the Finding
//! tells an administrator how many were sealed and how much was lost, through the same sink the
//! sensor coverage gaps use.

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};
use jiff::Timestamp;

use super::records::BatchTally;

const TITLE: &str = "hook-offline";
const TARGET: &str = "grdr-hook";

/// The Finding for one closed batch. Its id names the batch's opening Spine record, so a pass that
/// writes it again after a crash repeats the same Finding instead of a second one.
pub(super) fn coverage_finding(
    batch: u64,
    account: &str,
    tally: &BatchTally,
    device_id: &str,
    device_name: &str,
    detected_at: Timestamp,
) -> Finding {
    let lost = tally.malformed > 0 || tally.dropped_by_shim > 0;
    let window = tally
        .window_ms
        .map(|(start, end)| format!(" window_start_ms={start} window_end_ms={end}"))
        .unwrap_or_default();
    Finding {
        id: format!("find-hook-offline-{device_id}-{batch}"),
        session_id: String::new(),
        device_id: device_id.to_owned(),
        device_name: device_name.to_owned(),
        agent_name: String::new(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: if lost {
            FindingSeverity::High
        } else {
            FindingSeverity::Medium
        },
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: TITLE.to_owned(),
        summary: format!(
            "sealed={} malformed={} dropped_by_shim={}{window} account={account}",
            tally.sealed, tally.malformed, tally.dropped_by_shim
        ),
        target: TARGET.to_owned(),
        detected_at,
    }
}
