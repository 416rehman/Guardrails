// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The coverage-gap Finding a closed offline batch becomes. The shim decided from its offline
//! rules while the daemon was unreachable, so those decisions are unverified claims: the Finding
//! tells an administrator how many were sealed and how much was lost, through the same sink the
//! sensor coverage gaps use.

use crate::dir_guard::DirTrust;
use crate::engine_findings::append_daemon_finding;
use crate::receipt_audit::now_wall_checked;
use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};
use jiff::Timestamp;
use std::path::Path;

use super::records::BatchTally;

const TITLE: &str = "hook-offline";
const TARGET: &str = "grdr-hook";
const BATCH_SHA_ID_PREFIX_LEN: usize = 12;

/// The Finding for one closed batch. Its id names the opening Spine record and a short digest
/// prefix so a resumed pass repeats the same Finding instead of a second one.
pub(super) fn coverage_finding(
    batch: u64,
    batch_sha: &str,
    account: &str,
    tally: &BatchTally,
    device_id: &str,
    device_name: &str,
    detected_at: Timestamp,
) -> Finding {
    let lost = tally.malformed > 0 || tally.dropped_by_shim > 0 || tally.truncated;
    let sha_prefix = batch_sha
        .get(..BATCH_SHA_ID_PREFIX_LEN)
        .unwrap_or(batch_sha);
    let window = tally
        .window_ms
        .map(|(start, end)| format!(" window_start_ms={start} window_end_ms={end}"))
        .unwrap_or_default();
    let account_part = if account.is_empty() {
        String::new()
    } else {
        format!(" account={account}")
    };
    Finding {
        organisation: None,
        id: format!("find-hook-offline-{device_id}-{batch}-{sha_prefix}"),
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
            "sealed={} malformed={} dropped_by_shim={} truncated={}{window}{account_part}",
            tally.sealed, tally.malformed, tally.dropped_by_shim, tally.truncated
        ),
        target: TARGET.to_owned(),
        detected_at,
    }
}

/// Written and fsynced before the closing record, outside the state lock, so a crash between the
/// two repeats the same Finding on the resumed pass and never leaves a closed batch without one.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_coverage_gap(
    state_dir: &Path,
    dir_trust: DirTrust,
    device_id: &str,
    hostname: &str,
    batch: u64,
    batch_sha: &str,
    account: &str,
    tally: &BatchTally,
) -> Result<(), String> {
    let finding = coverage_finding(
        batch,
        batch_sha,
        account,
        tally,
        device_id,
        hostname,
        now_wall_checked()?,
    );
    append_daemon_finding(state_dir, dir_trust, &finding)
        .map_err(|e| format!("GRDR-DAEM-0002: record offline hook coverage gap: {e}"))
}
