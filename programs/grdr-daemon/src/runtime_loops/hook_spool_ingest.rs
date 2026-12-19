// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Seals the hook shim's offline spool into the hash-chained audit spool (`docs/design/07`).
//!
//! Under the shim's own lock the spool is renamed to a pending batch, so a shim that runs
//! meanwhile starts a fresh file. Sealing is exactly-once: each record names the batch's opening
//! Spine record and its line, so a pass that resumes after a crash or a failed clean-up skips
//! every line already sealed, and a batch whose closing record exists is only cleared. A pass
//! seals at most `endpoint.hook.offline_ingest_records_per_pass` records and releases the daemon
//! state lock every `offline_ingest_records_per_lock`, so decisions never wait behind a backlog.

mod claim;
mod gap;
#[cfg(test)]
mod gap_tests;
mod owner;
mod progress;
mod protected_buckets;
mod records;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::time::{Duration, Instant};

use grdr_model::InstallProfile;
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::limits::{EmbeddedLimits, embedded_limits};

use self::claim::{PendingBatch, Rejection, Taken};
use self::progress::IngestProgress;
pub(crate) use self::protected_buckets::DropboxScanCursor;
use self::records::SpineMark;
use crate::engine_findings::append_daemon_finding;
use crate::receipt_audit::{now_wall_checked, persist_checkpoint};
use crate::state::DaemonState;
use crate::types::DaemonData;

const RESUME_SCAN_PAGE_RECORDS: usize = 256;
const RESUME_SCAN_PAGE_BYTES: usize = 1024 * 1024;

/// How much one pass may seal and scan, from `[endpoint.hook]` in `contracts/limits.toml`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IngestBudget {
    pub(crate) cap_bytes: u64,
    pub(crate) per_lock: usize,
    pub(crate) per_pass: usize,
    pub(crate) max_buckets_per_pass: usize,
    pub(crate) max_buckets_per_owner: usize,
    pub(crate) max_scan_entries: usize,
    pub(crate) pass_budget_ms: u64,
}

/// What one ingest pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct IngestReport {
    /// Decision records this pass sealed.
    pub(crate) sealed: usize,
    /// Decision records of the batch left for later passes.
    pub(crate) remaining: usize,
    /// Lines of the closed batch that were not the shim's format.
    pub(crate) malformed: usize,
    /// Records the shim dropped to stay under its cap, reported when the batch closes.
    pub(crate) dropped_by_shim: u64,
    /// Set when the pending batch could not be trusted and was quarantined.
    pub(crate) rejected: Option<Rejection>,
}

impl IngestBudget {
    pub(crate) fn from_limits(limits: &EmbeddedLimits) -> Self {
        Self {
            cap_bytes: limits.hook_offline_spool_cap_bytes,
            per_lock: limits.hook_offline_ingest_records_per_lock.max(1),
            per_pass: limits.hook_offline_ingest_records_per_pass.max(1),
            max_buckets_per_pass: limits.hook_offline_ingest_max_buckets_per_pass.max(1),
            max_buckets_per_owner: limits.hook_offline_ingest_max_buckets_per_owner.max(1),
            max_scan_entries: limits.hook_offline_ingest_max_scan_entries.max(1),
            pass_budget_ms: limits.hook_offline_ingest_pass_budget_ms.max(1),
        }
    }
}

impl IngestReport {
    pub(crate) fn is_quiet(&self) -> bool {
        *self == Self::default()
    }
}

/// One full bounded background sweep over offline hook spool buckets in `state_dir`, resuming
/// Protected dropbox directory scans from `cursor` until EOF before wrapping.
pub(crate) fn ingest_hook_offline_sweep_with_cursor(
    state: &DaemonState,
    state_dir: &Path,
    cursor: &mut DropboxScanCursor,
) -> Result<IngestReport, String> {
    let limits = embedded_limits().map_err(|e| format!("GRDR-DAEM-0002: {e}"))?;
    ingest_hook_offline_sweep_with_budget_and_cursor(
        state,
        state_dir,
        IngestBudget::from_limits(&limits),
        cursor,
    )
}

#[cfg(test)]
pub(crate) fn ingest_hook_offline_sweep_with_budget(
    state: &DaemonState,
    state_dir: &Path,
    budget: IngestBudget,
    pass_offset: usize,
) -> Result<IngestReport, String> {
    let mut cursor = DropboxScanCursor::AtStart { cycle: pass_offset };
    ingest_hook_offline_sweep_with_budget_and_cursor(state, state_dir, budget, &mut cursor)
}

pub(crate) fn ingest_hook_offline_sweep_with_budget_and_cursor(
    state: &DaemonState,
    state_dir: &Path,
    budget: IngestBudget,
    cursor: &mut DropboxScanCursor,
) -> Result<IngestReport, String> {
    let protected = with_data(state, |data| {
        Ok(data.install_profile == InstallProfile::Protected)
    })?;
    let started = Instant::now();
    let time_budget = Duration::from_millis(budget.pass_budget_ms);
    let deadline = started.checked_add(time_budget).unwrap_or(started);
    let mut total = IngestReport::default();
    let mut remaining_records = budget.per_pass.max(1);

    if claim::has_pending_batch(state_dir) {
        let step_budget = IngestBudget {
            per_pass: remaining_records,
            ..budget
        };
        let step = process_pending_taken(
            state,
            state_dir,
            protected,
            step_budget,
            claim::read_and_validate_pending(state_dir, protected, budget.cap_bytes)?,
        )?;
        accumulate_report(&mut total, step);
        if total.remaining > 0 {
            return Ok(total);
        }
        remaining_records = remaining_records.saturating_sub(total.sealed);
        if remaining_records == 0 || Instant::now() >= deadline {
            return Ok(total);
        }
    }

    if Instant::now() >= deadline {
        return Ok(total);
    }
    let candidates = claim::plan_candidates(state_dir, protected, budget, cursor, deadline)?;
    for candidate in &candidates {
        if remaining_records == 0 || Instant::now() >= deadline {
            break;
        }
        match claim::claim_from_candidate(candidate, state_dir, protected) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(err) => {
                if !protected {
                    return Err(err);
                }
                tracing::warn!(%err, "skipping protected hook spool bucket during sweep");
                continue;
            }
        }
        let taken = claim::read_and_validate_pending(state_dir, protected, budget.cap_bytes)?;
        let step_budget = IngestBudget {
            per_pass: remaining_records,
            ..budget
        };
        let step = process_pending_taken(state, state_dir, protected, step_budget, taken)?;
        let step_remaining = step.remaining;
        let step_sealed = step.sealed;
        accumulate_report(&mut total, step);
        if step_remaining > 0 {
            total.remaining = step_remaining;
            break;
        }
        remaining_records = remaining_records.saturating_sub(step_sealed);
    }

    Ok(total)
}

/// One pass over a single pending or claimed offline spool batch in `state_dir`.
#[cfg(test)]
pub(crate) fn ingest_hook_offline_spool(
    state: &DaemonState,
    state_dir: &Path,
) -> Result<IngestReport, String> {
    let limits = embedded_limits().map_err(|e| format!("GRDR-DAEM-0002: {e}"))?;
    ingest_with_budget(state, state_dir, IngestBudget::from_limits(&limits))
}

#[cfg(test)]
pub(crate) fn ingest_with_budget(
    state: &DaemonState,
    state_dir: &Path,
    budget: IngestBudget,
) -> Result<IngestReport, String> {
    let protected = with_data(state, |data| {
        Ok(data.install_profile == InstallProfile::Protected)
    })?;
    let taken = claim::take_batch_with_budget(state_dir, protected, budget, 0)?;
    process_pending_taken(state, state_dir, protected, budget, taken)
}

fn process_pending_taken(
    state: &DaemonState,
    state_dir: &Path,
    protected: bool,
    budget: IngestBudget,
    taken: Taken,
) -> Result<IngestReport, String> {
    match taken {
        #[cfg(test)]
        Taken::Nothing => Ok(IngestReport::default()),
        Taken::Rejected(rejection) => {
            let payload = records::rejected_record(rejection)?;
            with_data(state, |data| {
                append_spine(data, &payload, true)?;
                checkpoint(data)
            })?;
            Ok(IngestReport {
                rejected: Some(rejection),
                ..IngestReport::default()
            })
        }
        Taken::Batch(batch) => {
            let report = seal_batch(state, state_dir, protected, &batch, budget)?;
            if report.remaining == 0 {
                claim::clear_batch(state_dir)?;
                progress::clear(state_dir)?;
            }
            Ok(report)
        }
    }
}

fn accumulate_report(total: &mut IngestReport, step: IngestReport) {
    total.sealed = total.sealed.saturating_add(step.sealed);
    total.malformed = total.malformed.saturating_add(step.malformed);
    total.dropped_by_shim = total.dropped_by_shim.saturating_add(step.dropped_by_shim);
    total.remaining = step.remaining;
    if step.rejected.is_some() {
        total.rejected = step.rejected;
    }
}

#[cfg(test)]
pub(crate) fn default_test_budget() -> IngestBudget {
    IngestBudget::from_limits(&embedded_limits().expect("embedded limits must parse"))
}

fn seal_batch(
    state: &DaemonState,
    state_dir: &Path,
    protected: bool,
    batch: &PendingBatch,
    budget: IngestBudget,
) -> Result<IngestReport, String> {
    let batch_sha = grdr_crypto::sha256_hex(&batch.bytes);
    let parsed = records::parse_batch(&batch.bytes);
    let saved = progress::load(state_dir, protected).filter(|p| p.batch_sha == batch_sha);
    let mut open = match saved {
        Some(saved) => scan_resume(state, saved)?,
        None => open_batch(state, state_dir, &batch_sha, batch)?,
    };
    if open.closed {
        return Ok(IngestReport::default());
    }

    let account = batch.account.as_str();
    let todo: Vec<_> = parsed
        .valid
        .iter()
        .filter(|(line, _)| *line > open.last_line)
        .collect();
    let (now_sealing, later) = todo.split_at(todo.len().min(budget.per_pass));
    for chunk in now_sealing.chunks(budget.per_lock) {
        let payloads = chunk
            .iter()
            .map(|(line, parsed)| records::decision_record(account, open.batch, *line, parsed))
            .collect::<Result<Vec<_>, _>>()?;
        with_data(state, |data| {
            let last = payloads.len().saturating_sub(1);
            for (index, payload) in payloads.iter().enumerate() {
                append_spine(data, payload, index == last)?;
            }
            Ok(())
        })?;
    }

    if let Some((line, _)) = now_sealing.last() {
        open.last_line = *line;
    }
    let complete = later.is_empty();
    open.closed = complete;
    let tally = parsed.tally(batch.dropped_by_shim);
    let summary = complete
        .then(|| records::summary_record(account, open.batch, &tally))
        .transpose()?;
    open.scan_after = with_data(state, |data| {
        if let Some(summary) = &summary {
            record_coverage_gap(data, open.batch, account, &tally)?;
            append_spine(data, summary, true)?;
        }
        checkpoint(data)?;
        Ok(data
            .spool
            .head_state(SpoolLane::Spine)
            .map_or(open.scan_after, |(head, _, _)| head))
    })?;
    progress::save(state_dir, &open)?;
    Ok(IngestReport {
        sealed: now_sealing.len(),
        remaining: later.len(),
        malformed: if complete { parsed.malformed } else { 0 },
        dropped_by_shim: if complete { batch.dropped_by_shim } else { 0 },
        rejected: None,
    })
}

/// Seals the opening record and saves progress before any decision record names the batch.
fn open_batch(
    state: &DaemonState,
    state_dir: &Path,
    batch_sha: &str,
    batch: &PendingBatch,
) -> Result<IngestProgress, String> {
    let payload = records::open_record(batch_sha, batch)?;
    let seq = with_data(state, |data| append_spine(data, &payload, true))?;
    let open = IngestProgress {
        batch_sha: batch_sha.to_owned(),
        batch: seq,
        scan_after: seq,
        last_line: 0,
        closed: false,
    };
    progress::save(state_dir, &open)?;
    Ok(open)
}

/// Brings saved progress up to the Spine head, a page per lock hold, so records sealed after the
/// progress was last saved are never sealed again.
fn scan_resume(state: &DaemonState, mut open: IngestProgress) -> Result<IngestProgress, String> {
    loop {
        let page = with_data(state, |data| {
            data.spool
                .read_lane_records_paginated(
                    SpoolLane::Spine,
                    open.scan_after,
                    RESUME_SCAN_PAGE_RECORDS,
                    RESUME_SCAN_PAGE_BYTES,
                )
                .map_err(|e| format!("GRDR-DAEM-0002: read audit spool: {e}"))
        })?;
        let Some(last) = page.last() else {
            return Ok(open);
        };
        open.scan_after = last.seq;
        for record in &page {
            match records::spine_mark(&record.payload) {
                SpineMark::Decision { batch, line } if batch == open.batch => {
                    open.last_line = open.last_line.max(line);
                }
                SpineMark::Closed { batch } if batch == open.batch => open.closed = true,
                SpineMark::Decision { .. } | SpineMark::Closed { .. } | SpineMark::Other => {}
            }
        }
    }
}

fn with_data<T>(
    state: &DaemonState,
    f: impl FnOnce(&mut DaemonData) -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "GRDR-DAEM-0002: daemon state lock poisoned".to_owned())?;
    f(&mut guard)
}

/// Written before the closing record, so a crash between the two repeats the same Finding on the
/// resumed pass and never leaves a closed batch without one.
fn record_coverage_gap(
    data: &DaemonData,
    batch: u64,
    account: &str,
    tally: &records::BatchTally,
) -> Result<(), String> {
    let finding = gap::coverage_finding(
        batch,
        account,
        tally,
        &data.device_id,
        &data.hostname,
        now_wall_checked()?,
    );
    append_daemon_finding(&data.state_dir, data.dir_trust, &finding)
        .map_err(|e| format!("GRDR-DAEM-0002: record offline hook coverage gap: {e}"))
}

fn append_spine(data: &mut DaemonData, payload: &[u8], fsync: bool) -> Result<u64, String> {
    data.spool
        .append(SpoolLane::Spine, payload, fsync)
        .map(|outcome| outcome.seq)
        .map_err(|e| format!("GRDR-DAEM-0002: seal offline hook record: {e}"))
}

fn checkpoint(data: &mut DaemonData) -> Result<(), String> {
    let now = now_wall_checked()?;
    let recorder_seq = data.last_recorder_head_seq;
    persist_checkpoint(data, now, recorder_seq)
}
