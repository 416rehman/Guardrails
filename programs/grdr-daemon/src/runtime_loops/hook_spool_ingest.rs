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
mod progress;
mod records;
#[cfg(test)]
mod tests;

use std::path::Path;

use grdr_model::InstallProfile;
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::limits::{EmbeddedLimits, embedded_limits};

use self::claim::{PendingBatch, Rejection, Taken};
use self::progress::IngestProgress;
use self::records::SpineMark;
use crate::receipt_audit::{now_wall_checked, persist_checkpoint};
use crate::state::DaemonState;
use crate::types::DaemonData;

const RESUME_SCAN_PAGE_RECORDS: usize = 256;
const RESUME_SCAN_PAGE_BYTES: usize = 1024 * 1024;

/// How much one pass may seal, from `[endpoint.hook]` in `contracts/limits.toml`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IngestBudget {
    pub(crate) cap_bytes: u64,
    pub(crate) per_lock: usize,
    pub(crate) per_pass: usize,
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
        }
    }
}

impl IngestReport {
    pub(crate) fn is_quiet(&self) -> bool {
        *self == Self::default()
    }
}

/// One pass over the offline spool in `state_dir`, with the budget from `contracts/limits.toml`.
pub(crate) fn ingest_hook_offline_spool(
    state: &DaemonState,
    state_dir: &Path,
) -> Result<IngestReport, String> {
    let limits = embedded_limits().map_err(|e| format!("GRDR-DAEM-0002: {e}"))?;
    ingest_with_budget(state, state_dir, IngestBudget::from_limits(&limits))
}

pub(crate) fn ingest_with_budget(
    state: &DaemonState,
    state_dir: &Path,
    budget: IngestBudget,
) -> Result<IngestReport, String> {
    let protected = with_data(state, |data| {
        Ok(data.install_profile == InstallProfile::Protected)
    })?;
    match claim::take_batch(state_dir, protected, budget.cap_bytes)? {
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

    let todo: Vec<_> = parsed
        .valid
        .iter()
        .filter(|(line, _)| *line > open.last_line)
        .collect();
    let (now_sealing, later) = todo.split_at(todo.len().min(budget.per_pass));
    for chunk in now_sealing.chunks(budget.per_lock) {
        let payloads = chunk
            .iter()
            .map(|(line, parsed)| records::decision_record(open.batch, *line, parsed))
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
    let summary = complete
        .then(|| records::summary_record(open.batch, parsed.valid.len(), parsed.malformed))
        .transpose()?;
    open.scan_after = with_data(state, |data| {
        if let Some(summary) = &summary {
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
