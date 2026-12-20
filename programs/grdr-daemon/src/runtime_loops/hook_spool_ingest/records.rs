// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The Spine records one offline batch becomes. A batch opens with `hook_offline_batch` (its
//! digest, size and the shim's drop count), each shim line becomes a `hook_offline_decision`
//! marked as an unverified claim (P3) and keyed by the opening record's sequence and its line,
//! and `hook_offline_ingest` closes it with the counts.

use serde::{Deserialize, Serialize};

use super::claim::{PendingBatch, Rejection};
use crate::p8_scrub::scrub_p8_text;

pub(crate) const OPEN_TYPE: &str = "hook_offline_batch";
pub(crate) const RECORD_TYPE: &str = "hook_offline_decision";
pub(crate) const SUMMARY_TYPE: &str = "hook_offline_ingest";
const MAX_LABEL_CHARS: usize = 64;
const MAX_REASON_CHARS: usize = 256;
const MAX_DIGEST_CHARS: usize = 64;

/// One line the shim wrote while the daemon was unreachable.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OfflineHookLine {
    ts_ms: i64,
    agent: String,
    session_sha: String,
    target_sha: String,
    verdict: String,
    reason: String,
}

/// The shim lines of a batch that are its format, with their 1-based line numbers.
pub(super) struct ParsedBatch {
    pub(super) valid: Vec<(usize, OfflineHookLine)>,
    pub(super) malformed: usize,
}

/// What a closed batch holds: the counts its closing record and coverage-gap Finding report.
pub(super) struct BatchTally {
    pub(super) sealed: usize,
    pub(super) malformed: usize,
    pub(super) dropped_by_shim: u64,
    pub(super) truncated: bool,
    /// First and last decision time of the batch, in milliseconds since the Unix epoch.
    pub(super) window_ms: Option<(i64, i64)>,
}

/// What a Spine record says about an offline batch.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SpineMark {
    Decision { batch: u64, line: usize },
    Closed { batch: u64 },
    Other,
}

#[derive(Serialize)]
struct OpenRecord<'a> {
    record_type: &'static str,
    account: &'a str,
    batch_sha: &'a str,
    bytes: usize,
    truncated: bool,
    dropped_by_shim: u64,
}

#[derive(Serialize)]
struct DecisionRecord<'a> {
    record_type: &'static str,
    claim: &'static str,
    account: &'a str,
    batch: u64,
    line: usize,
    ts_ms: i64,
    agent: String,
    session_sha: &'a str,
    target_sha: &'a str,
    verdict: String,
    reason: String,
}

#[derive(Serialize)]
struct SummaryRecord<'a> {
    record_type: &'static str,
    account: &'a str,
    batch: u64,
    sealed: usize,
    malformed: usize,
    dropped_by_shim: u64,
    truncated: bool,
    window_start_ms: Option<i64>,
    window_end_ms: Option<i64>,
}

#[derive(Serialize)]
struct RejectedRecord<'a> {
    record_type: &'static str,
    account: &'a str,
    rejected: bool,
    reason: &'static str,
}

#[derive(Deserialize)]
struct OpenAccountProbe {
    record_type: String,
    #[serde(default)]
    account: String,
}

#[derive(Deserialize)]
struct MarkProbe {
    record_type: String,
    #[serde(default)]
    batch: Option<u64>,
    #[serde(default)]
    line: Option<usize>,
}

/// Splits a batch into shim lines; a line that is not the shim's format is counted, not kept.
pub(super) fn parse_batch(bytes: &[u8]) -> ParsedBatch {
    let text = String::from_utf8_lossy(bytes);
    let mut valid = Vec::new();
    let mut malformed = 0usize;
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<OfflineHookLine>(line) {
            Ok(parsed) if is_digest(&parsed.session_sha) && is_digest(&parsed.target_sha) => {
                valid.push((index.saturating_add(1), parsed));
            }
            _ => malformed = malformed.saturating_add(1),
        }
    }
    ParsedBatch { valid, malformed }
}

impl ParsedBatch {
    pub(super) fn tally(&self, dropped_by_shim: u64, truncated: bool) -> BatchTally {
        let times = self.valid.iter().map(|(_, line)| line.ts_ms);
        let window_ms = times.clone().min().zip(times.max());
        BatchTally {
            sealed: self.valid.len(),
            malformed: self.malformed,
            dropped_by_shim,
            truncated,
            window_ms,
        }
    }
}

pub(super) fn open_record(
    account: &str,
    batch_sha: &str,
    batch: &PendingBatch,
) -> Result<Vec<u8>, String> {
    encode(&OpenRecord {
        record_type: OPEN_TYPE,
        account,
        batch_sha,
        bytes: batch.bytes.len(),
        truncated: batch.truncated,
        dropped_by_shim: batch.dropped_by_shim,
    })
}

pub(super) fn decision_record(
    account: &str,
    batch: u64,
    line: usize,
    parsed: &OfflineHookLine,
) -> Result<Vec<u8>, String> {
    encode(&DecisionRecord {
        record_type: RECORD_TYPE,
        claim: "unverified",
        account,
        batch,
        line,
        ts_ms: parsed.ts_ms,
        agent: bounded_label(&parsed.agent, MAX_LABEL_CHARS),
        session_sha: &parsed.session_sha,
        target_sha: &parsed.target_sha,
        verdict: bounded_label(&parsed.verdict, MAX_LABEL_CHARS),
        reason: bounded_label(&parsed.reason, MAX_REASON_CHARS),
    })
}

pub(super) fn summary_record(
    account: &str,
    batch: u64,
    tally: &BatchTally,
) -> Result<Vec<u8>, String> {
    encode(&SummaryRecord {
        record_type: SUMMARY_TYPE,
        account,
        batch,
        sealed: tally.sealed,
        malformed: tally.malformed,
        dropped_by_shim: tally.dropped_by_shim,
        truncated: tally.truncated,
        window_start_ms: tally.window_ms.map(|(start, _)| start),
        window_end_ms: tally.window_ms.map(|(_, end)| end),
    })
}

pub(super) fn rejected_record(account: &str, rejection: Rejection) -> Result<Vec<u8>, String> {
    encode(&RejectedRecord {
        record_type: SUMMARY_TYPE,
        account,
        rejected: true,
        reason: rejection.as_str(),
    })
}

pub(super) fn open_account(payload: &[u8]) -> Option<String> {
    let probe: OpenAccountProbe = serde_json::from_slice(payload).ok()?;
    (probe.record_type == OPEN_TYPE).then_some(probe.account)
}

pub(super) fn spine_mark(payload: &[u8]) -> SpineMark {
    let Ok(probe) = serde_json::from_slice::<MarkProbe>(payload) else {
        return SpineMark::Other;
    };
    match (probe.record_type.as_str(), probe.batch, probe.line) {
        (RECORD_TYPE, Some(batch), Some(line)) => SpineMark::Decision { batch, line },
        (SUMMARY_TYPE, Some(batch), _) => SpineMark::Closed { batch },
        _ => SpineMark::Other,
    }
}

fn encode(record: &impl Serialize) -> Result<Vec<u8>, String> {
    serde_json::to_vec(record)
        .map_err(|e| format!("GRDR-DAEM-0002: encode offline hook record: {e}"))
}

fn is_digest(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= MAX_DIGEST_CHARS && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn bounded_label(raw: &str, max_chars: usize) -> String {
    scrub_p8_text(raw)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}
