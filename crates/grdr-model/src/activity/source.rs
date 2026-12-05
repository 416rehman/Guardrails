// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_proto::common::{CoverageGap, DecisionReceipt as PbReceipt, RollupGrain, SessionSummary};
use grdr_schema::limits::ActivityLimits;

use super::error::ActivityError;
use super::lens::TimeWindow;
use super::row::ActivityRow;

/// A read a source may be unable to answer well; the engine then returns `unavailable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// Comparisons and BubbleUp across the fleet.
    Compare,
    /// Patterns over target templates (needs raw targets at ingest).
    Patterns,
}

/// What a scan reads: the window, an optional device or session, and the sampling rate
/// (1 reads everything; N keeps one Allow event in N and every event of the exact stratum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    pub window: TimeWindow,
    pub device_id: Option<String>,
    pub session_id: Option<String>,
    pub sample_rate: u32,
}

/// One roll-up row: a bucket, its key values by field and its event count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollupRow {
    pub bucket_start_ms: i64,
    pub keys: BTreeMap<String, String>,
    pub events: u64,
}

/// One event with its signed receipt, as `GetEvent` returns it.
#[derive(Debug, Clone, PartialEq)]
pub struct EventDetail {
    pub row: ActivityRow,
    pub receipt: Option<PbReceipt>,
}

/// Where Activity rows come from: the server's store or the daemon's local recorder.
pub trait ActivitySource {
    /// Rows in range, oldest first by `(time, event_id)`, sampled at `req.sample_rate`.
    fn scan(&self, req: &ScanRequest) -> Result<Vec<ActivityRow>, ActivityError>;
    /// Rows in range before sampling, from metadata; may over-estimate.
    fn estimate(&self, req: &ScanRequest) -> Result<u64, ActivityError>;
    /// One event by identifier.
    fn event(&self, event_id: &str) -> Result<Option<EventDetail>, ActivityError>;
    /// Roll-up grains this source maintains, finest first.
    fn rollup_grains(&self) -> &[RollupGrain];
    /// Roll-up rows of `grain` in range.
    fn rollup(
        &self,
        grain: RollupGrain,
        req: &ScanRequest,
    ) -> Result<Vec<RollupRow>, ActivityError>;
    /// Stretches inside the window the source could not read.
    fn gaps(&self, window: &TimeWindow) -> Result<Vec<CoverageGap>, ActivityError>;
    /// Time after which events may still be arriving, in milliseconds.
    fn lagging_after_ms(&self) -> Option<i64>;
    /// Monotonic revision of the source's data.
    fn revision(&self) -> u64;
    /// Session header fields the source knows beyond its rows (device name, user, assurance).
    fn decorate_session(&self, session: &mut SessionSummary);
    /// Whether the source can answer a read well.
    fn supports(&self, capability: Capability) -> bool;
}

/// The source, the operator's limits and the read time every read needs.
pub struct ActivityContext<'a> {
    pub source: &'a dyn ActivitySource,
    pub limits: &'a ActivityLimits,
    pub now_ms: i64,
}

/// Block, Ask, Watch hits and Finding-linked events are never sampled.
pub fn in_exact_stratum(row: &ActivityRow) -> bool {
    !row.is_allow() || row.event.watch_hit || row.event.finding_linked
}

/// Stratified, deterministic sampling shared by every source, so a sampled answer is the
/// same wherever it is computed.
pub fn keep_in_sample(row: &ActivityRow, rate: u32) -> bool {
    if rate <= 1 || in_exact_stratum(row) {
        return true;
    }
    let digest = grdr_crypto::sha256_digest(row.event.event_id.as_bytes());
    let head: [u8; 8] = digest
        .get(..8)
        .and_then(|bytes| bytes.try_into().ok())
        .unwrap_or_default();
    u64::from_be_bytes(head)
        .checked_rem(u64::from(rate))
        .is_some_and(|r| r == 0)
}

/// Weight of a row in a sampled count.
pub(super) fn sample_weight(row: &ActivityRow, rate: u32) -> u64 {
    if rate <= 1 || in_exact_stratum(row) {
        1
    } else {
        u64::from(rate)
    }
}
