// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Sequence bookkeeping for one (epoch, lane) stream of a device: which records arrived, which
//! the device explained as lost, and which ranges are still missing.

use grdr_model::{GapReason, TelemetryGapState, TelemetryGapSummary, TelemetryLane};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// An inclusive range of lane sequence numbers, `1 <= start <= end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SeqRange {
    pub(crate) start: u64,
    pub(crate) end: u64,
}

/// Disjoint ranges in ascending order; neighbours that touch are merged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RangeSet(Vec<SeqRange>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ExplainedRange {
    range: SeqRange,
    reason: GapReason,
    detected_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OpenGap {
    range: SeqRange,
    detected_at: Timestamp,
}

/// A range the device says it will never send, with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExplicitGap {
    pub(crate) range: SeqRange,
    pub(crate) reason: GapReason,
    pub(crate) detected_at: Timestamp,
}

/// What a batch did to the stream, which decides the acknowledgement status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// Every sequence number of the window was already received.
    Duplicate,
    Accepted,
    /// The batch started past the next expected number and opened a new gap.
    GapDetected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamOutcome {
    pub(crate) disposition: Disposition,
    pub(crate) acked_through: u64,
    pub(crate) expected_seq: u64,
}

/// The stream would hold more gaps than `max_gaps_per_stream` allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GapQuotaExceeded;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LaneStream {
    pub(crate) epoch: u64,
    pub(crate) lane: TelemetryLane,
    received: RangeSet,
    explained: Vec<ExplainedRange>,
    open: Vec<OpenGap>,
    pub(crate) updated_at: Timestamp,
}

impl SeqRange {
    pub(crate) fn new(start: u64, end: u64) -> Option<Self> {
        (start >= 1 && end >= start).then_some(Self { start, end })
    }

    fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    fn touches(self, other: Self) -> bool {
        self.start <= other.end.saturating_add(1) && other.start <= self.end.saturating_add(1)
    }

    /// The parts of `self` outside `other`: at most one before it and one after it.
    fn minus(self, other: Self) -> [Option<Self>; 2] {
        if other.end < self.start || other.start > self.end {
            return [Some(self), None];
        }
        let before = (other.start > self.start)
            .then(|| Self::new(self.start, other.start.saturating_sub(1)))
            .flatten();
        let after = (other.end < self.end)
            .then(|| Self::new(other.end.saturating_add(1), self.end))
            .flatten();
        [before, after]
    }
}

impl RangeSet {
    fn insert(&mut self, range: SeqRange) {
        let mut merged = range;
        let mut next = Vec::with_capacity(self.0.len().saturating_add(1));
        for existing in self.0.drain(..) {
            if existing.touches(merged) {
                merged = SeqRange {
                    start: existing.start.min(merged.start),
                    end: existing.end.max(merged.end),
                };
            } else {
                next.push(existing);
            }
        }
        next.push(merged);
        next.sort_by_key(|r| r.start);
        self.0 = next;
    }

    fn contains(&self, range: SeqRange) -> bool {
        self.0.iter().any(|existing| existing.contains(range))
    }

    fn highest(&self) -> u64 {
        self.0.last().map_or(0, |r| r.end)
    }

    /// End of the run that starts at sequence number 1, or 0 when 1 is missing.
    fn contiguous_from_one(&self) -> u64 {
        match self.0.first() {
            Some(first) if first.start == 1 => first.end,
            _ => 0,
        }
    }
}

impl LaneStream {
    pub(crate) fn new(epoch: u64, lane: TelemetryLane, now: Timestamp) -> Self {
        Self {
            epoch,
            lane,
            received: RangeSet::default(),
            explained: Vec::new(),
            open: Vec::new(),
            updated_at: now,
        }
    }

    fn covered(&self) -> RangeSet {
        let mut covered = self.received.clone();
        for explained in &self.explained {
            covered.insert(explained.range);
        }
        covered
    }

    /// Highest sequence number below which nothing is missing.
    pub(crate) fn acked_through(&self) -> u64 {
        self.covered().contiguous_from_one()
    }

    pub(crate) fn has_open_gap(&self) -> bool {
        !self.open.is_empty()
    }

    /// Applies the device's gap records first, then the window, so one batch can explain a lost
    /// range and carry the records that follow it without opening a gap.
    pub(crate) fn apply(
        &mut self,
        window: SeqRange,
        gaps: &[ExplicitGap],
        now: Timestamp,
        max_gaps: usize,
    ) -> Result<StreamOutcome, GapQuotaExceeded> {
        if self.received.contains(window) {
            return Ok(self.outcome(Disposition::Duplicate));
        }
        let mut next = self.clone();
        let disposition = next.apply_new_window(window, gaps, now);
        if next.open.len().saturating_add(next.explained.len()) > max_gaps {
            return Err(GapQuotaExceeded);
        }
        next.updated_at = now;
        *self = next;
        Ok(self.outcome(disposition))
    }

    /// The stream's watermarks, reported as an acknowledgement of nothing new.
    pub(crate) fn outcome(&self, disposition: Disposition) -> StreamOutcome {
        let acked_through = self.acked_through();
        StreamOutcome {
            disposition,
            acked_through,
            expected_seq: acked_through.saturating_add(1),
        }
    }

    fn apply_new_window(
        &mut self,
        window: SeqRange,
        gaps: &[ExplicitGap],
        now: Timestamp,
    ) -> Disposition {
        let mut opened_gap = false;
        for gap in gaps {
            opened_gap |= self.open_hole_before(gap.range, now);
            self.explain(gap, now);
        }
        opened_gap |= self.open_hole_before(window, now);
        self.remove_open(window);
        self.received.insert(window);
        self.drop_explained_inside_received();
        if opened_gap {
            Disposition::GapDetected
        } else {
            Disposition::Accepted
        }
    }

    /// Opens a gap for the numbers between everything seen so far and the start of `incoming`.
    fn open_hole_before(&mut self, incoming: SeqRange, now: Timestamp) -> bool {
        let highest = self.covered().highest();
        let Some(hole) = SeqRange::new(highest.saturating_add(1), incoming.start.saturating_sub(1))
        else {
            return false;
        };
        self.open.push(OpenGap {
            range: hole,
            detected_at: now,
        });
        true
    }

    fn explain(&mut self, gap: &ExplicitGap, now: Timestamp) {
        self.remove_open(gap.range);
        let mut kept = Vec::with_capacity(self.explained.len().saturating_add(1));
        for existing in self.explained.drain(..) {
            for part in existing.range.minus(gap.range).into_iter().flatten() {
                kept.push(ExplainedRange {
                    range: part,
                    ..existing.clone()
                });
            }
        }
        kept.push(ExplainedRange {
            range: gap.range,
            reason: gap.reason.clone(),
            detected_at: gap.detected_at.min(now),
        });
        kept.sort_by_key(|e| e.range.start);
        self.explained = kept;
    }

    fn remove_open(&mut self, range: SeqRange) {
        let mut kept = Vec::with_capacity(self.open.len().saturating_add(1));
        for gap in self.open.drain(..) {
            for part in gap.range.minus(range).into_iter().flatten() {
                kept.push(OpenGap {
                    range: part,
                    detected_at: gap.detected_at,
                });
            }
        }
        self.open = kept;
    }

    fn drop_explained_inside_received(&mut self) {
        let received = &self.received;
        self.explained
            .retain(|explained| !received.contains(explained.range));
    }

    pub(crate) fn summaries(&self) -> impl Iterator<Item = TelemetryGapSummary> + '_ {
        let open = self
            .open
            .iter()
            .map(|gap| (gap.range, TelemetryGapState::Open, gap.detected_at));
        let explained = self.explained.iter().map(|gap| {
            (
                gap.range,
                TelemetryGapState::Explained(gap.reason.clone()),
                gap.detected_at,
            )
        });
        open.chain(explained)
            .map(|(range, state, detected_at)| TelemetryGapSummary {
                epoch: self.epoch,
                lane: self.lane,
                start_seq: range.start,
                end_seq: range.end,
                state,
                detected_at,
            })
    }
}
