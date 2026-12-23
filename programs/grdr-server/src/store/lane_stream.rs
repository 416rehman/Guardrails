// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Sequence bookkeeping for one (epoch, lane) stream of a device: which records arrived, which
//! the device explained as lost, and which ranges are still missing.

use grdr_model::{GapReason, TelemetryGapState, TelemetryGapSummary, TelemetryLane};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// An inclusive range of lane sequence numbers, `1 <= start <= end < u64::MAX`.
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
    pub(crate) org_id: String,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppliedStream {
    pub(crate) outcome: StreamOutcome,
    pub(crate) applied_gaps: Vec<ExplicitGap>,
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
        (start >= 1 && end >= start && end < u64::MAX).then_some(Self { start, end })
    }

    pub(crate) fn len(self) -> Option<u64> {
        self.end.checked_sub(self.start)?.checked_add(1)
    }

    fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    fn touches(self, other: Self) -> bool {
        let end_next = self.end.checked_add(1);
        let other_next = other.end.checked_add(1);
        other_next.is_none_or(|n| self.start <= n) && end_next.is_none_or(|n| other.start <= n)
    }

    /// The parts of `self` outside `other`: at most one before it and one after it.
    fn minus(self, other: Self) -> [Option<Self>; 2] {
        if other.end < self.start || other.start > self.end {
            return [Some(self), None];
        }
        let before = (other.start > self.start)
            .then(|| {
                other
                    .start
                    .checked_sub(1)
                    .and_then(|end| Self::new(self.start, end))
            })
            .flatten();
        let after = (other.end < self.end)
            .then(|| {
                other
                    .end
                    .checked_add(1)
                    .and_then(|start| Self::new(start, self.end))
            })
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

    /// Subtracts every stored interval from `range`, returning the uncovered parts in order.
    fn subtract_from(&self, range: SeqRange) -> Vec<SeqRange> {
        let mut parts = vec![range];
        for received in &self.0 {
            let mut next = Vec::with_capacity(parts.len().saturating_add(1));
            for part in parts {
                for piece in part.minus(*received).into_iter().flatten() {
                    next.push(piece);
                }
            }
            parts = next;
            if parts.is_empty() {
                break;
            }
        }
        parts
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
    ) -> Result<AppliedStream, GapQuotaExceeded> {
        if self.received.contains(window) {
            return Ok(AppliedStream {
                outcome: self.outcome(Disposition::Duplicate),
                applied_gaps: Vec::new(),
            });
        }
        let mut next = self.clone();
        let disposition = next.apply_new_window(window, gaps, now, max_gaps)?;
        next.check_gap_quota(max_gaps)?;
        let applied_gaps = newly_applied_gaps(&self.explained, &next.explained);
        next.updated_at = now;
        *self = next;
        Ok(AppliedStream {
            outcome: self.outcome(disposition),
            applied_gaps,
        })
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

    fn check_gap_quota(&self, max_gaps: usize) -> Result<(), GapQuotaExceeded> {
        if self.open.len().saturating_add(self.explained.len()) > max_gaps {
            return Err(GapQuotaExceeded);
        }
        Ok(())
    }

    fn apply_new_window(
        &mut self,
        window: SeqRange,
        gaps: &[ExplicitGap],
        now: Timestamp,
        max_gaps: usize,
    ) -> Result<Disposition, GapQuotaExceeded> {
        let prior_highest = self.covered().highest();
        let mut sorted: Vec<&ExplicitGap> = gaps.iter().collect();
        sorted.sort_by_key(|gap| (gap.range.start, gap.range.end));
        for gap in sorted {
            self.open_hole_before(gap.range, now, max_gaps)?;
            self.explain(gap, now, max_gaps)?;
        }
        self.open_hole_before(window, now, max_gaps)?;
        self.remove_open(window);
        self.received.insert(window);
        self.drop_explained_inside_received();
        self.check_gap_quota(max_gaps)?;
        let opened_gap = self.open.iter().any(|gap| gap.range.end > prior_highest);
        Ok(if opened_gap {
            Disposition::GapDetected
        } else {
            Disposition::Accepted
        })
    }

    /// Opens a gap for the numbers between everything seen so far and the start of `incoming`.
    fn open_hole_before(
        &mut self,
        incoming: SeqRange,
        now: Timestamp,
        max_gaps: usize,
    ) -> Result<(), GapQuotaExceeded> {
        let highest = self.covered().highest();
        let (Some(start), Some(end)) = (highest.checked_add(1), incoming.start.checked_sub(1))
        else {
            return Ok(());
        };
        let Some(hole) = SeqRange::new(start, end) else {
            return Ok(());
        };
        self.open.push(OpenGap {
            range: hole,
            detected_at: now,
        });
        self.check_gap_quota(max_gaps)
    }

    fn explain(
        &mut self,
        gap: &ExplicitGap,
        now: Timestamp,
        max_gaps: usize,
    ) -> Result<(), GapQuotaExceeded> {
        // Never mark already-received sequence numbers as lost.
        let uncovered = self.received.subtract_from(gap.range);
        if uncovered.is_empty() {
            return Ok(());
        }
        for sub in uncovered {
            self.remove_open(sub);
            let mut kept = Vec::with_capacity(self.explained.len().saturating_add(1));
            for existing in self.explained.drain(..) {
                for part in existing.range.minus(sub).into_iter().flatten() {
                    kept.push(ExplainedRange {
                        range: part,
                        ..existing.clone()
                    });
                }
            }
            kept.push(ExplainedRange {
                range: sub,
                reason: gap.reason.clone(),
                detected_at: gap.detected_at.min(now),
            });
            kept.sort_by_key(|e| e.range.start);
            self.explained = merge_adjacent_explained(kept);
            self.check_gap_quota(max_gaps)?;
        }
        Ok(())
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
        let mut kept = Vec::with_capacity(self.explained.len());
        for explained in self.explained.drain(..) {
            for part in self.received.subtract_from(explained.range) {
                kept.push(ExplainedRange {
                    range: part,
                    reason: explained.reason.clone(),
                    detected_at: explained.detected_at,
                });
            }
        }
        self.explained = merge_adjacent_explained(kept);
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

fn newly_applied_gaps(prior: &[ExplainedRange], next: &[ExplainedRange]) -> Vec<ExplicitGap> {
    let mut applied = Vec::new();
    for entry in next {
        let mut parts = vec![entry.range];
        for old in prior {
            if old.reason != entry.reason {
                continue;
            }
            let mut remaining = Vec::with_capacity(parts.len().saturating_add(1));
            for part in parts {
                for piece in part.minus(old.range).into_iter().flatten() {
                    remaining.push(piece);
                }
            }
            parts = remaining;
            if parts.is_empty() {
                break;
            }
        }
        for range in parts {
            applied.push(ExplicitGap {
                org_id: String::new(),
                range,
                reason: entry.reason.clone(),
                detected_at: entry.detected_at,
            });
        }
    }
    applied
}

fn merge_adjacent_explained(sorted: Vec<ExplainedRange>) -> Vec<ExplainedRange> {
    let mut merged: Vec<ExplainedRange> = Vec::with_capacity(sorted.len());
    for entry in sorted {
        if let Some(prev) = merged.last_mut()
            && prev.reason == entry.reason
            && prev.range.touches(entry.range)
        {
            prev.range = SeqRange {
                start: prev.range.start.min(entry.range.start),
                end: prev.range.end.max(entry.range.end),
            };
            prev.detected_at = prev.detected_at.min(entry.detected_at);
            continue;
        }
        merged.push(entry);
    }
    merged
}
