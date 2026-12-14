// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_proto::common::{CouldNotLookReason, CoverageGap, RollupGrain, SessionSummary};
use jiff::Timestamp;

use super::error::ActivityError;
use super::lens::TimeWindow;
use super::row::{ActivityRow, row_from_receipt};
use super::source::{
    ActivitySource, Capability, EventDetail, RollupRow, ScanRequest, keep_in_sample,
};
use crate::proto_conv::{receipt_to_proto, session_to_proto};
use crate::{ActionAttempt, DecisionReceipt, Finding};

/// The records a snapshot is built from, as the server's store holds them.
pub struct SnapshotRecords<'a> {
    pub receipts: &'a [DecisionReceipt],
    pub attempts: &'a [ActionAttempt],
    pub findings: &'a [Finding],
    pub sessions: &'a [crate::SessionSummary],
    /// Monotonic count of every record the store has taken in, including dropped ones.
    pub revision: u64,
    /// Newest decision time among receipts the store no longer holds; events at or before it
    /// may be missing, so reads over that stretch report a gap.
    pub dropped_through: Option<Timestamp>,
}

/// Activity rows read from records already in memory, ordered by `(time, event_id)`.
pub struct SnapshotSource {
    rows: Vec<ActivityRow>,
    receipts: BTreeMap<String, DecisionReceipt>,
    sessions: BTreeMap<String, SessionSummary>,
    revision: u64,
    dropped_through_ms: Option<i64>,
}

impl SnapshotSource {
    pub fn new(records: &SnapshotRecords<'_>) -> Self {
        let attempts: BTreeMap<&str, &ActionAttempt> = records
            .attempts
            .iter()
            .map(|a| (a.id.as_str(), a))
            .collect();
        let linked = finding_keys(records.findings);
        let mut rows = Vec::with_capacity(records.receipts.len());
        let mut receipts = BTreeMap::new();
        for receipt in records.receipts {
            let attempt = attempts.get(receipt.attempt_id.as_str()).copied();
            let target = attempt.map_or(receipt.target.as_str(), |a| a.target.as_str());
            let by_rule = receipt.rule_id.as_ref().is_some_and(|r| {
                linked.contains(&(receipt.session_id.clone(), format!("rule:{r}")))
            });
            let by_target =
                linked.contains(&(receipt.session_id.clone(), format!("target:{target}")));
            let row = row_from_receipt(receipt, attempt, by_rule || by_target);
            receipts.insert(row.event.event_id.clone(), receipt.clone());
            rows.push(row);
        }
        rows.sort_by(|a, b| {
            (a.observed_ms, &a.event.event_id).cmp(&(b.observed_ms, &b.event.event_id))
        });
        Self {
            rows,
            receipts,
            sessions: records
                .sessions
                .iter()
                .map(|s| (s.id.clone(), session_to_proto(s)))
                .collect(),
            revision: records.revision,
            dropped_through_ms: records.dropped_through.map(|t| t.as_millisecond()),
        }
    }

    fn in_scope<'a>(&'a self, req: &'a ScanRequest) -> impl Iterator<Item = &'a ActivityRow> {
        let start = self
            .rows
            .partition_point(|r| r.observed_ms < req.window.start_ms);
        self.rows
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|r| r.observed_ms < req.window.end_ms)
            .filter(|r| {
                req.device_id
                    .as_deref()
                    .is_none_or(|d| r.event.device_id == d)
            })
            .filter(|r| {
                req.session_id
                    .as_deref()
                    .is_none_or(|s| r.event.session_id == s)
            })
    }
}

impl ActivitySource for SnapshotSource {
    fn scan(&self, req: &ScanRequest) -> Result<Vec<ActivityRow>, ActivityError> {
        Ok(self
            .in_scope(req)
            .filter(|r| keep_in_sample(r, req.sample_rate))
            .cloned()
            .collect())
    }

    fn estimate(&self, req: &ScanRequest) -> Result<u64, ActivityError> {
        Ok(u64::try_from(self.in_scope(req).count()).unwrap_or(u64::MAX))
    }

    fn event(&self, event_id: &str) -> Result<Option<EventDetail>, ActivityError> {
        let Some(row) = self.rows.iter().find(|r| r.event.event_id == event_id) else {
            return Ok(None);
        };
        Ok(Some(EventDetail {
            row: row.clone(),
            receipt: self.receipts.get(event_id).map(receipt_to_proto),
        }))
    }

    fn rollup_grains(&self) -> &[RollupGrain] {
        &[]
    }

    fn rollup(&self, _: RollupGrain, _: &ScanRequest) -> Result<Vec<RollupRow>, ActivityError> {
        Ok(Vec::new())
    }

    /// The stretch up to the newest dropped receipt: the store may no longer hold its events.
    fn gaps(&self, window: &TimeWindow) -> Result<Vec<CoverageGap>, ActivityError> {
        let Some(through) = self.dropped_through_ms else {
            return Ok(Vec::new());
        };
        if window.start_ms > through {
            return Ok(Vec::new());
        }
        Ok(vec![CoverageGap {
            start_time: rfc3339(window.start_ms),
            end_time: rfc3339(through.saturating_add(1).min(window.end_ms)),
            reason: CouldNotLookReason::Retention.into(),
            missing_events: 0,
            ..Default::default()
        }])
    }

    fn lagging_after_ms(&self) -> Option<i64> {
        None
    }

    fn revision(&self) -> u64 {
        self.revision
    }

    fn decorate_session(&self, session: &mut SessionSummary) {
        if let Some(known) = self.sessions.get(&session.id) {
            let header = std::mem::take(session);
            *session = SessionSummary {
                total_actions: header.total_actions,
                blocked_count: header.blocked_count,
                step_up_count: header.step_up_count,
                watch_hits: header.watch_hits,
                ..known.clone()
            };
        }
    }

    fn supports(&self, _: Capability) -> bool {
        true
    }
}

fn rfc3339(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

/// A Finding links an event of its session when it names the event's rule, or, with no
/// rule, the event's raw target.
fn finding_keys(findings: &[Finding]) -> BTreeSet<(String, String)> {
    findings
        .iter()
        .map(|f| {
            let key = f
                .rule_id
                .clone()
                .map_or_else(|| format!("target:{}", f.target), |r| format!("rule:{r}"));
            (f.session_id.clone(), key)
        })
        .collect()
}
