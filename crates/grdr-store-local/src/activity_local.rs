// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Activity reads over the daemon's flight recorder, for the local console. One device's
//! receipts answer the same reads as the server, with the same rows and Coverage; reads that
//! need the fleet return `unavailable`.

use grdr_model::DecisionReceipt;
use grdr_model::activity::{
    ActivityError, ActivityRow, ActivitySource, Capability, EventDetail, RollupRow, ScanRequest,
    TimeWindow, keep_in_sample, row_from_receipt,
};
use grdr_model::proto_conv::receipt_to_proto;
use grdr_proto::common::{CouldNotLookReason, CoverageGap, RollupGrain, SessionSummary};
use jiff::Timestamp;

use crate::recorder::{FlightRecorderDb, RecordedEntry, RecorderError};

/// Record kind the daemon writes each signed receipt under.
pub const RECEIPT_KIND: &str = "receipt";
const PAGE: usize = 2_000;
const MS_PER_SEC: i64 = 1_000;

/// An [`ActivitySource`] over one device's `recorder.db`.
pub struct LocalActivitySource<'a> {
    db: &'a FlightRecorderDb,
}

fn recorder_error(err: RecorderError) -> ActivityError {
    ActivityError::source(format!("The local event store could not be read: {err}"))
}

/// Whole seconds covering a millisecond window, as the recorder indexes time.
fn seconds(window: &TimeWindow) -> (i64, i64) {
    let since = window.start_ms.div_euclid(MS_PER_SEC);
    let until = window
        .end_ms
        .saturating_sub(1)
        .div_euclid(MS_PER_SEC)
        .max(since);
    (since, until)
}

fn time(unix_s: i64) -> String {
    Timestamp::from_second(unix_s)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

impl<'a> LocalActivitySource<'a> {
    pub fn new(db: &'a FlightRecorderDb) -> Self {
        Self { db }
    }

    /// Calls `visit` with every receipt row in the window, oldest first, until it returns false.
    fn each_row(
        &self,
        window: &TimeWindow,
        mut visit: impl FnMut(ActivityRow) -> bool,
    ) -> Result<(), ActivityError> {
        let (since, until) = seconds(window);
        let mut after = (i64::MIN, i64::MIN);
        loop {
            let page = self
                .db
                .query_kind_after(RECEIPT_KIND, since, until, after, PAGE)
                .map_err(recorder_error)?;
            let Some(last) = page.last() else {
                return Ok(());
            };
            after = (last.ts_unix_s, last.id);
            let full = page.len() == PAGE;
            for entry in &page {
                if let Some(row) = decode(entry).filter(|r| window.contains(r.observed_ms))
                    && !visit(row)
                {
                    return Ok(());
                }
            }
            if !full {
                return Ok(());
            }
        }
    }
}

fn decode_receipt(entry: &RecordedEntry) -> Option<DecisionReceipt> {
    serde_json::from_slice(&entry.payload).ok()
}

fn decode(entry: &RecordedEntry) -> Option<ActivityRow> {
    decode_receipt(entry).map(|r| row_from_receipt(&r, None, false))
}

impl ActivitySource for LocalActivitySource<'_> {
    fn scan(&self, req: &ScanRequest) -> Result<Vec<ActivityRow>, ActivityError> {
        let mut rows = Vec::new();
        self.each_row(&req.window, |row| {
            let scoped = req
                .device_id
                .as_deref()
                .is_none_or(|d| row.event.device_id == d)
                && req
                    .session_id
                    .as_deref()
                    .is_none_or(|s| row.event.session_id == s);
            if scoped && keep_in_sample(&row, req.sample_rate) {
                rows.push(row);
            }
            true
        })?;
        rows.sort_by(|a, b| {
            (a.observed_ms, &a.event.event_id).cmp(&(b.observed_ms, &b.event.event_id))
        });
        Ok(rows)
    }

    fn estimate(&self, req: &ScanRequest) -> Result<u64, ActivityError> {
        let (since, until) = seconds(&req.window);
        self.db
            .count_kind(RECEIPT_KIND, since, until)
            .map_err(recorder_error)
    }

    fn event(&self, event_id: &str) -> Result<Option<EventDetail>, ActivityError> {
        let all = TimeWindow {
            start_ms: 0,
            end_ms: i64::MAX,
        };
        let (since, until) = seconds(&all);
        let mut after = (i64::MIN, i64::MIN);
        loop {
            let page = self
                .db
                .query_kind_after(RECEIPT_KIND, since, until, after, PAGE)
                .map_err(recorder_error)?;
            let Some(last) = page.last() else {
                return Ok(None);
            };
            after = (last.ts_unix_s, last.id);
            for receipt in page.iter().filter_map(decode_receipt) {
                let row = row_from_receipt(&receipt, None, false);
                if row.event.event_id == event_id {
                    return Ok(Some(EventDetail {
                        row,
                        receipt: Some(receipt_to_proto(&receipt)),
                    }));
                }
            }
            if page.len() < PAGE {
                return Ok(None);
            }
        }
    }

    fn rollup_grains(&self) -> &[RollupGrain] {
        &[]
    }

    fn rollup(&self, _: RollupGrain, _: &ScanRequest) -> Result<Vec<RollupRow>, ActivityError> {
        Ok(Vec::new())
    }

    /// Stretches the recorder dropped (a full cache or a missed write) inside the window.
    fn gaps(&self, window: &TimeWindow) -> Result<Vec<CoverageGap>, ActivityError> {
        let (since, until) = seconds(window);
        Ok(self
            .db
            .list_gaps()
            .map_err(recorder_error)?
            .into_iter()
            .filter(|g| g.last_dropped_ts >= since && g.first_dropped_ts <= until)
            .map(|g| CoverageGap {
                start_time: time(g.first_dropped_ts),
                end_time: time(g.last_dropped_ts.saturating_add(1)),
                reason: CouldNotLookReason::DeviceGap as i32,
                missing_events: g.dropped_count,
            })
            .collect())
    }

    fn lagging_after_ms(&self) -> Option<i64> {
        None
    }

    fn revision(&self) -> u64 {
        self.db.head_seq().unwrap_or(0)
    }

    fn decorate_session(&self, _: &mut SessionSummary) {}

    /// Comparisons need the fleet, and patterns need raw targets the daemon never records.
    fn supports(&self, _: Capability) -> bool {
        false
    }
}
