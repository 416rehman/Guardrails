// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Activity reads over the daemon's flight recorder, for the local console. The daemon serves
//! them through its local API (D-42), each over the receipts of the calling account only, with
//! the same rows and Coverage as the server; reads that need the fleet return `unavailable`.

use std::sync::OnceLock;

use grdr_model::activity::{
    ActivityContext, ActivityError, ActivityRow, ActivitySource, Capability, EventDetail,
    ReadAudience, ReadPrivacy, RollupRow, ScanRequest, TimeWindow, keep_in_sample, read_encoded,
    receipt_event_id, row_from_receipt,
};
use grdr_model::proto_conv::receipt_to_proto;
use grdr_model::{DecisionReceipt, IdentityMode};
use grdr_proto::common::{CouldNotLookReason, CoverageGap, RollupGrain, SessionSummary};
use grdr_schema::limits::{ActivityLimits, load_embedded_limits};
use jiff::Timestamp;

use crate::recorder::{FlightRecorderDb, RecordOwner, RecordedEntry, RecorderError};

/// Record kind the daemon writes each signed receipt under.
pub const RECEIPT_KIND: &str = "receipt";
const MS_PER_SEC: i64 = 1_000;

static LIMITS: OnceLock<Result<ActivityLimits, String>> = OnceLock::new();

/// An [`ActivitySource`] over the receipts one local account owns in `recorder.db`.
pub struct LocalActivitySource<'a> {
    db: &'a FlightRecorderDb,
    owner: &'a str,
    limits: &'static ActivityLimits,
}

impl<'a> LocalActivitySource<'a> {
    /// The receipts `owner` (an account key the daemon derives from the caller's OS identity)
    /// owns; an empty key owns nothing, so it is refused.
    pub fn for_account(db: &'a FlightRecorderDb, owner: &'a str) -> Result<Self, ActivityError> {
        if owner.is_empty() {
            return Err(ActivityError::source(
                "The local event store is read only for an identified account.",
            ));
        }
        let limits = activity_limits()?;
        Ok(Self { db, owner, limits })
    }

    fn write_skew_secs(&self) -> i64 {
        i64::try_from(self.limits.local_write_skew_secs).unwrap_or(i64::MAX)
    }

    /// Calls `visit` with every receipt the owner holds, in pages of `(ts, id)` order, from the
    /// indexed second range `(since, until)`, until it returns false.
    fn each_receipt(
        &self,
        (since, until): (i64, i64),
        mut visit: impl FnMut(DecisionReceipt) -> bool,
    ) -> Result<(), ActivityError> {
        let page_size = usize::try_from(self.limits.local_page_size).unwrap_or(usize::MAX);
        let mut after = (i64::MIN, i64::MIN);
        loop {
            let page = self
                .db
                .query_owned_after(RECEIPT_KIND, self.owner, since, until, after, page_size)
                .map_err(recorder_error)?;
            let Some(last) = page.last() else {
                return Ok(());
            };
            after = (last.ts_unix_s, last.id);
            let full = page.len() == page_size;
            for receipt in page.iter().filter_map(decode_receipt) {
                if !visit(receipt) {
                    return Ok(());
                }
            }
            if !full {
                return Ok(());
            }
        }
    }
}

impl ActivitySource for LocalActivitySource<'_> {
    fn scan(&self, req: &ScanRequest) -> Result<Vec<ActivityRow>, ActivityError> {
        let mut rows = Vec::new();
        self.each_receipt(seconds(&req.window, self.write_skew_secs()), |receipt| {
            let row = row(&receipt);
            let scoped = req.window.contains(row.observed_ms)
                && req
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
        let (since, until) = seconds(&req.window, self.write_skew_secs());
        self.db
            .count_owned(RECEIPT_KIND, self.owner, since, until)
            .map_err(recorder_error)
    }

    fn event(&self, event_id: &str) -> Result<Option<EventDetail>, ActivityError> {
        let owner = RecordOwner {
            account: self.owner,
            key: event_id,
        };
        let entry = self
            .db
            .query_owned_by_key(RECEIPT_KIND, owner)
            .map_err(recorder_error)?;
        Ok(entry
            .as_ref()
            .and_then(decode_receipt)
            .map(|receipt| EventDetail {
                row: row(&receipt),
                receipt: Some(receipt_to_proto(&receipt)),
            }))
    }

    fn rollup_grains(&self) -> &[RollupGrain] {
        &[]
    }

    fn rollup(&self, _: RollupGrain, _: &ScanRequest) -> Result<Vec<RollupRow>, ActivityError> {
        Ok(Vec::new())
    }

    /// Stretches the recorder dropped (a full cache or a missed write) inside the window. A drop
    /// is not attributed to an account, so how many records went is left out: on a shared
    /// machine it would count other accounts' activity.
    fn gaps(&self, window: &TimeWindow) -> Result<Vec<CoverageGap>, ActivityError> {
        let since = window.start_ms.div_euclid(MS_PER_SEC);
        let until = window.end_ms.saturating_sub(1).div_euclid(MS_PER_SEC);
        Ok(self
            .db
            .list_gaps()
            .map_err(recorder_error)?
            .into_iter()
            .filter(|g| g.last_dropped_ts >= since && g.first_dropped_ts <= until)
            .map(|g| CoverageGap {
                start_time: time(g.first_dropped_ts),
                end_time: time(g.last_dropped_ts.saturating_add(1)),
                reason: CouldNotLookReason::DeviceGap.into(),
                missing_events: 0,
                ..Default::default()
            })
            .collect())
    }

    fn lagging_after_ms(&self) -> Option<i64> {
        None
    }

    fn revision(&self) -> u64 {
        self.db
            .head_seq_owned(RECEIPT_KIND, self.owner)
            .unwrap_or(0)
    }

    fn decorate_session(&self, _: &mut SessionSummary) {}

    /// Comparisons need the fleet, and patterns need raw targets the daemon never records.
    fn supports(&self, _: Capability) -> bool {
        false
    }
}

fn activity_limits() -> Result<&'static ActivityLimits, ActivityError> {
    LIMITS
        .get_or_init(|| {
            load_embedded_limits()
                .map(|c| c.activity)
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| ActivityError::source(format!("The read limits could not be loaded: {e}")))
}

/// Runs one `ActivityService` read (`method` is its short name, `request` the encoded request)
/// over the receipts the local account `owner` owns, and returns the encoded response. The
/// person reads their own activity, so nothing is suppressed and their name is not hidden.
pub fn read_for_account(
    db: &FlightRecorderDb,
    owner: &str,
    method: &str,
    request: &[u8],
    now_ms: i64,
) -> Result<Vec<u8>, ActivityError> {
    let limits = activity_limits()?;
    let source = LocalActivitySource::for_account(db, owner)?;
    let filter_limits = load_embedded_limits()
        .map(|c| c.filter)
        .map_err(|e| ActivityError::source(format!("The read limits could not be loaded: {e}")))?;
    let ctx = ActivityContext {
        source: &source,
        limits,
        filter_limits: &filter_limits,
        privacy: ReadPrivacy {
            identity_mode: IdentityMode::Named,
            audience: ReadAudience::Owner,
        },
        now_ms,
    };
    read_encoded(&ctx, method, request)
}

/// Records a signed receipt (`payload` is its encoding) for the local account `account`,
/// keyed by its Activity event id so `GetEvent` finds it without a scan.
pub fn record_receipt(
    db: &mut FlightRecorderDb,
    session_key: &str,
    account: &str,
    receipt: &DecisionReceipt,
    payload: &[u8],
) -> Result<i64, RecorderError> {
    db.append_owned_event(
        receipt.decided_at.as_second(),
        "decision",
        RECEIPT_KIND,
        session_key,
        RecordOwner {
            account,
            key: receipt_event_id(receipt),
        },
        payload,
    )
}

fn recorder_error(err: RecorderError) -> ActivityError {
    ActivityError::source(format!("The local event store could not be read: {err}"))
}

/// Indexed seconds covering a millisecond window, widened by the write skew.
fn seconds(window: &TimeWindow, skew_secs: i64) -> (i64, i64) {
    let since = window
        .start_ms
        .div_euclid(MS_PER_SEC)
        .saturating_sub(skew_secs);
    let until = window
        .end_ms
        .saturating_sub(1)
        .div_euclid(MS_PER_SEC)
        .saturating_add(skew_secs)
        .max(since);
    (since, until)
}

fn time(unix_s: i64) -> String {
    Timestamp::from_second(unix_s)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

fn decode_receipt(entry: &RecordedEntry) -> Option<DecisionReceipt> {
    serde_json::from_slice(&entry.payload).ok()
}

/// The recorder holds signed receipts only, so a local row carries no turn, person or Finding
/// link, and its template comes from the receipt's target (see the parity test).
fn row(receipt: &DecisionReceipt) -> ActivityRow {
    row_from_receipt(receipt, None, false)
}
