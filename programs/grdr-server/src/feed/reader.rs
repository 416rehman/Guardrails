// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Serves a page of the feed log to a reader: the records after its position in the export
//! envelope, and the ranges it missed.

use std::collections::BTreeSet;

use grdr_integrations::outbox::ExportStream;
use grdr_model::CodedError;
use grdr_ports::OrgId;
use grdr_proto::api::feed::{FeedEntry, FeedGap, FeedGapReason};

use super::cursor;
use super::record::FeedEvent;
use super::render::envelope;
use crate::store::outbox::feed_read::{FeedFloor, FeedQuery, FeedWindow};
use crate::store::outbox::store::OutboxStore;

/// What a reader asked for, already bounded by the caller.
#[derive(Clone)]
pub(crate) struct ReadSpec {
    pub(crate) cursor: String,
    pub(crate) limit: usize,
    pub(crate) streams: Vec<String>,
    pub(crate) occurred_from_ms: Option<i64>,
    pub(crate) occurred_until_ms: Option<i64>,
}

pub(crate) struct FeedPage {
    pub(crate) records: Vec<FeedEntry>,
    pub(crate) next_cursor: String,
    pub(crate) has_more: bool,
    pub(crate) gaps: Vec<FeedGap>,
}

#[derive(Debug)]
pub(crate) enum FeedReadError {
    InvalidCursor,
    UnknownStream(String),
    Store(CodedError),
}

impl From<CodedError> for FeedReadError {
    fn from(err: CodedError) -> Self {
        Self::Store(err)
    }
}

/// Where a reader stands when it asks: a position it holds, or the start of what is kept.
enum Start {
    Beginning,
    After(i64),
}

pub(crate) fn read_page(
    store: &OutboxStore,
    org: &OrgId,
    spec: &ReadSpec,
) -> Result<FeedPage, FeedReadError> {
    let start = match spec.cursor.trim() {
        "" => Start::Beginning,
        token => Start::After(cursor::decode(org, token).ok_or(FeedReadError::InvalidCursor)?),
    };
    let streams = known_streams(&spec.streams)?;
    let after_seq = match start {
        Start::Beginning => 0,
        Start::After(seq) => seq,
    };
    let window = store.read_feed_window(
        org,
        &FeedQuery {
            after_seq,
            streams: &streams,
            occurred_from_ms: spec.occurred_from_ms,
            occurred_until_ms: spec.occurred_until_ms,
            limit: spec.limit,
        },
    )?;
    if after_seq > window.end_seq {
        return Err(FeedReadError::InvalidCursor);
    }
    let mut page = FeedPage {
        records: Vec::new(),
        next_cursor: String::new(),
        has_more: window.has_more,
        gaps: retention_gap(org, &start, spec, window.floor),
    };
    let mut consumed = after_seq;
    for row in &window.rows {
        match FeedEvent::from_row(row).and_then(|event| envelope_json(org, &event)) {
            Ok(envelope) => page.records.push(FeedEntry {
                cursor: cursor::encode(org, row.seq),
                stream: row.stream.clone(),
                record_id: row.record_id.clone(),
                revision: row.revision,
                envelope,
            }),
            Err(err) if page.records.is_empty() => {
                tracing::error!(code = %err.code, seq = row.seq, "feed record skipped: unreadable");
                page.gaps
                    .push(unreadable_gap(org, row.seq, row.occurred_at_ms));
            }
            Err(_) => {
                page.has_more = true;
                break;
            }
        }
        consumed = row.seq;
    }
    page.next_cursor = cursor::encode(org, resume_seq(&page, &window, consumed));
    Ok(page)
}

/// The position after the last record consumed, or the end of the log when nothing more
/// matches, so a reader filtering on one stream does not rescan the others.
fn resume_seq(page: &FeedPage, window: &FeedWindow, consumed: i64) -> i64 {
    if page.has_more {
        consumed
    } else {
        window.end_seq.max(consumed)
    }
}

fn retention_gap(
    org: &OrgId,
    start: &Start,
    spec: &ReadSpec,
    floor: Option<FeedFloor>,
) -> Vec<FeedGap> {
    let Some(floor) = floor else {
        return Vec::new();
    };
    let missed = match start {
        Start::After(seq) => floor.seq > *seq,
        Start::Beginning => spec
            .occurred_from_ms
            .is_some_and(|from| from <= floor.occurred_at_ms),
    };
    if !missed {
        return Vec::new();
    }
    vec![FeedGap {
        reason: FeedGapReason::RetentionExpired as i32,
        through_ms: floor.occurred_at_ms,
        earliest_cursor: cursor::encode(org, floor.seq),
    }]
}

fn unreadable_gap(org: &OrgId, seq: i64, occurred_at_ms: i64) -> FeedGap {
    FeedGap {
        reason: FeedGapReason::Unreadable as i32,
        through_ms: occurred_at_ms,
        earliest_cursor: cursor::encode(org, seq),
    }
}

fn envelope_json(org: &OrgId, event: &FeedEvent) -> Result<String, CodedError> {
    let document = envelope(org.as_str(), event)?;
    serde_json::to_string(&document).map_err(|err| {
        CodedError::new(
            grdr_model::error::CODE_STORE_CORRUPT,
            format!("A feed record could not be encoded: {err}"),
            "Restart grdr-server.",
        )
    })
}

fn known_streams(asked: &[String]) -> Result<Vec<String>, FeedReadError> {
    let mut seen = BTreeSet::new();
    for name in asked {
        let stream: ExportStream =
            serde_json::from_value(serde_json::Value::String(name.trim().to_owned()))
                .map_err(|_| FeedReadError::UnknownStream(name.clone()))?;
        seen.insert(stream.as_str().to_owned());
    }
    Ok(seen.into_iter().collect())
}
