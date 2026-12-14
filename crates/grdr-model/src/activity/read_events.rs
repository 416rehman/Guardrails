// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::cmp::Ordering;
use std::collections::BTreeMap;

use buffa::Message;
use grdr_proto::api::activity::{
    EventCursor, GetEventRequest, GetEventResponse, SearchEventsRequest, SearchEventsResponse,
    SuggestValuesRequest, SuggestValuesResponse, TailEventsRequest, TailEventsResponse,
};
use grdr_proto::common::{CoverageSource, DecisionReceipt as PbReceipt};

use super::error::{
    ActivityError, ActivityErrorKind, CODE_ACTIVITY_CONTENT_GRANT, CODE_ACTIVITY_INVALID_FIELD,
};
use super::lens::{TimeWindow, cursor_time, resolve_lens};
use super::plan::{
    FieldUse, bounded, check_exact, check_field_use, coverage, revision, sample_rate,
};
use super::row::{ActivityRow, wire_value};
use super::source::{ActivityContext, ScanRequest, sample_weight};

const TIME_FIELD: &str = "observed_time";

pub(super) fn key(row: &ActivityRow) -> (i64, &str) {
    (row.observed_ms, row.event.event_id.as_str())
}

pub(super) fn cursor(row: &ActivityRow) -> EventCursor {
    EventCursor {
        observed_time: row.event.observed_time.clone(),
        event_id: row.event.event_id.clone(),
        ..Default::default()
    }
}

pub(super) fn cursor_key(c: &EventCursor) -> Result<(i64, String), ActivityError> {
    Ok((cursor_time(&c.observed_time)?, c.event_id.clone()))
}

fn descending(order_by: &str) -> Result<bool, ActivityError> {
    let mut parts = order_by.split_whitespace();
    let Some(field) = parts.next() else {
        return Ok(true);
    };
    check_field_use(field, FieldUse::Sort)?;
    if field != TIME_FIELD {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            format!("Events page by time; `{field}` cannot order them."),
            "Order by `observed_time desc` or `observed_time asc`.",
        ));
    }
    match (parts.next(), parts.next()) {
        (None | Some("desc"), None) => Ok(true),
        (Some("asc"), None) => Ok(false),
        _ => Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            format!("`{order_by}` is not a valid order."),
            "Order by `observed_time desc` or `observed_time asc`.",
        )),
    }
}

/// Events in time order with keyset paging by `(time, event_id)`.
pub fn search_events(
    ctx: &ActivityContext<'_>,
    req: &SearchEventsRequest,
) -> Result<SearchEventsResponse, ActivityError> {
    let lens = resolve_lens(req.lens.as_option(), ctx)?;
    let desc = descending(&req.order_by)?;
    let page_size = bounded(
        req.page_size,
        ctx.limits.page_size_default,
        ctx.limits.page_size_max,
    );
    check_exact(ctx, ctx.source.estimate(&lens.scan(1))?)?;
    let mut rows: Vec<ActivityRow> = ctx
        .source
        .scan(&lens.scan(1))?
        .into_iter()
        .filter(|r| lens.matches(r))
        .collect();
    rows.sort_by(|a, b| key(a).cmp(&key(b)));
    if desc {
        rows.reverse();
    }
    let total = u64::try_from(rows.len()).unwrap_or(u64::MAX);
    let start = match req.after.as_option() {
        Some(after) => {
            let (ms, id) = cursor_key(after)?;
            let anchor = (ms, id.as_str());
            rows.iter()
                .position(|r| {
                    let ord = key(r).cmp(&anchor);
                    if desc {
                        ord == Ordering::Less
                    } else {
                        ord == Ordering::Greater
                    }
                })
                .unwrap_or(rows.len())
        }
        None if !req.jump_to.is_empty() => {
            let jump = cursor_time(&req.jump_to)?;
            rows.iter()
                .position(|r| {
                    if desc {
                        r.observed_ms <= jump
                    } else {
                        r.observed_ms >= jump
                    }
                })
                .unwrap_or(rows.len())
        }
        None => 0,
    };
    let page: Vec<&ActivityRow> = rows.iter().skip(start).take(page_size).collect();
    let more = rows.len() > start.saturating_add(page.len());
    Ok(SearchEventsResponse {
        events: page.iter().map(|r| ctx.present(r)).collect(),
        next: more
            .then(|| page.last().map(|r| cursor(r)))
            .flatten()
            .into(),
        total_size_estimate: total,
        coverage: coverage(ctx, &lens, 1, CoverageSource::Raw)?.into(),
        revision: revision(ctx, "SearchEvents", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}

/// Every retained event of one session, oldest first.
pub(super) fn session_rows(
    ctx: &ActivityContext<'_>,
    session_id: &str,
) -> Result<Vec<ActivityRow>, ActivityError> {
    let req = ScanRequest {
        window: TimeWindow {
            start_ms: ctx.retention_floor_ms(),
            end_ms: i64::MAX,
        },
        device_id: None,
        session_id: Some(session_id.to_owned()),
        sample_rate: 1,
    };
    check_exact(ctx, ctx.source.estimate(&req)?)?;
    let mut rows = ctx.source.scan(&req)?;
    rows.retain(|r| r.event.session_id == session_id);
    rows.sort_by(|a, b| key(a).cmp(&key(b)));
    Ok(rows)
}

/// One event with its receipt and session neighbours; content only under a content grant.
pub fn get_event(
    ctx: &ActivityContext<'_>,
    req: &GetEventRequest,
    content_granted: bool,
) -> Result<GetEventResponse, ActivityError> {
    if req.include_content && !content_granted {
        return Err(ActivityError::new(
            ActivityErrorKind::PermissionDenied,
            CODE_ACTIVITY_CONTENT_GRANT,
            "Captured content needs a content grant.",
            "Request a content grant for this event, or read it without content.",
        ));
    }
    let detail = ctx
        .source
        .event(&req.id)?
        .filter(|d| d.row.observed_ms >= ctx.retention_floor_ms())
        .ok_or_else(|| ActivityError::not_found("event"))?;
    let siblings = session_rows(ctx, &detail.row.event.session_id)?;
    let at = siblings
        .iter()
        .position(|r| r.event.event_id == detail.row.event.event_id);
    let neighbour = |idx: Option<usize>| {
        idx.and_then(|i| siblings.get(i))
            .map(|r| r.event.event_id.clone())
            .unwrap_or_default()
    };
    let (event, receipt) = if req.include_content {
        (ctx.present_with_content(&detail.row, true), detail.receipt)
    } else {
        // The receipt names the target and the reason too; without a grant both stay sealed.
        let receipt = detail.receipt.map(|r| PbReceipt {
            target: String::new(),
            reason: String::new(),
            ..r
        });
        (ctx.present(&detail.row), receipt)
    };
    Ok(GetEventResponse {
        event: event.into(),
        receipt: receipt.into(),
        previous_event_id: neighbour(at.and_then(|i| i.checked_sub(1))),
        next_event_id: neighbour(at.and_then(|i| i.checked_add(1))),
        revision: revision(ctx, "GetEvent", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}

/// Matching events newer than the caller's newest, and the new head.
pub fn tail_events(
    ctx: &ActivityContext<'_>,
    req: &TailEventsRequest,
) -> Result<TailEventsResponse, ActivityError> {
    let lens = resolve_lens(req.lens.as_option(), ctx)?;
    check_exact(ctx, ctx.source.estimate(&lens.scan(1))?)?;
    let rows: Vec<ActivityRow> = ctx
        .source
        .scan(&lens.scan(1))?
        .into_iter()
        .filter(|r| lens.matches(r))
        .collect();
    let head = rows.iter().max_by(|a, b| key(a).cmp(&key(b)));
    let new_count = match req.since.as_option() {
        Some(since) => {
            let (ms, id) = cursor_key(since)?;
            let anchor = (ms, id.as_str());
            rows.iter().filter(|r| key(r) > anchor).count()
        }
        None => 0,
    };
    Ok(TailEventsResponse {
        head: head.map(cursor).into(),
        new_count: u64::try_from(new_count).unwrap_or(u64::MAX),
        min_interval_ms: ctx.limits.tail_min_interval_ms,
        revision: revision(ctx, "TailEvents", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}

/// Values of a filterable field starting with `prefix`, most frequent first.
pub fn suggest_values(
    ctx: &ActivityContext<'_>,
    req: &SuggestValuesRequest,
) -> Result<SuggestValuesResponse, ActivityError> {
    let spec = check_field_use(&req.field, FieldUse::Suggest)?;
    let lens = resolve_lens(req.lens.as_option(), ctx)?;
    let rate = sample_rate(ctx, ctx.source.estimate(&lens.scan(1))?)?;
    let prefix = req.prefix.to_lowercase();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for row in ctx.source.scan(&lens.scan(rate))? {
        if !lens.matches(&row) {
            continue;
        }
        let Some(value) = row.value(&spec.name) else {
            continue;
        };
        let wire = wire_value(spec, &value);
        if !wire.is_empty() && wire.to_lowercase().starts_with(&prefix) {
            let slot = counts.entry(wire).or_default();
            *slot = slot.saturating_add(sample_weight(&row, rate));
        }
    }
    let mut ranked: Vec<(String, u64)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let limit = bounded(
        req.limit,
        ctx.limits.suggest_limit_default,
        ctx.limits.suggest_limit_max,
    );
    Ok(SuggestValuesResponse {
        values: ranked.into_iter().take(limit).map(|(v, _)| v).collect(),
        coverage: coverage(ctx, &lens, rate, CoverageSource::Raw)?.into(),
        ..Default::default()
    })
}
