// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message;
use grdr_proto::api::activity::{
    GetSessionSummaryRequest, GetSessionSummaryResponse, Lens, ListSessionEventsRequest,
    ListSessionEventsResponse, PageDirection, SessionMarker, SessionMarkerKind, TurnIndexEntry,
    VerdictCount, list_session_events_request::Anchor,
};
use grdr_proto::common::{Coverage, CoverageSource, SessionSummary, Verdict};

use super::error::ActivityError;
use super::lens::{ResolvedLens, TimeWindow, cursor_time, parse_lens_filter, resolve_lens};
use super::plan::{bounded, check_exact, coverage, revision};
use super::read_events::{cursor, session_rows};
use super::row::ActivityRow;
use super::source::ActivityContext;

fn count<T>(items: impl Iterator<Item = T>) -> u64 {
    u64::try_from(items.count()).unwrap_or(u64::MAX)
}

pub(super) fn session_lens(ctx: &ActivityContext<'_>, rows: &[ActivityRow]) -> ResolvedLens {
    let start = rows.first().map_or(ctx.now_ms, |r| r.observed_ms);
    let end = rows
        .last()
        .map_or(ctx.now_ms, |r| r.observed_ms)
        .saturating_add(1);
    ResolvedLens {
        window: TimeWindow {
            start_ms: start,
            end_ms: end,
        },
        device_id: None,
        filter: None,
        retention_floor_ms: ctx.retention_floor_ms(),
        pins_person: true,
    }
}

fn marker_kind(row: &ActivityRow) -> Option<SessionMarkerKind> {
    let verdict = row.event.verdict.as_known().unwrap_or(Verdict::Unspecified);
    if verdict == Verdict::Deny {
        Some(SessionMarkerKind::Block)
    } else if verdict == Verdict::StepUp {
        Some(SessionMarkerKind::Ask)
    } else if row.event.watch_hit {
        Some(SessionMarkerKind::WatchHit)
    } else if row.event.finding_linked {
        Some(SessionMarkerKind::Finding)
    } else {
        None
    }
}

fn header(id: &str, rows: &[ActivityRow]) -> SessionSummary {
    let verdict = |v: Verdict| count(rows.iter().filter(|r| r.event.verdict == v));
    let turns: BTreeSet<u32> = rows.iter().map(|r| r.event.turn_index).collect();
    SessionSummary {
        id: id.to_owned(),
        device_id: rows
            .first()
            .map(|r| r.event.device_id.clone())
            .unwrap_or_default(),
        agent_name: rows
            .first()
            .map(|r| r.event.agent_name.clone())
            .unwrap_or_default(),
        turn_count: u64::try_from(turns.len()).unwrap_or(u64::MAX),
        started_at: rows
            .first()
            .map(|r| r.event.observed_time.clone())
            .unwrap_or_default(),
        last_activity: rows
            .last()
            .map(|r| r.event.observed_time.clone())
            .unwrap_or_default(),
        total_actions: count(rows.iter()),
        blocked_count: verdict(Verdict::Deny),
        step_up_count: verdict(Verdict::StepUp),
        watch_hits: count(rows.iter().filter(|r| r.event.watch_hit)),
        ..SessionSummary::default()
    }
}

/// A session's header, turn index, Verdict counts, markers and time bounds.
pub fn get_session_summary(
    ctx: &ActivityContext<'_>,
    req: &GetSessionSummaryRequest,
) -> Result<GetSessionSummaryResponse, ActivityError> {
    let rows = session_rows(ctx, &req.id)?;
    if rows.is_empty() {
        return Err(ActivityError::not_found("session"));
    }
    let mut session = header(&req.id, &rows);
    ctx.source.decorate_session(&mut session);
    if ctx.pseudonymous() {
        session.user_id = None;
    }
    let mut turns: BTreeMap<u32, (String, u64)> = BTreeMap::new();
    let mut verdicts: BTreeMap<i32, u64> = BTreeMap::new();
    for row in &rows {
        let turn = turns
            .entry(row.event.turn_index)
            .or_insert_with(|| (row.event.observed_time.clone(), 0));
        turn.1 = turn.1.saturating_add(1);
        let v = verdicts.entry(row.event.verdict.to_i32()).or_default();
        *v = v.saturating_add(1);
    }
    let max_markers = usize::try_from(ctx.limits.session_markers_max).unwrap_or(usize::MAX);
    let markers = rows
        .iter()
        .filter_map(|r| {
            marker_kind(r).map(|kind| SessionMarker {
                kind: kind.into(),
                time: r.event.observed_time.clone(),
                event_id: r.event.event_id.clone(),
                ..Default::default()
            })
        })
        .take(max_markers)
        .collect();
    Ok(GetSessionSummaryResponse {
        start_time: session.started_at.clone(),
        end_time: session.last_activity.clone(),
        session: session.into(),
        turns: turns
            .into_iter()
            .map(
                |(turn_index, (first_event_time, event_count))| TurnIndexEntry {
                    turn_index,
                    first_event_time,
                    event_count,
                    ..Default::default()
                },
            )
            .collect(),
        verdicts: verdicts
            .into_iter()
            .map(|(verdict, count)| VerdictCount {
                verdict: verdict.into(),
                count,
                ..Default::default()
            })
            .collect(),
        markers,
        coverage: coverage(ctx, &session_lens(ctx, &rows), 1, CoverageSource::Raw)?.into(),
        revision: revision(ctx, "GetSessionSummary", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}

fn slice_window(bound: usize, size: usize, len: usize, backward: bool) -> (usize, usize) {
    if backward {
        (bound.saturating_sub(size), bound)
    } else {
        (bound, bound.saturating_add(size).min(len))
    }
}

/// A page of a session's events from an anchor, in time order.
///
/// Applies `lens.filter` within the session; `lens.scope` and `lens.window` are ignored as
/// documented on `ListSessionEventsRequest` because the session identifier fixes both bounds.
/// Event-id anchors are strictly exclusive pagination cursors in both directions (matching
/// `before` and `after`), whereas turn and timestamp anchors partition at `< target` when paging
/// backward and `>= target` when paging forward.
pub fn list_session_events(
    ctx: &ActivityContext<'_>,
    req: &ListSessionEventsRequest,
) -> Result<ListSessionEventsResponse, ActivityError> {
    let filter = parse_lens_filter(ctx, req.lens.as_option().map_or("", |l| l.filter.as_str()))?;
    let all = session_rows(ctx, &req.id)?;
    if all.is_empty() {
        return Err(ActivityError::not_found("session"));
    }
    let rows: Vec<&ActivityRow> = all
        .iter()
        .filter(|r| {
            filter
                .as_ref()
                .is_none_or(|f| crate::aip_filter::eval_filter(f, *r))
        })
        .collect();
    let backward = req.direction == PageDirection::Backward;
    let size = bounded(
        req.page_size,
        ctx.limits.page_size_default,
        ctx.limits.page_size_max,
    );
    let (start, end) = match &req.anchor {
        None => slice_window(
            if backward { rows.len() } else { 0 },
            size,
            rows.len(),
            backward,
        ),
        Some(Anchor::EventId(id)) => {
            let pos = rows
                .iter()
                .position(|r| &r.event.event_id == id)
                .ok_or_else(|| ActivityError::not_found("event in this session"))?;
            let bound = if backward {
                pos
            } else {
                pos.saturating_add(1).min(rows.len())
            };
            slice_window(bound, size, rows.len(), backward)
        }
        Some(Anchor::TurnIndex(turn)) => {
            let bound = rows
                .iter()
                .position(|r| r.event.turn_index >= *turn)
                .unwrap_or(rows.len());
            slice_window(bound, size, rows.len(), backward)
        }
        Some(Anchor::Time(t)) => {
            let ms = cursor_time(t)?;
            let bound = rows
                .iter()
                .position(|r| r.observed_ms >= ms)
                .unwrap_or(rows.len());
            slice_window(bound, size, rows.len(), backward)
        }
    };
    let page = rows.get(start..end).unwrap_or_default();
    Ok(ListSessionEventsResponse {
        events: page.iter().map(|r| ctx.present(r)).collect(),
        before: (start > 0)
            .then(|| page.first().map(|r| cursor(r)))
            .flatten()
            .into(),
        after: (end < rows.len())
            .then(|| page.last().map(|r| cursor(r)))
            .flatten()
            .into(),
        coverage: coverage(ctx, &session_lens(ctx, &all), 1, CoverageSource::Raw)?.into(),
        revision: revision(ctx, "ListSessionEvents", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}

/// Matching events per session under a Lens, for `ListSessions` with a Lens.
pub fn session_match_counts(
    ctx: &ActivityContext<'_>,
    lens: &Lens,
) -> Result<(BTreeMap<String, u64>, Coverage), ActivityError> {
    // A sampled read would drop sessions that only allowed actions from the list, so this read
    // is exact and refused above the interactive scan budget instead.
    let resolved = resolve_lens(Some(lens), ctx)?;
    check_exact(ctx, ctx.source.estimate(&resolved.scan(1))?)?;
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for row in ctx
        .source
        .scan(&resolved.scan(1))?
        .iter()
        .filter(|r| resolved.matches(r))
    {
        let slot = out.entry(row.event.session_id.clone()).or_default();
        *slot = slot.saturating_add(1);
    }
    Ok((out, coverage(ctx, &resolved, 1, CoverageSource::Raw)?))
}
