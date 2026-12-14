// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::api::activity::{Lens, activity_scope, lens};
use grdr_proto::common::Grouping;
use jiff::Timestamp;

use super::error::{
    ActivityError, CODE_ACTIVITY_CONTENT_REFUSED, CODE_ACTIVITY_INVALID_FILTER,
    CODE_ACTIVITY_INVALID_LENS, CODE_ACTIVITY_PERSON_REFUSED,
};
use super::registry::{Registry, filter_specs, registry};
use super::row::ActivityRow;
use super::source::{ActivityContext, ScanRequest};
use crate::aip_filter::{FilterError, FilterExpr, eval_filter, parse_filter};

const MS_PER_SEC: i64 = 1_000;

/// Half-open time range in milliseconds: `start_ms <= t < end_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeWindow {
    pub start_ms: i64,
    pub end_ms: i64,
}

/// A Lens checked against the registry and the organisation's retention.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedLens {
    pub window: TimeWindow,
    pub device_id: Option<String>,
    pub filter: Option<FilterExpr>,
    /// Start of retained data; the part of the window before it could not be read.
    pub retention_floor_ms: i64,
    /// True when the Lens narrows to one device, session or person, so every count it yields
    /// is person-linked and small ones are suppressed.
    pub pins_person: bool,
}

impl TimeWindow {
    pub fn contains(&self, t_ms: i64) -> bool {
        self.start_ms <= t_ms && t_ms < self.end_ms
    }

    pub fn length_ms(&self) -> i64 {
        self.end_ms.saturating_sub(self.start_ms)
    }
}

impl ResolvedLens {
    pub fn matches(&self, row: &ActivityRow) -> bool {
        self.window.contains(row.observed_ms)
            && self
                .device_id
                .as_deref()
                .is_none_or(|d| row.event.device_id == d)
            && self.filter.as_ref().is_none_or(|f| eval_filter(f, row))
    }

    /// The same Lens without the filter's top-level terms on `field` (facet `exclude_own`).
    pub fn without_field(&self, field: &str) -> Self {
        Self {
            filter: self.filter.clone().and_then(|f| drop_field_terms(f, field)),
            ..self.clone()
        }
    }

    /// The scan this Lens needs, reading the retained part of the window only.
    pub fn scan(&self, sample_rate: u32) -> ScanRequest {
        ScanRequest {
            window: TimeWindow {
                start_ms: self.window.start_ms.max(self.retention_floor_ms),
                end_ms: self.window.end_ms,
            },
            device_id: self.device_id.clone(),
            session_id: None,
            sample_rate,
        }
    }
}

fn mentions_any(expr: &FilterExpr, pick: &dyn Fn(&str) -> bool) -> bool {
    match expr {
        FilterExpr::And(a, b) | FilterExpr::Or(a, b) => {
            mentions_any(a, pick) || mentions_any(b, pick)
        }
        FilterExpr::Not(inner) => mentions_any(inner, pick),
        FilterExpr::Compare { field, .. } => pick(field),
    }
}

fn mentions(expr: &FilterExpr, field: &str) -> bool {
    mentions_any(expr, &|f| f == field)
}

/// True when the filter names a person field or a person-linked key.
fn pins_person(reg: &Registry, expr: &FilterExpr) -> bool {
    mentions_any(expr, &|f| {
        reg.field(f)
            .is_some_and(|spec| spec.is_person() || spec.grouping == Grouping::PersonLinked)
    })
}

fn drop_field_terms(expr: FilterExpr, field: &str) -> Option<FilterExpr> {
    match expr {
        FilterExpr::And(a, b) => match (drop_field_terms(*a, field), drop_field_terms(*b, field)) {
            (Some(a), Some(b)) => Some(FilterExpr::And(Box::new(a), Box::new(b))),
            (one, None) | (None, one) => one,
        },
        other if mentions(&other, field) => None,
        other => Some(other),
    }
}

fn parse_time(raw: &str, which: &str) -> Result<i64, ActivityError> {
    raw.parse::<Timestamp>()
        .map(|t| t.as_millisecond())
        .map_err(|_| {
            ActivityError::invalid(
                CODE_ACTIVITY_INVALID_LENS,
                format!("The {which} time is not an RFC 3339 timestamp."),
                "Send times such as 2026-12-05T09:00:00Z.",
            )
        })
}

fn secs_to_ms(secs: u64) -> i64 {
    i64::try_from(secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(MS_PER_SEC)
}

fn resolve_window(
    lens: Option<&Lens>,
    ctx: &ActivityContext<'_>,
) -> Result<TimeWindow, ActivityError> {
    let retention_ms = secs_to_ms(ctx.limits.retention_secs);
    let window = match lens.and_then(|l| l.window.as_ref()) {
        None => TimeWindow {
            start_ms: ctx
                .now_ms
                .saturating_sub(secs_to_ms(ctx.limits.default_range_secs)),
            end_ms: ctx.now_ms,
        },
        Some(lens::Window::RelativeWindow(rel)) => {
            if rel.seconds == 0 {
                return Err(ActivityError::invalid(
                    CODE_ACTIVITY_INVALID_LENS,
                    "The relative window is empty.",
                    "Send a window of at least one second.",
                ));
            }
            TimeWindow {
                start_ms: ctx.now_ms.saturating_sub(secs_to_ms(rel.seconds)),
                end_ms: ctx.now_ms,
            }
        }
        Some(lens::Window::TimeRange(range)) => TimeWindow {
            start_ms: parse_time(&range.start_time, "start")?,
            end_ms: parse_time(&range.end_time, "end")?,
        },
    };
    if window.end_ms <= window.start_ms {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_LENS,
            "The range ends before it starts.",
            "Send an end time after the start time.",
        ));
    }
    if window.length_ms() > retention_ms {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_LENS,
            format!(
                "The range is longer than the {} days this organisation keeps.",
                ctx.limits.retention_secs.checked_div(86_400).unwrap_or(0)
            ),
            "Narrow the range to the retention period.",
        ));
    }
    Ok(window)
}

fn filter_error(err: FilterError) -> ActivityError {
    if let FilterError::UnknownField(field) = &err
        && registry()
            .ok()
            .and_then(|reg| reg.field(field))
            .is_some_and(|f| f.is_content())
    {
        return ActivityError::invalid(
            CODE_ACTIVITY_CONTENT_REFUSED,
            format!("`{field}` holds captured content and cannot be filtered here."),
            "Search captured content in Hunt, under a content grant.",
        );
    }
    ActivityError::invalid(
        CODE_ACTIVITY_INVALID_FILTER,
        err.to_string(),
        "Use an AIP-160 filter over the fields GetActivitySchema lists as filterable.",
    )
}

/// Parses a Lens filter over the registry's filterable fields, within the filter bounds. Where
/// the organisation shows people as pseudonyms, a filter on a person field is refused here,
/// before any data is read.
pub(super) fn parse_lens_filter(
    ctx: &ActivityContext<'_>,
    raw: &str,
) -> Result<Option<FilterExpr>, ActivityError> {
    let reg = registry()?;
    let filter = parse_filter(raw, &filter_specs(reg), ctx.filter_limits).map_err(filter_error)?;
    if ctx.pseudonymous()
        && let Some(expr) = &filter
        && mentions_any(expr, &|f| reg.field(f).is_some_and(|spec| spec.is_person()))
    {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_PERSON_REFUSED,
            "This organisation shows people as pseudonyms, so a filter cannot name a person.",
            "Filter by device, session or agent instead.",
        ));
    }
    Ok(filter)
}

/// Checks a Lens and fixes its window against the read time and retention.
pub fn resolve_lens(
    lens: Option<&Lens>,
    ctx: &ActivityContext<'_>,
) -> Result<ResolvedLens, ActivityError> {
    let reg = registry()?;
    let window = resolve_window(lens, ctx)?;
    let device_id = match lens
        .and_then(|l| l.scope.as_option())
        .and_then(|s| s.kind.as_ref())
    {
        Some(activity_scope::Kind::Device(d)) if d.device_id.trim().is_empty() => {
            return Err(ActivityError::invalid(
                CODE_ACTIVITY_INVALID_LENS,
                "The device scope names no device.",
                "Send a device identifier, or scope the read to the organisation.",
            ));
        }
        Some(activity_scope::Kind::Device(d)) => Some(d.device_id.clone()),
        Some(activity_scope::Kind::Organisation(_)) | None => None,
    };
    let filter = parse_lens_filter(ctx, lens.map_or("", |l| l.filter.as_str()))?;
    let pins_person = device_id.is_some() || filter.as_ref().is_some_and(|f| pins_person(reg, f));
    Ok(ResolvedLens {
        window,
        device_id,
        filter,
        retention_floor_ms: ctx.retention_floor_ms(),
        pins_person,
    })
}

/// Parses an RFC 3339 cursor or anchor time.
pub(super) fn cursor_time(raw: &str) -> Result<i64, ActivityError> {
    parse_time(raw, "cursor")
}
