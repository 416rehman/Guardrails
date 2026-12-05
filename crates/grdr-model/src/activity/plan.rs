// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Planning: refusals before any data is read, sampling, roll-up routing and Coverage.

use grdr_proto::common::{
    CouldNotLookReason, Coverage, CoverageComplete, CoverageCouldNotLook, CoverageGap,
    CoverageLaggingAfter, CoverageSampled, CoverageSource, CoverageState, FacetVisibility,
    Grouping, RevisionMeta, RollupGrain,
};
use jiff::Timestamp;

use super::error::{
    ActivityError, ActivityErrorKind, CODE_ACTIVITY_CONTENT_REFUSED, CODE_ACTIVITY_INVALID_FIELD,
    CODE_ACTIVITY_PERSON_REFUSED, CODE_ACTIVITY_TOO_LARGE,
};
use super::lens::ResolvedLens;
use super::registry::{RegistryField, registry};
use super::source::ActivityContext;
use crate::aip_filter::FilterExpr;

const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_DAY: u64 = 86_400;

/// What a read does with a field; each use has its own allowlist in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldUse {
    GroupBy,
    Compare,
    Facet,
    Sort,
    Suggest,
}

impl FieldUse {
    fn verb(self) -> &'static str {
        match self {
            Self::GroupBy => "grouped by",
            Self::Compare => "compared",
            Self::Facet => "counted as a facet",
            Self::Sort => "sorted by",
            Self::Suggest => "completed",
        }
    }

    fn allows(self, f: &RegistryField) -> bool {
        match self {
            Self::GroupBy | Self::Compare => f.grouping != Grouping::Unspecified,
            Self::Facet => f.facet != FacetVisibility::Unspecified,
            Self::Sort => f.sortable,
            Self::Suggest => f.filterable,
        }
    }
}

/// Refuses person and content fields, and fields the registry does not allow for `use_`,
/// before any data is read.
pub fn check_field_use(
    field: &str,
    use_: FieldUse,
) -> Result<&'static RegistryField, ActivityError> {
    let reg = registry()?;
    let Some(spec) = reg.field(field) else {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            format!("`{field}` is not an Activity field."),
            "Use a field GetActivitySchema lists.",
        ));
    };
    if spec.person {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_PERSON_REFUSED,
            format!(
                "`{field}` identifies a person and cannot be {}.",
                use_.verb()
            ),
            "Filter on the person instead, or group by device or agent.",
        ));
    }
    if spec.content {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_CONTENT_REFUSED,
            format!(
                "`{field}` holds captured content and cannot be {}.",
                use_.verb()
            ),
            "Use target_template, or search content in Hunt under a content grant.",
        ));
    }
    if !use_.allows(spec) {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            format!("`{field}` cannot be {}.", use_.verb()),
            "Use a field GetActivitySchema marks for this use.",
        ));
    }
    Ok(spec)
}

/// One Allow event in N to read so the scan fits the interactive budget; refuses reads
/// above the background threshold with their estimated size.
pub(super) fn sample_rate(ctx: &ActivityContext<'_>, estimate: u64) -> Result<u32, ActivityError> {
    let limits = ctx.limits;
    if estimate > limits.background_threshold_rows {
        return Err(ActivityError::new(
            ActivityErrorKind::ResourceExhausted,
            CODE_ACTIVITY_TOO_LARGE,
            format!(
                "This read covers about {estimate} events, more than an interactive read may scan."
            ),
            "Narrow the range or the filter, or run it as a background hunt.",
        ));
    }
    if estimate <= limits.interactive_scan_rows {
        return Ok(1);
    }
    let rate = estimate.div_ceil(limits.interactive_scan_rows.max(1));
    Ok(u32::try_from(rate)
        .unwrap_or(u32::MAX)
        .min(limits.sample_rate_max))
}

fn grain_secs(grain: RollupGrain) -> u64 {
    match grain {
        RollupGrain::Day => SECS_PER_DAY,
        RollupGrain::Hour | RollupGrain::Unspecified => SECS_PER_HOUR,
    }
}

fn served_at(field: &RegistryField, grain: RollupGrain) -> bool {
    matches!(
        (field.rollup, grain),
        (RollupGrain::Hour, RollupGrain::Hour | RollupGrain::Day)
            | (RollupGrain::Day, RollupGrain::Day)
    )
}

fn filter_fields(expr: &FilterExpr, out: &mut Vec<String>) {
    match expr {
        FilterExpr::And(a, b) | FilterExpr::Or(a, b) => {
            filter_fields(a, out);
            filter_fields(b, out);
        }
        FilterExpr::Not(inner) => filter_fields(inner, out),
        FilterExpr::Compare { field, .. } => out.push(field.clone()),
    }
}

/// The coarsest roll-up the source keeps that every filter term and group key can use,
/// with the window and buckets aligned to it; `None` reads raw rows.
pub(super) fn rollup_grain(
    ctx: &ActivityContext<'_>,
    lens: &ResolvedLens,
    group_by: &[&RegistryField],
    interval_secs: u64,
    events_only: bool,
) -> Option<RollupGrain> {
    if !events_only || lens.device_id.is_some() {
        return None;
    }
    let reg = registry().ok()?;
    let mut keys = Vec::new();
    if let Some(filter) = &lens.filter {
        filter_fields(filter, &mut keys);
    }
    ctx.source.rollup_grains().iter().copied().find(|grain| {
        let step_ms = i64::try_from(grain_secs(*grain).saturating_mul(1_000)).unwrap_or(i64::MAX);
        let aligned = lens.window.start_ms.checked_rem(step_ms) == Some(0)
            && lens.window.end_ms.checked_rem(step_ms) == Some(0)
            && (interval_secs == 0 || interval_secs.checked_rem(grain_secs(*grain)) == Some(0));
        aligned
            && group_by.iter().all(|f| served_at(f, *grain))
            && keys
                .iter()
                .all(|k| reg.field(k).is_some_and(|f| served_at(f, *grain)))
    })
}

fn rfc3339(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

/// Coverage of a read over `lens` at `sample_rate` from `source`.
pub(super) fn coverage(
    ctx: &ActivityContext<'_>,
    lens: &ResolvedLens,
    sample_rate: u32,
    source: CoverageSource,
) -> Result<Coverage, ActivityError> {
    let floor = lens.retention_floor_ms;
    let mut gaps = Vec::new();
    if lens.window.start_ms < floor {
        gaps.push(CoverageGap {
            start_time: rfc3339(lens.window.start_ms),
            end_time: rfc3339(floor.min(lens.window.end_ms)),
            reason: CouldNotLookReason::Retention as i32,
            missing_events: 0,
        });
    }
    let read = lens.scan(1).window;
    if read.end_ms > read.start_ms {
        gaps.extend(ctx.source.gaps(&read)?);
    }
    let lag = ctx
        .source
        .lagging_after_ms()
        .filter(|t| lens.window.contains(*t));
    let state = if lens.window.end_ms <= floor {
        CoverageState::CouldNotLook(CoverageCouldNotLook {
            reason: CouldNotLookReason::Retention as i32,
        })
    } else if sample_rate > 1 {
        CoverageState::Sampled(CoverageSampled { rate: sample_rate })
    } else if let Some(t) = lag {
        CoverageState::LaggingAfter(CoverageLaggingAfter { time: rfc3339(t) })
    } else {
        CoverageState::Complete(CoverageComplete {})
    };
    Ok(Coverage {
        state: Some(state),
        source: source as i32,
        gaps,
    })
}

/// The Coverage source a roll-up grain reports.
pub(super) fn grain_source(grain: Option<RollupGrain>) -> CoverageSource {
    match grain {
        Some(RollupGrain::Hour) => CoverageSource::RollupHour,
        Some(RollupGrain::Day) => CoverageSource::RollupDay,
        Some(RollupGrain::Unspecified) | None => CoverageSource::Raw,
    }
}

/// Revision of a read: the source revision, keyed by the request so caches never mix reads.
pub(super) fn revision(ctx: &ActivityContext<'_>, method: &str, seed: &[u8]) -> RevisionMeta {
    let hwm = ctx.source.revision();
    let mut material = format!("{method}\0{hwm}\0").into_bytes();
    material.extend_from_slice(seed);
    RevisionMeta {
        etag: format!("W/\"{}\"", grdr_crypto::sha256_hex(&material)),
        high_water_mark: hwm,
    }
}

/// A requested size bounded by the operator's default and maximum.
pub(super) fn bounded(requested: u32, default: u32, max: u32) -> usize {
    let n = if requested == 0 {
        default
    } else {
        requested.min(max)
    };
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// True when a count on a person-linked key is too small to show.
pub(super) fn suppressed(ctx: &ActivityContext<'_>, person_linked: bool, count: u64) -> bool {
    person_linked && count > 0 && count < u64::from(ctx.limits.small_group_min)
}
