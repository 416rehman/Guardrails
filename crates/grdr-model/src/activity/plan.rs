// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Planning: refusals before any data is read, sampling, roll-up routing and Coverage.

#[cfg(feature = "runtime")]
use grdr_proto::common::{
    CouldNotLookReason, Coverage, CoverageComplete, CoverageCouldNotLook, CoverageGap,
    CoverageLaggingAfter, CoveragePartial, CoverageSampled, CoverageSource, RevisionMeta,
    RollupGrain, coverage,
};
use grdr_proto::common::{FacetVisibility, Grouping};
#[cfg(feature = "runtime")]
use jiff::Timestamp;

use super::error::{
    ActivityError, CODE_ACTIVITY_CONTENT_REFUSED, CODE_ACTIVITY_INVALID_FIELD,
    CODE_ACTIVITY_PERSON_REFUSED,
};
#[cfg(feature = "runtime")]
use super::error::{ActivityErrorKind, CODE_ACTIVITY_TOO_LARGE};
#[cfg(feature = "runtime")]
use super::lens::{ResolvedLens, TimeWindow};
use super::registry::{FieldCapability, RegistryField, registry};
#[cfg(feature = "runtime")]
use super::source::{ActivityContext, ReadAudience};
#[cfg(feature = "runtime")]
use crate::aip_filter::FilterExpr;

#[cfg(feature = "runtime")]
const SECS_PER_HOUR: u64 = 3_600;
#[cfg(feature = "runtime")]
const SECS_PER_DAY: u64 = 86_400;
/// A partial answer read one of the two stretches a window splits into: the part the source
/// holds, and the part it reports as a gap.
#[cfg(feature = "runtime")]
const PARTIAL_ANSWERED: u32 = 1;
#[cfg(feature = "runtime")]
const PARTIAL_TOTAL: u32 = 2;

/// What a read does with a field; each use has its own allowlist in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldUse {
    GroupBy,
    Compare,
    Facet,
    Sort,
    Suggest,
}

/// One count a read may return. `raw` is the events actually read, never the sampled weight,
/// so a single sampled event can never pass the threshold by weight alone.
#[cfg(feature = "runtime")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Cell {
    pub raw: u64,
    /// Not returned at all (beyond the top K), but recoverable as a remainder.
    pub withheld: bool,
    pub suppressed: bool,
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
            Self::Sort => f.supports(FieldCapability::Sortable),
            Self::Suggest => f.supports(FieldCapability::Filterable),
        }
    }
}

#[cfg(feature = "runtime")]
impl Cell {
    pub(super) fn shown(&self) -> bool {
        !self.withheld && !self.suppressed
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
    if spec.is_person() {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_PERSON_REFUSED,
            format!(
                "`{field}` identifies a person and cannot be {}.",
                use_.verb()
            ),
            "Filter on the person instead, or group by device or agent.",
        ));
    }
    if spec.is_content() {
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

/// Refuses an exact read, which loads and orders every matching event, above the interactive
/// scan budget: it cannot sample its way under it (P10).
#[cfg(feature = "runtime")]
pub(super) fn check_exact(ctx: &ActivityContext<'_>, estimate: u64) -> Result<(), ActivityError> {
    refuse_above(estimate, ctx.limits.interactive_scan_rows)
}

/// Refuses a read whose estimated size is above `limit`, before it scans.
#[cfg(feature = "runtime")]
fn refuse_above(estimate: u64, limit: u64) -> Result<(), ActivityError> {
    if estimate > limit {
        return Err(ActivityError::new(
            ActivityErrorKind::ResourceExhausted,
            CODE_ACTIVITY_TOO_LARGE,
            format!(
                "This read covers about {estimate} events, more than an interactive read may scan."
            ),
            "Narrow the range or the filter.",
        ));
    }
    Ok(())
}

/// One Allow event in N to read so the scan fits the interactive budget; refuses reads
/// above the background threshold with their estimated size.
#[cfg(feature = "runtime")]
pub(super) fn sample_rate(ctx: &ActivityContext<'_>, estimate: u64) -> Result<u32, ActivityError> {
    let limits = ctx.limits;
    refuse_above(estimate, limits.background_threshold_rows)?;
    if estimate <= limits.interactive_scan_rows {
        return Ok(1);
    }
    let rate = estimate.div_ceil(limits.interactive_scan_rows.max(1));
    Ok(u32::try_from(rate)
        .unwrap_or(u32::MAX)
        .min(limits.sample_rate_max))
}

#[cfg(feature = "runtime")]
fn grain_secs(grain: RollupGrain) -> u64 {
    match grain {
        RollupGrain::Day => SECS_PER_DAY,
        RollupGrain::Hour | RollupGrain::Unspecified => SECS_PER_HOUR,
    }
}

#[cfg(feature = "runtime")]
fn served_at(field: &RegistryField, grain: RollupGrain) -> bool {
    matches!(
        (field.rollup, grain),
        (RollupGrain::Hour, RollupGrain::Hour | RollupGrain::Day)
            | (RollupGrain::Day, RollupGrain::Day)
    )
}

#[cfg(feature = "runtime")]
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
#[cfg(feature = "runtime")]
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

#[cfg(feature = "runtime")]
fn rfc3339(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

#[cfg(feature = "runtime")]
fn gap_span(gap: &CoverageGap) -> Option<(i64, i64)> {
    let ms = |raw: &str| raw.parse::<Timestamp>().ok().map(|t| t.as_millisecond());
    Some((ms(&gap.start_time)?, ms(&gap.end_time)?))
}

/// True when the gaps leave no part of `window` readable.
#[cfg(feature = "runtime")]
fn gaps_cover(gaps: &[CoverageGap], window: &TimeWindow) -> bool {
    let mut spans: Vec<(i64, i64)> = gaps.iter().filter_map(gap_span).collect();
    spans.sort_unstable();
    let mut reached = window.start_ms;
    for (start, end) in spans {
        if start > reached {
            break;
        }
        reached = reached.max(end);
    }
    reached >= window.end_ms
}

/// Coverage of a read over `lens` at `sample_rate` from `source`.
#[cfg(feature = "runtime")]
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
            reason: CouldNotLookReason::Retention.into(),
            missing_events: 0,
            ..Default::default()
        });
    }
    let read = lens.scan(1).window;
    let source_gaps = if read.end_ms > read.start_ms {
        ctx.source.gaps(&read)?
    } else {
        Vec::new()
    };
    let lag = ctx
        .source
        .lagging_after_ms()
        .filter(|t| lens.window.contains(*t));
    let state = if lens.window.end_ms <= floor {
        coverage::State::from(CoverageCouldNotLook {
            reason: CouldNotLookReason::Retention.into(),
            ..Default::default()
        })
    } else if gaps_cover(&source_gaps, &read) {
        coverage::State::from(CoverageCouldNotLook {
            reason: source_gaps.first().map_or(0.into(), |g| g.reason),
            ..Default::default()
        })
    } else if !gaps.is_empty() || !source_gaps.is_empty() {
        coverage::State::from(CoveragePartial {
            answered: PARTIAL_ANSWERED,
            total: PARTIAL_TOTAL,
            ..Default::default()
        })
    } else if sample_rate > 1 {
        coverage::State::from(CoverageSampled {
            rate: sample_rate,
            ..Default::default()
        })
    } else if let Some(t) = lag {
        coverage::State::from(CoverageLaggingAfter {
            time: rfc3339(t),
            ..Default::default()
        })
    } else {
        coverage::State::from(CoverageComplete::default())
    };
    gaps.extend(source_gaps);
    Ok(Coverage {
        state: Some(state),
        source: source.into(),
        gaps,
        ..Default::default()
    })
}

/// The Coverage source a roll-up grain reports.
#[cfg(feature = "runtime")]
pub(super) fn grain_source(grain: Option<RollupGrain>) -> CoverageSource {
    match grain {
        Some(RollupGrain::Hour) => CoverageSource::RollupHour,
        Some(RollupGrain::Day) => CoverageSource::RollupDay,
        Some(RollupGrain::Unspecified) | None => CoverageSource::Raw,
    }
}

/// Revision of a read: the source revision, keyed by the request so caches never mix reads.
#[cfg(feature = "runtime")]
pub(super) fn revision(ctx: &ActivityContext<'_>, method: &str, seed: &[u8]) -> RevisionMeta {
    let hwm = ctx.source.revision();
    let mut material = format!("{method}\0{hwm}\0").into_bytes();
    material.extend_from_slice(seed);
    RevisionMeta {
        etag: format!("W/\"{}\"", grdr_crypto::sha256_hex(&material)),
        high_water_mark: hwm,
        ..Default::default()
    }
}

/// A requested size bounded by the operator's default and maximum.
#[cfg(feature = "runtime")]
pub(super) fn bounded(requested: u32, default: u32, max: u32) -> usize {
    let n = if requested == 0 {
        default
    } else {
        requested.min(max)
    };
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Hides person-linked cells smaller than the operator's threshold, then hides the smallest shown
/// cells until everything not shown (suppressed, or withheld beyond the top K) adds up to 0 or
/// at least the threshold, so no hidden count can be recovered by subtracting the shown ones
/// from a total another read returns. Returns whether it hid anything. Nothing is hidden from a
/// person reading their own activity.
#[cfg(feature = "runtime")]
pub(super) fn suppress_cells(
    ctx: &ActivityContext<'_>,
    person_linked: bool,
    cells: &mut [Cell],
) -> bool {
    if !person_linked || ctx.privacy.audience == ReadAudience::Owner {
        return false;
    }
    let min = u64::from(ctx.limits.small_group_min);
    let mut changed = false;
    for cell in cells.iter_mut() {
        if cell.shown() && cell.raw > 0 && cell.raw < min {
            cell.suppressed = true;
            changed = true;
        }
    }
    loop {
        let hidden = cells
            .iter()
            .filter(|c| !c.shown())
            .map(|c| c.raw)
            .fold(0, u64::saturating_add);
        if hidden == 0 || hidden >= min {
            return changed;
        }
        let smallest = cells
            .iter_mut()
            .filter(|c| c.shown() && c.raw > 0)
            .min_by_key(|c| c.raw);
        match smallest {
            Some(cell) => {
                cell.suppressed = true;
                changed = true;
            }
            None => return changed,
        }
    }
}
