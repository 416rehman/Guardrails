// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_proto::api::activity::{
    CompareEventsRequest, CompareEventsResponse, DimensionComparison, EventPattern,
    ListEventPatternsRequest, ListEventPatternsResponse, ValueShare, VerdictCount,
};
use grdr_proto::common::{Coverage, CoverageSource, CoverageState, Grouping};
use prost::Message;

use super::error::ActivityError;
use super::lens::{ResolvedLens, resolve_lens};
use super::plan::{
    Cell, FieldUse, bounded, check_field_use, coverage, revision, sample_rate, suppress_cells,
};
use super::registry::{RegistryField, registry};
use super::row::{ActivityRow, wire_value};
use super::source::{ActivityContext, Capability, sample_weight};

const PPM: u64 = 1_000_000;

fn read(
    ctx: &ActivityContext<'_>,
    lens: &ResolvedLens,
) -> Result<(Vec<(ActivityRow, u64)>, u32), ActivityError> {
    let rate = sample_rate(ctx, ctx.source.estimate(&lens.scan(1))?)?;
    let rows = ctx
        .source
        .scan(&lens.scan(rate))?
        .into_iter()
        .filter(|r| lens.matches(r))
        .map(|r| {
            let w = sample_weight(&r, rate);
            (r, w)
        })
        .collect();
    Ok((rows, rate))
}

fn exactness(c: &Coverage) -> u8 {
    match c.state {
        Some(CoverageState::CouldNotLook(_)) => 4,
        Some(CoverageState::Partial(_)) => 3,
        Some(CoverageState::Sampled(_)) => 2,
        Some(CoverageState::LaggingAfter(_)) => 1,
        Some(CoverageState::Complete(_)) | None => 0,
    }
}

/// The less exact of two Coverages, with the gaps of both.
fn least_exact(a: Coverage, b: Coverage) -> Coverage {
    let mut gaps = a.gaps.clone();
    gaps.extend(b.gaps.iter().cloned());
    let mut out = if exactness(&b) > exactness(&a) { b } else { a };
    out.gaps = gaps;
    out
}

fn share(count: u64, total: u64) -> u32 {
    let ppm = count.saturating_mul(PPM).checked_div(total).unwrap_or(0);
    u32::try_from(ppm).unwrap_or(u32::MAX)
}

/// Weighted and raw event counts per value of `field`.
fn counts(rows: &[(ActivityRow, u64)], field: &RegistryField) -> BTreeMap<String, (u64, u64)> {
    let mut out: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for (row, weight) in rows {
        let value = row
            .value(&field.name)
            .map(|v| wire_value(field, &v))
            .unwrap_or_default();
        let slot = out.entry(value).or_default();
        slot.0 = slot.0.saturating_add(*weight);
        slot.1 = slot.1.saturating_add(1);
    }
    out
}

/// Values hidden on either side: each side's totals are returned, so each side is suppressed
/// with its complement, and a value hidden on one side is hidden on both.
fn hidden_values(ctx: &ActivityContext<'_>, person_linked: bool, raws: &[(u64, u64)]) -> Vec<bool> {
    let cell = |raw: u64| Cell {
        raw,
        ..Cell::default()
    };
    let mut sel: Vec<Cell> = raws.iter().map(|(s, _)| cell(*s)).collect();
    let mut base: Vec<Cell> = raws.iter().map(|(_, b)| cell(*b)).collect();
    loop {
        let changed_sel = suppress_cells(ctx, person_linked, &mut sel);
        let changed_base = suppress_cells(ctx, person_linked, &mut base);
        let mut synced = false;
        for (s, b) in sel.iter_mut().zip(base.iter_mut()) {
            if s.suppressed != b.suppressed {
                s.suppressed = true;
                b.suppressed = true;
                synced = true;
            }
        }
        if !(changed_sel || changed_base || synced) {
            return sel.iter().map(|c| c.suppressed).collect();
        }
    }
}

fn total(rows: &[(ActivityRow, u64)]) -> u64 {
    rows.iter().map(|(_, w)| *w).fold(0, u64::saturating_add)
}

fn dimensions(req: &CompareEventsRequest) -> Result<Vec<&'static RegistryField>, ActivityError> {
    if req.dimensions.is_empty() {
        let reg = registry()?;
        return Ok(reg
            .fields
            .iter()
            .filter(|f| {
                f.bubbleup && f.grouping != Grouping::Unspecified && !f.person && !f.content
            })
            .collect());
    }
    req.dimensions
        .iter()
        .map(|d| check_field_use(d, FieldUse::Compare))
        .collect()
}

/// Ranks dimensions by how far the selection's distribution is from the baseline's.
pub fn compare_events(
    ctx: &ActivityContext<'_>,
    req: &CompareEventsRequest,
) -> Result<CompareEventsResponse, ActivityError> {
    let fields = dimensions(req)?;
    if !ctx.source.supports(Capability::Compare) {
        return Err(ActivityError::unavailable("CompareEvents"));
    }
    let selection = resolve_lens(req.selection.as_ref(), ctx)?;
    let baseline = resolve_lens(req.baseline.as_ref(), ctx)?;
    let (sel_rows, sel_rate) = read(ctx, &selection)?;
    let (base_rows, base_rate) = read(ctx, &baseline)?;
    let (sel_total, base_total) = (total(&sel_rows), total(&base_rows));
    let top_k = bounded(req.top_k, ctx.limits.top_k_default, ctx.limits.top_k_max);
    let mut out = Vec::with_capacity(fields.len());
    let pins_person = selection.pins_person || baseline.pins_person;
    for field in fields {
        let sel = counts(&sel_rows, field);
        let base = counts(&base_rows, field);
        let person_linked = pins_person || field.grouping == Grouping::PersonLinked;
        let values: Vec<&String> = sel
            .keys()
            .chain(base.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let pair = |value: &String| {
            (
                sel.get(value).copied().unwrap_or_default(),
                base.get(value).copied().unwrap_or_default(),
            )
        };
        let raws: Vec<(u64, u64)> = values
            .iter()
            .map(|v| {
                let ((_, s), (_, b)) = pair(v);
                (s, b)
            })
            .collect();
        let hidden_flags = hidden_values(ctx, person_linked, &raws);
        let mut shares: Vec<(u32, ValueShare)> = values
            .into_iter()
            .zip(hidden_flags)
            .map(|(value, hidden)| {
                let ((s, _), (b, _)) = pair(value);
                let (sp, bp) = (share(s, sel_total), share(b, base_total));
                let share = ValueShare {
                    value: value.clone(),
                    selection_count: if hidden { 0 } else { s },
                    baseline_count: if hidden { 0 } else { b },
                    selection_ppm: if hidden { 0 } else { sp },
                    baseline_ppm: if hidden { 0 } else { bp },
                    suppressed: hidden,
                };
                (sp.abs_diff(bp), share)
            })
            .collect();
        let divergence = shares
            .iter()
            .map(|(d, _)| u64::from(*d))
            .fold(0, u64::saturating_add)
            .checked_div(2)
            .unwrap_or(0);
        shares.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.value.cmp(&b.1.value)));
        out.push(DimensionComparison {
            field: field.name.clone(),
            divergence_ppm: u32::try_from(divergence).unwrap_or(u32::MAX),
            values: shares.into_iter().take(top_k).map(|(_, s)| s).collect(),
        });
    }
    out.sort_by(|a, b| {
        b.divergence_ppm
            .cmp(&a.divergence_ppm)
            .then_with(|| a.field.cmp(&b.field))
    });
    Ok(CompareEventsResponse {
        dimensions: out,
        selection_total: sel_total,
        baseline_total: base_total,
        coverage: Some(least_exact(
            coverage(ctx, &selection, sel_rate, CoverageSource::Raw)?,
            coverage(ctx, &baseline, base_rate, CoverageSource::Raw)?,
        )),
        revision: Some(revision(ctx, "CompareEvents", &req.encode_to_vec())),
    })
}

#[derive(Default)]
struct PatternAcc {
    count: u64,
    verdicts: BTreeMap<i32, u64>,
    watch_hits: u64,
    first: Option<(i64, String)>,
    last: Option<(i64, String)>,
    sparkline: Vec<u64>,
}

/// Events grouped by target template, largest first.
pub fn list_event_patterns(
    ctx: &ActivityContext<'_>,
    req: &ListEventPatternsRequest,
) -> Result<ListEventPatternsResponse, ActivityError> {
    if !ctx.source.supports(Capability::Patterns) {
        return Err(ActivityError::unavailable("ListEventPatterns"));
    }
    let lens = resolve_lens(req.lens.as_ref(), ctx)?;
    let (rows, rate) = read(ctx, &lens)?;
    let points = usize::try_from(ctx.limits.sparkline_points)
        .unwrap_or(1)
        .max(1);
    let slice_ms = lens
        .window
        .length_ms()
        .checked_div(i64::try_from(points).unwrap_or(1))
        .unwrap_or(1)
        .max(1);
    let mut patterns: BTreeMap<String, PatternAcc> = BTreeMap::new();
    for (row, weight) in &rows {
        let acc = patterns
            .entry(row.event.target_template.clone())
            .or_insert_with(|| PatternAcc {
                sparkline: vec![0; points],
                ..PatternAcc::default()
            });
        acc.count = acc.count.saturating_add(*weight);
        let v = acc.verdicts.entry(row.event.verdict).or_default();
        *v = v.saturating_add(*weight);
        if row.event.watch_hit {
            acc.watch_hits = acc.watch_hits.saturating_add(*weight);
        }
        let at = (row.observed_ms, row.event.observed_time.clone());
        if acc.first.as_ref().is_none_or(|f| at.0 < f.0) {
            acc.first = Some(at.clone());
        }
        if acc.last.as_ref().is_none_or(|l| at.0 > l.0) {
            acc.last = Some(at);
        }
        let idx = row
            .observed_ms
            .saturating_sub(lens.window.start_ms)
            .checked_div(slice_ms)
            .and_then(|i| usize::try_from(i).ok())
            .unwrap_or(0)
            .min(points.saturating_sub(1));
        if let Some(slot) = acc.sparkline.get_mut(idx) {
            *slot = slot.saturating_add(*weight);
        }
    }
    let mut ranked: Vec<(String, PatternAcc)> = patterns.into_iter().collect();
    ranked.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(bounded(
        req.top_k,
        ctx.limits.top_k_default,
        ctx.limits.top_k_max,
    ));
    Ok(ListEventPatternsResponse {
        patterns: ranked
            .into_iter()
            .map(|(template, acc)| EventPattern {
                template,
                count: acc.count,
                verdict_mix: acc
                    .verdicts
                    .into_iter()
                    .map(|(verdict, count)| VerdictCount { verdict, count })
                    .collect(),
                watch_hits: acc.watch_hits,
                first_seen: acc.first.map(|f| f.1).unwrap_or_default(),
                last_seen: acc.last.map(|l| l.1).unwrap_or_default(),
                sparkline: acc.sparkline,
            })
            .collect(),
        coverage: Some(coverage(ctx, &lens, rate, CoverageSource::Raw)?),
        revision: Some(revision(ctx, "ListEventPatterns", &req.encode_to_vec())),
    })
}
