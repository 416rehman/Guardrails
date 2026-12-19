// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message;
use grdr_proto::api::activity::{
    CompareEventsRequest, CompareEventsResponse, DimensionComparison, EventPattern,
    ListEventPatternsRequest, ListEventPatternsResponse, ValueShare, VerdictCount,
};
use grdr_proto::common::{Coverage, CoverageSource, Grouping, coverage};

use super::error::ActivityError;
use super::lens::{ResolvedLens, resolve_lens};
use super::plan::{
    Cell, FieldUse, bounded, check_field_use, coverage, revision, sample_rate, suppress_cells,
};
use super::registry::{FieldCapability, RegistryField, registry};
use super::row::{ActivityRow, wire_value};
use super::source::{ActivityContext, Capability, ReadAudience, sample_weight};

const PPM: u64 = 1_000_000;

/// One value with its weighted and raw event counts in the selection and the baseline.
type ValueCounts<'a> = (&'a String, (u64, u64), (u64, u64));

/// One pattern's weighted counts, each beside the events actually read.
#[derive(Default)]
struct PatternAcc {
    count: u64,
    raw: u64,
    verdicts: BTreeMap<i32, (u64, u64)>,
    watch_hits: (u64, u64),
    first: Option<(i64, String)>,
    last: Option<(i64, String)>,
    sparkline: Vec<(u64, u64)>,
}

fn suppress_total(ctx: &ActivityContext<'_>, pins_person: bool, raw: u64, weighted: u64) -> u64 {
    if pins_person
        && ctx.privacy.audience != ReadAudience::Owner
        && raw < u64::from(ctx.limits.small_group_min)
    {
        0
    } else {
        weighted
    }
}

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
    match c.state.as_ref() {
        Some(coverage::State::CouldNotLook(_)) => 4,
        Some(coverage::State::Partial(_)) => 3,
        Some(coverage::State::Sampled(_)) => 2,
        Some(coverage::State::LaggingAfter(_)) => 1,
        Some(coverage::State::Complete(_)) | None => 0,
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
/// with its complement, and a value hidden on one side is hidden on both. `withheld` marks the
/// values cut off by the top K, which count toward each side's hidden remainder and, on a
/// person-linked read, are hidden too.
fn hidden_values(
    ctx: &ActivityContext<'_>,
    person_linked: bool,
    raws: &[(u64, u64)],
    withheld: &[bool],
) -> Vec<bool> {
    let cell = |raw: u64, withheld: bool| Cell {
        raw,
        withheld,
        suppressed: false,
    };
    let mut sel: Vec<Cell> = raws
        .iter()
        .zip(withheld)
        .map(|((s, _), w)| cell(*s, *w))
        .collect();
    let mut base: Vec<Cell> = raws
        .iter()
        .zip(withheld)
        .map(|((_, b), w)| cell(*b, *w))
        .collect();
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
            return sel
                .iter()
                .map(|c| c.suppressed || (person_linked && c.withheld))
                .collect();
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
                f.supports(FieldCapability::Bubbleup)
                    && f.grouping != Grouping::Unspecified
                    && !f.is_person()
                    && !f.is_content()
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
    let selection = resolve_lens(req.selection.as_option(), ctx)?;
    let baseline = resolve_lens(req.baseline.as_option(), ctx)?;
    let (sel_rows, sel_rate) = read(ctx, &selection)?;
    let (base_rows, base_rate) = read(ctx, &baseline)?;
    let (sel_raw, base_raw) = (
        u64::try_from(sel_rows.len()).unwrap_or(u64::MAX),
        u64::try_from(base_rows.len()).unwrap_or(u64::MAX),
    );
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
        let mut ranked: Vec<ValueCounts<'_>> = values
            .into_iter()
            .map(|value| {
                let (s, b) = pair(value);
                (value, s, b)
            })
            .collect();
        ranked.sort_by(|a, b| {
            let diff = |(_, (s, _), (b, _)): &ValueCounts<'_>| {
                share(*s, sel_total).abs_diff(share(*b, base_total))
            };
            diff(b).cmp(&diff(a)).then_with(|| a.0.cmp(b.0))
        });
        let raws: Vec<(u64, u64)> = ranked.iter().map(|(_, s, b)| (s.1, b.1)).collect();
        let withheld: Vec<bool> = (0..ranked.len()).map(|i| i >= top_k).collect();
        let hidden_flags = hidden_values(ctx, person_linked, &raws, &withheld);
        // The hidden values count as one value, so the divergence never depends on how they
        // split between themselves.
        let (mut divergence, mut rest_sel, mut rest_base) = (0u64, 0u64, 0u64);
        let mut shares = Vec::new();
        for (((value, (s, _), (b, _)), hidden), withheld) in
            ranked.into_iter().zip(hidden_flags).zip(withheld)
        {
            let (sp, bp) = (share(s, sel_total), share(b, base_total));
            if hidden {
                rest_sel = rest_sel.saturating_add(s);
                rest_base = rest_base.saturating_add(b);
            } else {
                divergence = divergence.saturating_add(u64::from(sp.abs_diff(bp)));
            }
            if !withheld {
                shares.push(ValueShare {
                    value: value.clone(),
                    selection_count: if hidden { 0 } else { s },
                    baseline_count: if hidden { 0 } else { b },
                    selection_ppm: if hidden { 0 } else { sp },
                    baseline_ppm: if hidden { 0 } else { bp },
                    suppressed: hidden,
                    ..Default::default()
                });
            }
        }
        let rest = share(rest_sel, sel_total).abs_diff(share(rest_base, base_total));
        let divergence = divergence.saturating_add(u64::from(rest)).checked_div(2);
        shares.sort_by_key(|s| s.suppressed);
        out.push(DimensionComparison {
            field: field.name.clone(),
            divergence_ppm: u32::try_from(divergence.unwrap_or(0)).unwrap_or(u32::MAX),
            values: shares,
            ..Default::default()
        });
    }
    out.sort_by(|a, b| {
        b.divergence_ppm
            .cmp(&a.divergence_ppm)
            .then_with(|| a.field.cmp(&b.field))
    });
    Ok(CompareEventsResponse {
        dimensions: out,
        selection_total: suppress_total(ctx, pins_person, sel_raw, sel_total),
        baseline_total: suppress_total(ctx, pins_person, base_raw, base_total),
        coverage: least_exact(
            coverage(ctx, &selection, sel_rate, CoverageSource::Raw)?,
            coverage(ctx, &baseline, base_rate, CoverageSource::Raw)?,
        )
        .into(),
        revision: revision(ctx, "CompareEvents", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}

fn add(slot: &mut (u64, u64), weight: u64) {
    slot.0 = slot.0.saturating_add(weight);
    slot.1 = slot.1.saturating_add(1);
}

/// Which of `raws` a person-linked read hides, each suppressed with the rest of the pattern.
fn hidden_parts(ctx: &ActivityContext<'_>, person_linked: bool, raws: &[u64]) -> Vec<bool> {
    let mut cells: Vec<Cell> = raws
        .iter()
        .map(|raw| Cell {
            raw: *raw,
            ..Cell::default()
        })
        .collect();
    suppress_cells(ctx, person_linked, &mut cells);
    cells.iter().map(|c| c.suppressed).collect()
}

/// A listed pattern; on a person-linked read its Verdicts, watch hits and sparkline slices
/// below the threshold are hidden like any other small group.
fn shown_pattern(
    ctx: &ActivityContext<'_>,
    person_linked: bool,
    template: String,
    acc: PatternAcc,
) -> EventPattern {
    let verdict_raws: Vec<u64> = acc.verdicts.values().map(|(_, raw)| *raw).collect();
    let verdict_mix = acc
        .verdicts
        .into_iter()
        .zip(hidden_parts(ctx, person_linked, &verdict_raws))
        .filter(|(_, hidden)| !hidden)
        .map(|((verdict, (count, _)), _)| VerdictCount {
            verdict: verdict.into(),
            count,
            ..Default::default()
        })
        .collect();
    let (hits, hits_raw) = acc.watch_hits;
    let watch_hidden = hidden_parts(
        ctx,
        person_linked,
        &[hits_raw, acc.raw.saturating_sub(hits_raw)],
    );
    let slice_raws: Vec<u64> = acc.sparkline.iter().map(|(_, raw)| *raw).collect();
    let sparkline = acc
        .sparkline
        .iter()
        .zip(hidden_parts(ctx, person_linked, &slice_raws))
        .map(|((count, _), hidden)| if hidden { 0 } else { *count })
        .collect();
    EventPattern {
        template,
        count: acc.count,
        verdict_mix,
        watch_hits: if watch_hidden.first() == Some(&true) {
            0
        } else {
            hits
        },
        first_seen: acc.first.map(|f| f.1).unwrap_or_default(),
        last_seen: acc.last.map(|l| l.1).unwrap_or_default(),
        sparkline,
        suppressed: false,
        ..Default::default()
    }
}

/// Events grouped by target template, largest first.
pub fn list_event_patterns(
    ctx: &ActivityContext<'_>,
    req: &ListEventPatternsRequest,
) -> Result<ListEventPatternsResponse, ActivityError> {
    if !ctx.source.supports(Capability::Patterns) {
        return Err(ActivityError::unavailable("ListEventPatterns"));
    }
    let lens = resolve_lens(req.lens.as_option(), ctx)?;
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
                sparkline: vec![(0, 0); points],
                ..PatternAcc::default()
            });
        acc.count = acc.count.saturating_add(*weight);
        acc.raw = acc.raw.saturating_add(1);
        add(
            acc.verdicts.entry(row.event.verdict.to_i32()).or_default(),
            *weight,
        );
        if row.event.watch_hit {
            add(&mut acc.watch_hits, *weight);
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
            add(slot, *weight);
        }
    }
    let mut ranked: Vec<(String, PatternAcc)> = patterns.into_iter().collect();
    ranked.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
    let top_k = bounded(req.top_k, ctx.limits.top_k_default, ctx.limits.top_k_max);
    let mut cells: Vec<Cell> = ranked
        .iter()
        .enumerate()
        .map(|(i, (_, acc))| Cell {
            raw: acc.raw,
            withheld: i >= top_k,
            suppressed: false,
        })
        .collect();
    suppress_cells(ctx, lens.pins_person, &mut cells);
    ranked.truncate(top_k);
    Ok(ListEventPatternsResponse {
        patterns: ranked
            .into_iter()
            .zip(cells)
            .map(|((template, acc), cell)| {
                if cell.suppressed {
                    EventPattern {
                        template,
                        suppressed: true,
                        ..EventPattern::default()
                    }
                } else {
                    shown_pattern(ctx, lens.pins_person, template, acc)
                }
            })
            .collect(),
        coverage: coverage(ctx, &lens, rate, CoverageSource::Raw)?.into(),
        revision: revision(ctx, "ListEventPatterns", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}
