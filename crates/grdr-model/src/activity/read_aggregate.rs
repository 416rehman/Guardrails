// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message;
use grdr_proto::api::activity::{
    AggregateEventsRequest, AggregateEventsResponse, AggregateRow, FacetCounts, FacetValue,
    GetFacetCountsRequest, GetFacetCountsResponse, Measure, MeasureValue,
    aggregate_events_request::Bucketing,
};
use grdr_proto::common::{CoverageSource, Grouping, RollupGrain};
use jiff::Timestamp;

use super::error::{ActivityError, CODE_ACTIVITY_INVALID_FIELD};
use super::lens::{ResolvedLens, TimeWindow};
use super::plan::{
    Cell, FieldUse, bounded, check_field_use, coverage, grain_source, revision, rollup_grain,
    sample_rate, suppress_cells,
};
use super::registry::RegistryField;
use super::row::wire_value;
use super::source::{ActivityContext, RollupRow, sample_weight};
use crate::aip_filter::{FilterRecord, FilterValue, eval_filter};

const SECS_PER_MINUTE: u64 = 60;
const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_DAY: u64 = 86_400;

#[derive(Default)]
struct Acc {
    events: u64,
    /// Events read, before sampling weights; small-group suppression tests this.
    raw: u64,
    sessions: BTreeSet<String>,
    devices: BTreeSet<String>,
}

struct KeysRecord<'a>(&'a BTreeMap<String, String>);

type Buckets = BTreeMap<(i64, Vec<String>), Acc>;

/// Which aggregate cells are hidden: the totals in rank order, and every bucket by its key.
struct HiddenCells {
    totals: Vec<Cell>,
    buckets: BTreeMap<(i64, Vec<String>), Cell>,
}

impl Acc {
    fn add(&mut self, weight: u64, raw: u64, session: &str, device: &str) {
        self.events = self.events.saturating_add(weight);
        self.raw = self.raw.saturating_add(raw);
        if !session.is_empty() {
            self.sessions.insert(session.to_owned());
        }
        if !device.is_empty() {
            self.devices.insert(device.to_owned());
        }
    }

    fn value(&self, measure: Measure) -> u64 {
        let len = |s: &BTreeSet<String>| u64::try_from(s.len()).unwrap_or(u64::MAX);
        match measure {
            Measure::Sessions => len(&self.sessions),
            Measure::Devices => len(&self.devices),
            Measure::Events | Measure::Unspecified => self.events,
        }
    }
}

impl FilterRecord for KeysRecord<'_> {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        let raw = self.0.get(field)?;
        let spec = super::registry().ok()?.field(field)?;
        if let Some(table) = spec.enum_table {
            return table
                .resolve_filter_value(raw)
                .map(|entry| FilterValue::Enum(entry.number));
        }
        Some(match spec.value_type {
            grdr_proto::api::activity::FieldValueType::Bool => match raw.as_str() {
                "true" => FilterValue::Bool(true),
                "false" => FilterValue::Bool(false),
                _ => return None,
            },
            grdr_proto::api::activity::FieldValueType::Number => {
                FilterValue::U64(raw.parse().ok()?)
            }
            _ => FilterValue::Text(raw.clone()),
        })
    }
}

fn round_up(secs: u64, step: u64) -> u64 {
    secs.div_ceil(step).saturating_mul(step)
}

/// Bucket width: as asked, or the smallest whole minute, hour or day that fits the range
/// into the asked number of buckets.
fn interval_secs(
    ctx: &ActivityContext<'_>,
    window: &TimeWindow,
    bucketing: Option<&Bucketing>,
) -> Result<u64, ActivityError> {
    let window_secs = u64::try_from(window.length_ms())
        .unwrap_or(0)
        .div_ceil(1_000);
    let max = u64::from(ctx.limits.auto_buckets_max);
    let secs = match bucketing {
        None => return Ok(0),
        Some(Bucketing::IntervalSeconds(0)) => {
            return Err(ActivityError::invalid(
                CODE_ACTIVITY_INVALID_FIELD,
                "The bucket interval is zero.",
                "Send an interval of at least one second, or ask for a number of buckets.",
            ));
        }
        Some(Bucketing::IntervalSeconds(n)) => *n,
        Some(Bucketing::AutoBuckets(k)) => {
            let k = u64::from(*k).clamp(1, max);
            let raw = window_secs.div_ceil(k).max(1);
            if raw >= SECS_PER_DAY {
                round_up(raw, SECS_PER_DAY)
            } else if raw >= SECS_PER_HOUR {
                round_up(raw, SECS_PER_HOUR)
            } else {
                round_up(raw, SECS_PER_MINUTE)
            }
        }
    };
    if window_secs.div_ceil(secs) > max {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            format!("That interval makes more than {max} buckets."),
            "Widen the interval or narrow the range.",
        ));
    }
    Ok(secs)
}

fn bucket_of(window: &TimeWindow, interval_secs: u64, t_ms: i64) -> i64 {
    if interval_secs == 0 {
        return window.start_ms;
    }
    let step = i64::try_from(interval_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let offset = t_ms.saturating_sub(window.start_ms);
    window
        .start_ms
        .saturating_add(offset.checked_div(step).unwrap_or(0).saturating_mul(step))
}

fn rfc3339(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

fn measures_of(req: &AggregateEventsRequest) -> Result<Vec<Measure>, ActivityError> {
    if req.measures.is_empty() {
        return Ok(vec![Measure::Events]);
    }
    req.measures
        .iter()
        .map(|m| match m.as_known() {
            Some(Measure::MEASURE_UNSPECIFIED) | None => Err(ActivityError::invalid(
                CODE_ACTIVITY_INVALID_FIELD,
                "A measure is unspecified.",
                "Ask for events, sessions or devices.",
            )),
            Some(m) => Ok(m),
        })
        .collect()
}

fn group_fields(
    ctx: &ActivityContext<'_>,
    names: &[String],
) -> Result<Vec<&'static RegistryField>, ActivityError> {
    if names.len() > usize::try_from(ctx.limits.group_by_max).unwrap_or(usize::MAX) {
        return Err(ActivityError::invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            format!(
                "At most {} group-by fields are allowed.",
                ctx.limits.group_by_max
            ),
            "Remove a group-by field.",
        ));
    }
    let mut seen = BTreeSet::new();
    names
        .iter()
        .map(|name| {
            if !seen.insert(name.as_str()) {
                return Err(ActivityError::invalid(
                    CODE_ACTIVITY_INVALID_FIELD,
                    format!("`{name}` is grouped by twice."),
                    "Name each group-by field once.",
                ));
            }
            check_field_use(name, FieldUse::GroupBy)
        })
        .collect()
}

fn accumulate(
    ctx: &ActivityContext<'_>,
    lens: &ResolvedLens,
    fields: &[&RegistryField],
    interval: u64,
    grain: Option<RollupGrain>,
    rate: u32,
) -> Result<Buckets, ActivityError> {
    let mut buckets = Buckets::new();
    if let Some(grain) = grain {
        let rows: Vec<RollupRow> = ctx.source.rollup(grain, &lens.scan(1))?;
        for row in rows {
            let keep = lens.window.contains(row.bucket_start_ms)
                && lens
                    .filter
                    .as_ref()
                    .is_none_or(|f| eval_filter(f, &KeysRecord(&row.keys)));
            if !keep {
                continue;
            }
            let key = fields
                .iter()
                .map(|f| row.keys.get(&f.name).cloned().unwrap_or_default())
                .collect();
            let bucket = bucket_of(&lens.window, interval, row.bucket_start_ms);
            buckets
                .entry((bucket, key))
                .or_default()
                .add(row.events, row.events, "", "");
        }
        return Ok(buckets);
    }
    for row in ctx.source.scan(&lens.scan(rate))? {
        if !lens.matches(&row) {
            continue;
        }
        let key = fields
            .iter()
            .map(|f| {
                row.value(&f.name)
                    .map(|v| wire_value(f, &v))
                    .unwrap_or_default()
            })
            .collect();
        let bucket = bucket_of(&lens.window, interval, row.observed_ms);
        buckets.entry((bucket, key)).or_default().add(
            sample_weight(&row, rate),
            1,
            &row.event.session_id,
            &row.event.device_id,
        );
    }
    Ok(buckets)
}

fn to_row(
    bucket_start: String,
    key: Vec<String>,
    acc: &Acc,
    measures: &[Measure],
    hidden: bool,
) -> AggregateRow {
    AggregateRow {
        bucket_start,
        key,
        values: measures
            .iter()
            .map(|m| MeasureValue {
                measure: (*m).into(),
                value: if hidden { 0 } else { acc.value(*m) },
                ..Default::default()
            })
            .collect(),
        suppressed: hidden,
        ..Default::default()
    }
}

/// Suppresses small person-linked groups across the three ways an aggregate can be summed: the
/// totals across groups, each group's buckets over time, and each bucket across groups. Hiding
/// in one direction can expose a remainder in another, so it repeats until nothing changes.
fn hidden_cells(
    ctx: &ActivityContext<'_>,
    person_linked: bool,
    ranked: &[(&Vec<String>, &Acc)],
    buckets: &Buckets,
    top_k: usize,
) -> HiddenCells {
    let mut totals: Vec<Cell> = ranked
        .iter()
        .enumerate()
        .map(|(i, (_, acc))| Cell {
            raw: acc.raw,
            withheld: i >= top_k,
            suppressed: false,
        })
        .collect();
    suppress_cells(ctx, person_linked, &mut totals);
    let rank: BTreeMap<&Vec<String>, usize> = ranked
        .iter()
        .enumerate()
        .map(|(i, (k, _))| (*k, i))
        .collect();
    let mut cells: BTreeMap<(i64, Vec<String>), Cell> = buckets
        .iter()
        .map(|((bucket, key), acc)| {
            let total = rank.get(key).and_then(|i| totals.get(*i)).copied();
            let cell = Cell {
                raw: acc.raw,
                withheld: total.is_none_or(|t| t.withheld),
                suppressed: total.is_some_and(|t| t.suppressed),
            };
            ((*bucket, key.clone()), cell)
        })
        .collect();
    loop {
        let mut changed = false;
        for group in [
            group_by(&cells, |(_, key)| key.clone()),
            group_by(&cells, |(bucket, _)| vec![bucket.to_string()]),
        ] {
            for members in group.into_values() {
                let mut slice: Vec<Cell> = members
                    .iter()
                    .filter_map(|k| cells.get(k).copied())
                    .collect();
                if suppress_cells(ctx, person_linked, &mut slice) {
                    changed = true;
                    for (k, cell) in members.iter().zip(slice) {
                        cells.insert(k.clone(), cell);
                    }
                }
            }
        }
        if !changed {
            return HiddenCells {
                totals,
                buckets: cells,
            };
        }
    }
}

fn group_by(
    cells: &BTreeMap<(i64, Vec<String>), Cell>,
    by: impl Fn(&(i64, Vec<String>)) -> Vec<String>,
) -> BTreeMap<Vec<String>, Vec<(i64, Vec<String>)>> {
    let mut out: BTreeMap<Vec<String>, Vec<(i64, Vec<String>)>> = BTreeMap::new();
    for key in cells.keys() {
        out.entry(by(key)).or_default().push(key.clone());
    }
    out
}

/// Counts events over time and by up to the operator's maximum of group-by fields.
pub fn aggregate_events(
    ctx: &ActivityContext<'_>,
    req: &AggregateEventsRequest,
) -> Result<AggregateEventsResponse, ActivityError> {
    let fields = group_fields(ctx, &req.group_by)?;
    let measures = measures_of(req)?;
    let lens = super::lens::resolve_lens(req.lens.as_option(), ctx)?;
    let interval = interval_secs(ctx, &lens.window, req.bucketing.as_ref())?;
    let events_only = measures.iter().all(|m| *m == Measure::Events);
    let grain = rollup_grain(ctx, &lens, &fields, interval, events_only);
    let rate = match grain {
        Some(_) => 1,
        None => sample_rate(ctx, ctx.source.estimate(&lens.scan(1))?)?,
    };
    let buckets = accumulate(ctx, &lens, &fields, interval, grain, rate)?;
    let person_linked =
        lens.pins_person || fields.iter().any(|f| f.grouping == Grouping::PersonLinked);

    let mut totals: BTreeMap<Vec<String>, Acc> = BTreeMap::new();
    for ((_, key), acc) in &buckets {
        let total = totals.entry(key.clone()).or_default();
        total.events = total.events.saturating_add(acc.events);
        total.raw = total.raw.saturating_add(acc.raw);
        total.sessions.extend(acc.sessions.iter().cloned());
        total.devices.extend(acc.devices.iter().cloned());
    }
    let top_k = bounded(req.top_k, ctx.limits.top_k_default, ctx.limits.top_k_max);
    let mut ranked: Vec<(&Vec<String>, &Acc)> = totals.iter().collect();
    ranked.sort_by(|a, b| b.1.events.cmp(&a.1.events).then_with(|| a.0.cmp(b.0)));
    let hidden = hidden_cells(ctx, person_linked, &ranked, &buckets, top_k);
    ranked.truncate(top_k);

    let rows = if interval == 0 {
        Vec::new()
    } else {
        buckets
            .iter()
            .filter_map(|((bucket, key), acc)| {
                let cell = hidden.buckets.get(&(*bucket, key.clone()))?;
                (!cell.withheld).then(|| {
                    to_row(
                        rfc3339(*bucket),
                        key.clone(),
                        acc,
                        &measures,
                        cell.suppressed,
                    )
                })
            })
            .collect()
    };
    let totals = ranked
        .into_iter()
        .zip(hidden.totals)
        .map(|((key, acc), cell)| {
            to_row(String::new(), key.clone(), acc, &measures, cell.suppressed)
        })
        .collect();
    Ok(AggregateEventsResponse {
        rows,
        totals,
        interval_seconds: interval,
        coverage: coverage(ctx, &lens, rate, grain_source(grain))?.into(),
        revision: revision(ctx, "AggregateEvents", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}

/// Top values of each requested facet in one read.
pub fn get_facet_counts(
    ctx: &ActivityContext<'_>,
    req: &GetFacetCountsRequest,
) -> Result<GetFacetCountsResponse, ActivityError> {
    let specs = req
        .facets
        .iter()
        .map(|f| check_field_use(f, FieldUse::Facet))
        .collect::<Result<Vec<_>, _>>()?;
    let lens = super::lens::resolve_lens(req.lens.as_option(), ctx)?;
    let rate = sample_rate(ctx, ctx.source.estimate(&lens.scan(1))?)?;
    let rows = ctx.source.scan(&lens.scan(rate))?;
    let top_k = bounded(req.top_k, ctx.limits.top_k_default, ctx.limits.top_k_max);
    let mut facets = Vec::with_capacity(specs.len());
    for spec in specs {
        let facet_lens = if req.exclude_own {
            lens.without_field(&spec.name)
        } else {
            lens.clone()
        };
        let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut total = 0u64;
        for row in rows.iter().filter(|r| facet_lens.matches(r)) {
            let weight = sample_weight(row, rate);
            total = total.saturating_add(weight);
            let value = row
                .value(&spec.name)
                .map(|v| wire_value(spec, &v))
                .unwrap_or_default();
            let slot = counts.entry(value).or_default();
            slot.0 = slot.0.saturating_add(weight);
            slot.1 = slot.1.saturating_add(1);
        }
        let mut ranked: Vec<(String, (u64, u64))> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
        let mut cells: Vec<Cell> = ranked
            .iter()
            .enumerate()
            .map(|(i, (_, (_, raw)))| Cell {
                raw: *raw,
                withheld: i >= top_k,
                suppressed: false,
            })
            .collect();
        let person_linked = lens.pins_person || spec.grouping == Grouping::PersonLinked;
        suppress_cells(ctx, person_linked, &mut cells);
        // Suppressed and withheld values make up `other_count`, which the suppression keeps
        // at 0 or at least the threshold.
        let shown: u64 = ranked
            .iter()
            .zip(&cells)
            .filter(|(_, c)| c.shown())
            .map(|((_, (count, _)), _)| *count)
            .fold(0, u64::saturating_add);
        facets.push(FacetCounts {
            field: spec.name.clone(),
            values: ranked
                .into_iter()
                .zip(cells)
                .filter(|(_, c)| !c.withheld)
                .map(|((value, (count, _)), cell)| FacetValue {
                    value,
                    count: if cell.suppressed { 0 } else { count },
                    suppressed: cell.suppressed,
                    ..Default::default()
                })
                .collect(),
            other_count: total.saturating_sub(shown),
            ..Default::default()
        });
    }
    Ok(GetFacetCountsResponse {
        facets,
        coverage: coverage(ctx, &lens, rate, CoverageSource::Raw)?.into(),
        revision: revision(ctx, "GetFacetCounts", &req.encode_to_vec()).into(),
        ..Default::default()
    })
}
