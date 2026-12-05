// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_proto::api::activity::{
    AggregateBucketing, AggregateEventsRequest, AggregateEventsResponse, AggregateRow, FacetCounts,
    FacetValue, GetFacetCountsRequest, GetFacetCountsResponse, Measure, MeasureValue,
};
use grdr_proto::common::{CoverageSource, Grouping, RollupGrain};
use jiff::Timestamp;
use prost::Message;

use super::error::{ActivityError, CODE_ACTIVITY_INVALID_FIELD};
use super::lens::{ResolvedLens, TimeWindow};
use super::plan::{
    FieldUse, bounded, check_field_use, coverage, grain_source, revision, rollup_grain,
    sample_rate, suppressed,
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
    sessions: BTreeSet<String>,
    devices: BTreeSet<String>,
}

impl Acc {
    fn add(&mut self, weight: u64, session: &str, device: &str) {
        self.events = self.events.saturating_add(weight);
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

struct KeysRecord<'a>(&'a BTreeMap<String, String>);

impl FilterRecord for KeysRecord<'_> {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        let raw = self.0.get(field)?;
        Some(match raw.as_str() {
            "true" => FilterValue::Bool(true),
            "false" => FilterValue::Bool(false),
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
    bucketing: Option<AggregateBucketing>,
) -> Result<u64, ActivityError> {
    let window_secs = u64::try_from(window.length_ms())
        .unwrap_or(0)
        .div_ceil(1_000);
    let max = u64::from(ctx.limits.auto_buckets_max);
    let secs = match bucketing {
        None => return Ok(0),
        Some(AggregateBucketing::IntervalSeconds(0)) => {
            return Err(ActivityError::invalid(
                CODE_ACTIVITY_INVALID_FIELD,
                "The bucket interval is zero.",
                "Send an interval of at least one second, or ask for a number of buckets.",
            ));
        }
        Some(AggregateBucketing::IntervalSeconds(n)) => n,
        Some(AggregateBucketing::AutoBuckets(k)) => {
            let k = u64::from(k).clamp(1, max);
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
        .map(|m| match Measure::try_from(*m) {
            Ok(Measure::Unspecified) | Err(_) => Err(ActivityError::invalid(
                CODE_ACTIVITY_INVALID_FIELD,
                "A measure is unspecified.",
                "Ask for events, sessions or devices.",
            )),
            Ok(m) => Ok(m),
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

type Buckets = BTreeMap<(i64, Vec<String>), Acc>;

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
                .add(row.events, "", "");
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
            &row.event.session_id,
            &row.event.device_id,
        );
    }
    Ok(buckets)
}

fn to_row(
    ctx: &ActivityContext<'_>,
    bucket_start: String,
    key: Vec<String>,
    acc: &Acc,
    measures: &[Measure],
    person_linked: bool,
) -> AggregateRow {
    let hidden = suppressed(ctx, person_linked, acc.events);
    AggregateRow {
        bucket_start,
        key,
        values: measures
            .iter()
            .map(|m| MeasureValue {
                measure: *m as i32,
                value: if hidden { 0 } else { acc.value(*m) },
            })
            .collect(),
        suppressed: hidden,
    }
}

/// Counts events over time and by up to the operator's maximum of group-by fields.
pub fn aggregate_events(
    ctx: &ActivityContext<'_>,
    req: &AggregateEventsRequest,
) -> Result<AggregateEventsResponse, ActivityError> {
    let fields = group_fields(ctx, &req.group_by)?;
    let measures = measures_of(req)?;
    let lens = super::lens::resolve_lens(req.lens.as_ref(), ctx)?;
    let interval = interval_secs(ctx, &lens.window, req.bucketing)?;
    let events_only = measures.iter().all(|m| *m == Measure::Events);
    let grain = rollup_grain(ctx, &lens, &fields, interval, events_only);
    let rate = match grain {
        Some(_) => 1,
        None => sample_rate(ctx, ctx.source.estimate(&lens.scan(1))?)?,
    };
    let buckets = accumulate(ctx, &lens, &fields, interval, grain, rate)?;
    let person_linked = fields.iter().any(|f| f.grouping == Grouping::PersonLinked);

    let mut totals: BTreeMap<Vec<String>, Acc> = BTreeMap::new();
    for ((_, key), acc) in &buckets {
        let total = totals.entry(key.clone()).or_default();
        total.events = total.events.saturating_add(acc.events);
        total.sessions.extend(acc.sessions.iter().cloned());
        total.devices.extend(acc.devices.iter().cloned());
    }
    let top_k = bounded(req.top_k, ctx.limits.top_k_default, ctx.limits.top_k_max);
    let mut ranked: Vec<(&Vec<String>, &Acc)> = totals.iter().collect();
    ranked.sort_by(|a, b| b.1.events.cmp(&a.1.events).then_with(|| a.0.cmp(b.0)));
    ranked.truncate(top_k);
    let kept: BTreeSet<&Vec<String>> = ranked.iter().map(|(k, _)| *k).collect();

    let rows = if interval == 0 {
        Vec::new()
    } else {
        buckets
            .iter()
            .filter(|((_, key), _)| kept.contains(key))
            .map(|((bucket, key), acc)| {
                to_row(
                    ctx,
                    rfc3339(*bucket),
                    key.clone(),
                    acc,
                    &measures,
                    person_linked,
                )
            })
            .collect()
    };
    let totals = ranked
        .into_iter()
        .map(|(key, acc)| {
            to_row(
                ctx,
                String::new(),
                key.clone(),
                acc,
                &measures,
                person_linked,
            )
        })
        .collect();
    Ok(AggregateEventsResponse {
        rows,
        totals,
        interval_seconds: interval,
        coverage: Some(coverage(ctx, &lens, rate, grain_source(grain))?),
        revision: Some(revision(ctx, "AggregateEvents", &req.encode_to_vec())),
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
    let lens = super::lens::resolve_lens(req.lens.as_ref(), ctx)?;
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
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut total = 0u64;
        for row in rows.iter().filter(|r| facet_lens.matches(r)) {
            let weight = sample_weight(row, rate);
            total = total.saturating_add(weight);
            let value = row
                .value(&spec.name)
                .map(|v| wire_value(spec, &v))
                .unwrap_or_default();
            let slot = counts.entry(value).or_default();
            *slot = slot.saturating_add(weight);
        }
        let mut ranked: Vec<(String, u64)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(top_k);
        let shown: u64 = ranked.iter().map(|(_, c)| *c).fold(0, u64::saturating_add);
        let person_linked = spec.grouping == Grouping::PersonLinked;
        facets.push(FacetCounts {
            field: spec.name.clone(),
            values: ranked
                .into_iter()
                .map(|(value, count)| {
                    let hidden = suppressed(ctx, person_linked, count);
                    FacetValue {
                        value,
                        count: if hidden { 0 } else { count },
                        suppressed: hidden,
                    }
                })
                .collect(),
            other_count: total.saturating_sub(shown),
        });
    }
    Ok(GetFacetCountsResponse {
        facets,
        coverage: Some(coverage(ctx, &lens, rate, CoverageSource::Raw)?),
        revision: Some(revision(ctx, "GetFacetCounts", &req.encode_to_vec())),
    })
}
