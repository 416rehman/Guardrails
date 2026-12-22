// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! S-02: lake freshness, timeline and aggregation latency, objects and PUTs per organisation
//! day, and commit latency (design/20 section 5 and R6).

use std::collections::BTreeMap;
use std::time::Instant;

use grdr_crypto::AeadKey;
use grdr_lake::LakeStore;
use grdr_model::CodedError;
use grdr_ports::{
    EventsPort as _, FencingToken, LakeAggOp, LakeAggSpec, LakeBatch, LakeQueryIr, LakeRecord,
    OrgId, RetentionClass, SingleCtx, TenantCtx,
};
use grdr_ports_testkit::MemoryBlobStore;
use jiff::Timestamp;

use crate::error::{CODE_BENCH_LAKE, failed};
use crate::profile::Plan;
use crate::report::{Metric, Report, Samples, Suite, Unit};
use crate::workload::{Rng, batch_sizes, device_name, organisation_name};

const MS_PER_DAY: i64 = 86_400_000;
const FIRST_DAY_MS: i64 = 1_700_006_400_000;
const FENCE: u64 = 1;
const CATEGORIES: [&str; 4] = ["tool", "file", "network", "model"];
const PERCENT_95: usize = 95;
const PERCENT_99: usize = 99;
const MS_PER_SECOND: f64 = 1_000.0;

struct Measured {
    commit: Samples,
    freshness: Samples,
    timeline: Samples,
    aggregate_ms: f64,
    max_objects: u64,
    max_puts: u64,
    events: u64,
}

pub fn run(plan: &Plan) -> Result<Report, CodedError> {
    let kek =
        AeadKey::generate().map_err(|err| failed(CODE_BENCH_LAKE, "make the lake key", err))?;
    let lake = LakeStore::open_in_memory(MemoryBlobStore::default(), kek)?;
    let mut measured = Measured {
        commit: Samples::default(),
        freshness: Samples::default(),
        timeline: Samples::default(),
        aggregate_ms: 0.0,
        max_objects: 0,
        max_puts: 0,
        events: 0,
    };
    let mut rng = Rng::new(plan.scale.seed);
    for organisation in 0..plan.scale.organisations {
        let ctx = organisation_context(organisation)?;
        load_organisation(&lake, &ctx, plan, organisation, &mut rng, &mut measured)?;
        read_organisation(&lake, &ctx, plan, organisation, &mut measured)?;
    }
    Ok(report(plan, &measured))
}

fn organisation_context(index: u32) -> Result<SingleCtx, CodedError> {
    let id = OrgId::new(organisation_name(index))
        .map_err(|err| failed(CODE_BENCH_LAKE, "name an organisation", err))?;
    Ok(SingleCtx::new(id))
}

/// Appends and flushes every batch of one organisation, spreading them over the profile's days.
fn load_organisation(
    lake: &LakeStore<MemoryBlobStore>,
    ctx: &SingleCtx,
    plan: &Plan,
    organisation: u32,
    rng: &mut Rng,
    measured: &mut Measured,
) -> Result<(), CodedError> {
    let days = u64::from(plan.scale.days).max(1);
    let events_per_device = u64::from(plan.scale.events_per_device).max(1);
    let sessions = u64::from(plan.scale.sessions_per_device).max(1);
    let mut seq = 0_u64;
    for (index, size) in
        batch_sizes(plan.events_per_organisation(), plan.scale.batch_events).enumerate()
    {
        let day = u64::try_from(index).unwrap_or(0) % days;
        let received_at_ms =
            FIRST_DAY_MS.saturating_add(i64::try_from(day).unwrap_or(0).saturating_mul(MS_PER_DAY));
        let mut records = Vec::new();
        for _ in 0..size {
            let device = u32::try_from(seq / events_per_device).unwrap_or(0);
            records.push(record(
                organisation,
                device,
                seq,
                received_at_ms,
                sessions,
                rng,
            ));
            seq = seq.saturating_add(1);
        }
        let last_event = records.last().map(|r| r.event_id.clone());
        let session = records.last().map(|r| r.root_session_id.clone());
        let started = Instant::now();
        lake.append(
            ctx,
            FencingToken::new(FENCE),
            &LakeBatch {
                partition: 0,
                bus_offset: u64::try_from(index).unwrap_or(0).saturating_add(1),
                lane: "activity".into(),
                records,
                archive_bytes: Vec::new(),
            },
        )?;
        let committing = Instant::now();
        lake.flush(
            ctx,
            FencingToken::new(FENCE),
            received_at_ms.saturating_add(MS_PER_DAY),
            received_at_ms,
        )?;
        measured.commit.push(committing.elapsed());
        if let (Some(event), Some(session)) = (last_event, session) {
            wait_until_visible(lake, ctx, &session, &event)?;
            measured.freshness.push(started.elapsed());
        }
        measured.events = measured.events.saturating_add(size);
    }
    Ok(())
}

fn wait_until_visible(
    lake: &LakeStore<MemoryBlobStore>,
    ctx: &SingleCtx,
    session: &str,
    event_id: &str,
) -> Result<(), CodedError> {
    let rows = timeline(lake, ctx, session)?;
    if rows.iter().any(|id| id == event_id) {
        return Ok(());
    }
    Err(failed(
        CODE_BENCH_LAKE,
        "read back a flushed event",
        event_id,
    ))
}

fn timeline(
    lake: &LakeStore<MemoryBlobStore>,
    ctx: &SingleCtx,
    session: &str,
) -> Result<Vec<String>, CodedError> {
    let result = lake.execute_query_ir(
        &TenantCtx::Single(ctx.clone()),
        &LakeQueryIr::Timeline {
            root_session_id: session.to_owned(),
            time_window: None,
            include_content: false,
            limit: usize::MAX,
        },
    )?;
    Ok(result
        .rows
        .into_iter()
        .filter_map(|row| row.event_id)
        .collect())
}

/// Reads one organisation back the way the console does: a session timeline, the aggregation of
/// every day, and the object and PUT counts of its busiest day.
fn read_organisation(
    lake: &LakeStore<MemoryBlobStore>,
    ctx: &SingleCtx,
    plan: &Plan,
    organisation: u32,
    measured: &mut Measured,
) -> Result<(), CodedError> {
    let session = session_name(organisation, 0, 0);
    let started = Instant::now();
    timeline(lake, ctx, &session)?;
    measured.timeline.push(started.elapsed());

    let started = Instant::now();
    lake.execute_query_ir(
        &TenantCtx::Single(ctx.clone()),
        &LakeQueryIr::Aggregate {
            retention_class: RetentionClass::Activity,
            time_window: None,
            group_by: vec!["category".into()],
            aggregations: vec![LakeAggSpec {
                alias: "events".into(),
                op: LakeAggOp::Count,
                field: None,
            }],
            predicates: Vec::new(),
        },
    )?;
    measured.aggregate_ms = measured
        .aggregate_ms
        .max(started.elapsed().as_secs_f64() * MS_PER_SECOND);

    lake.compact_and_retain(ctx, FencingToken::new(FENCE), FIRST_DAY_MS)?;
    for day in 0..i64::from(plan.scale.days) {
        let at = FIRST_DAY_MS.saturating_add(day.saturating_mul(MS_PER_DAY));
        let label = Timestamp::from_millisecond(at)
            .map_err(|err| failed(CODE_BENCH_LAKE, "date a day", err))?
            .strftime("%Y-%m-%d")
            .to_string();
        let (objects, puts) = lake.daily_put_stats(ctx, &label)?;
        measured.max_objects = measured.max_objects.max(objects);
        measured.max_puts = measured.max_puts.max(puts);
    }
    Ok(())
}

fn session_name(organisation: u32, device: u32, session: u64) -> String {
    format!("sess-{}-{session}", device_name(organisation, device))
}

fn record(
    organisation: u32,
    device: u32,
    seq: u64,
    received_at_ms: i64,
    sessions: u64,
    rng: &mut Rng,
) -> LakeRecord {
    let session = session_name(organisation, device, seq % sessions);
    let category = CATEGORIES
        .get(usize::try_from(rng.below(u64::try_from(CATEGORIES.len()).unwrap_or(1))).unwrap_or(0))
        .copied()
        .unwrap_or("tool");
    LakeRecord {
        event_id: format!("evt-{organisation}-{seq}"),
        device_id: device_name(organisation, device),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: RetentionClass::Activity,
        category: category.into(),
        root_session_id: session.clone(),
        session_id: session,
        tool_call_id: None,
        observed_time_ms: received_at_ms.saturating_add(i64::try_from(seq % 1_000).unwrap_or(0)),
        monotonic_ns: seq,
        received_at_ms,
        schema_rev: 1,
        fields: BTreeMap::from([("tool".to_owned(), format!("tool-{}", rng.below(8)))]),
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    }
}

fn report(plan: &Plan, measured: &Measured) -> Report {
    let lake = &plan.limits.server.lake;
    let ingest = &plan.limits.server.ingest;
    let metrics = vec![
        Metric::count("events_written", measured.events),
        Metric::at_most(
            "commit_p99_ms",
            Unit::Milliseconds,
            measured.commit.percentile_ms(PERCENT_99),
            f64::from(lake.catalogue_commit_p99_ms),
        ),
        Metric::at_most(
            "freshness_p99_ms",
            Unit::Milliseconds,
            measured.freshness.percentile_ms(PERCENT_99),
            f64::from(ingest.freshness_p99_s) * MS_PER_SECOND,
        ),
        Metric::at_most(
            "timeline_p95_ms",
            Unit::Milliseconds,
            measured.timeline.percentile_ms(PERCENT_95),
            f64::from(lake.timeline_p95_s) * MS_PER_SECOND,
        ),
        Metric::at_most(
            "aggregation_ms",
            Unit::Milliseconds,
            measured.aggregate_ms,
            f64::from(lake.agg_30d_low_s) * MS_PER_SECOND,
        ),
        Metric::at_most(
            "objects_per_organisation_day",
            Unit::Count,
            Metric::counted(measured.max_objects),
            f64::from(lake.small_org_day_max_objects),
        ),
        Metric::at_most(
            "puts_per_organisation_day",
            Unit::Count,
            Metric::counted(measured.max_puts),
            f64::from(lake.small_org_day_max_puts),
        ),
    ];
    Report::new(Suite::S02, plan.name.as_str(), plan.scale.seed, metrics)
}
