// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! S-03: ingest ack latency, detection lag, log growth per event and acknowledged loss across a
//! simulated bus failover (design/20 sections 4 and 7).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use grdr_bus_log::SqliteLogBus;
use grdr_model::CodedError;
use grdr_ports::{BusAppendMessage, BusPort as _, FencingToken, OrgId, SingleCtx, TenantCtx};
use jiff::Timestamp;

use crate::error::{CODE_BENCH_BUS, failed};
use crate::profile::Plan;
use crate::report::{Metric, Report, Samples, Suite, Unit};
use crate::workload::{Rng, batch_sizes, device_name, organisation_name};

const STREAM: &str = "ingest";
const GROUP: &str = "detect";
const HOLDER: &str = "bench";
const PERCENT: u64 = 100;
const PERCENT_99: usize = 99;
const LOG_SUFFIXES: [&str; 3] = ["", "-wal", "-shm"];

/// A message the producer sent and the bus acknowledged.
struct Acked {
    partition: u32,
    offset: u64,
}

/// How the consumer reads: the page it asks for, how often it polls an empty partition and how
/// long it may take to catch up.
#[derive(Clone, Copy)]
struct Pace {
    page: usize,
    poll: Duration,
    wait: Duration,
    lease_ms: i64,
}

struct Phase {
    ack: Samples,
    lag: Samples,
    acked: Vec<Acked>,
    seen: BTreeSet<(u32, u64)>,
}

pub fn run(plan: &Plan) -> Result<Report, CodedError> {
    let dir = scratch_dir(plan.scale.seed);
    fs::create_dir_all(&dir)
        .map_err(|err| failed(CODE_BENCH_BUS, "make a scratch directory", err))?;
    let outcome = run_in(plan, &dir.join("bus.db"));
    let _ = fs::remove_dir_all(&dir);
    outcome
}

fn scratch_dir(seed: u64) -> PathBuf {
    static RUNS: AtomicU64 = AtomicU64::new(0);
    let run = RUNS.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "grdr-bench-s03-{}-{seed}-{run}",
        std::process::id()
    ))
}

fn run_in(plan: &Plan, path: &Path) -> Result<Report, CodedError> {
    let organisations = (0..plan.scale.organisations)
        .map(|index| {
            OrgId::new(organisation_name(index))
                .map(SingleCtx::new)
                .map_err(|err| failed(CODE_BENCH_BUS, "name an organisation", err))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let batches = schedule(plan);
    let pace = Pace {
        page: usize::try_from(plan.scale.batch_events)
            .unwrap_or(usize::MAX)
            .max(1),
        poll: Duration::from_millis(plan.scale.poll_ms),
        wait: Duration::from_millis(plan.scale.wait_ms),
        lease_ms: i64::try_from(plan.limits.server.relational.writer_lease_ttl_ms)
            .unwrap_or(i64::MAX),
    };
    let failover_at = batches
        .len()
        .saturating_mul(usize::try_from(plan.scale.failover_percent).unwrap_or(usize::MAX))
        / usize::try_from(PERCENT).unwrap_or(1);
    let (before, after) = batches.split_at(failover_at.min(batches.len()));

    let mut phases = Vec::new();
    let mut fence = 1_u64;
    for part in [before, after] {
        let bus = SqliteLogBus::open(path)?;
        phases.push(run_phase(
            &bus,
            &organisations,
            plan,
            part,
            FencingToken::new(fence),
            pace,
        )?);
        fence = fence.saturating_add(1);
    }
    let survivor = SqliteLogBus::open(path)?;
    let loss = acknowledged_loss(&survivor, &organisations, &phases, pace.page)?;
    let unseen = unseen_by_consumer(&phases);
    let growth = log_bytes(path);
    Ok(report(plan, &phases, loss, unseen, growth))
}

/// The batches of the run, one organisation after another in a seeded round robin.
fn schedule(plan: &Plan) -> Vec<(u32, u64)> {
    let mut rng = Rng::new(plan.scale.seed);
    let mut queues: Vec<(u32, Vec<u64>)> = (0..plan.scale.organisations)
        .map(|org| {
            let mut sizes: Vec<u64> =
                batch_sizes(plan.events_per_organisation(), plan.scale.batch_events).collect();
            sizes.reverse();
            (org, sizes)
        })
        .collect();
    let mut order = Vec::new();
    while !queues.is_empty() {
        let pick =
            usize::try_from(rng.below(u64::try_from(queues.len()).unwrap_or(1))).unwrap_or(0);
        let Some((org, sizes)) = queues.get_mut(pick) else {
            break;
        };
        match sizes.pop() {
            Some(size) => order.push((*org, size)),
            None => {
                queues.swap_remove(pick);
            }
        }
    }
    order
}

fn run_phase(
    bus: &SqliteLogBus,
    organisations: &[SingleCtx],
    plan: &Plan,
    batches: &[(u32, u64)],
    fence: FencingToken,
    pace: Pace,
) -> Result<Phase, CodedError> {
    let mut resume = Vec::new();
    for (partition, _) in organisations.iter().enumerate() {
        let subscription = bus.subscribe(
            GROUP,
            STREAM,
            u32::try_from(partition).unwrap_or(u32::MAX),
            HOLDER,
            fence,
            now_ms().saturating_add(pace.lease_ms),
        )?;
        resume.push(subscription.committed_offset);
    }
    let producing = AtomicBool::new(true);
    std::thread::scope(|scope| {
        let consumer = scope.spawn(|| consume(bus, organisations, fence, resume, pace, &producing));
        let produced = produce(bus, organisations, plan, batches);
        producing.store(false, Ordering::Release);
        let consumed = consumer.join().map_err(|_| {
            failed(
                CODE_BENCH_BUS,
                "run the consumer",
                "it stopped unexpectedly",
            )
        })?;
        let (ack, acked) = produced?;
        let (lag, seen) = consumed?;
        Ok(Phase {
            ack,
            lag,
            acked,
            seen,
        })
    })
}

fn produce(
    bus: &SqliteLogBus,
    organisations: &[SingleCtx],
    plan: &Plan,
    batches: &[(u32, u64)],
) -> Result<(Samples, Vec<Acked>), CodedError> {
    let mut ack = Samples::default();
    let mut acked = Vec::new();
    let event_bytes = usize::try_from(plan.scale.event_bytes).unwrap_or(usize::MAX);
    for (org, events) in batches {
        let Some(ctx) = organisations.get(usize::try_from(*org).unwrap_or(usize::MAX)) else {
            continue;
        };
        let size = usize::try_from(*events)
            .unwrap_or(usize::MAX)
            .saturating_mul(event_bytes);
        let message = BusAppendMessage {
            key: device_name(*org, 0),
            headers: [("org".to_owned(), organisation_name(*org))].into(),
            payload: vec![u8::try_from(org % 251).unwrap_or(0); size],
        };
        let started = Instant::now();
        let range = bus.append(ctx, STREAM, *org, &[message], now_ms())?;
        ack.push(started.elapsed());
        acked.push(Acked {
            partition: *org,
            offset: range.last_offset,
        });
    }
    Ok((ack, acked))
}

/// Reads every partition until the producer is done and nothing is left, committing as it goes.
fn consume(
    bus: &SqliteLogBus,
    organisations: &[SingleCtx],
    fence: FencingToken,
    mut after: Vec<Option<u64>>,
    pace: Pace,
    producing: &AtomicBool,
) -> Result<(Samples, BTreeSet<(u32, u64)>), CodedError> {
    let mut lag = Samples::default();
    let mut seen = BTreeSet::new();
    let deadline = Instant::now() + pace.wait;
    loop {
        let finished = !producing.load(Ordering::Acquire);
        let mut idle = true;
        for (index, ctx) in organisations.iter().enumerate() {
            let partition = u32::try_from(index).unwrap_or(u32::MAX);
            let cursor = after.get(index).copied().flatten();
            let messages = bus.fetch(
                &TenantCtx::Single(ctx.clone()),
                STREAM,
                partition,
                cursor,
                pace.page,
            )?;
            let Some(last) = messages.last().map(|m| m.offset) else {
                continue;
            };
            idle = false;
            for message in &messages {
                let waited = now_ms().saturating_sub(message.appended_at_ms);
                lag.push(Duration::from_millis(u64::try_from(waited).unwrap_or(0)));
                seen.insert((partition, message.offset));
            }
            bus.commit(GROUP, STREAM, partition, last, None, fence)?;
            if let Some(slot) = after.get_mut(index) {
                *slot = Some(last);
            }
        }
        if idle && finished {
            return Ok((lag, seen));
        }
        if Instant::now() > deadline {
            return Err(failed(
                CODE_BENCH_BUS,
                "drain the consumer",
                "it did not catch up in time",
            ));
        }
        if idle {
            std::thread::sleep(pace.poll);
        }
    }
}

/// Messages the bus acknowledged that a fresh reader of the reopened log cannot find.
fn acknowledged_loss(
    bus: &SqliteLogBus,
    organisations: &[SingleCtx],
    phases: &[Phase],
    page: usize,
) -> Result<u64, CodedError> {
    let mut present = BTreeSet::new();
    for (index, ctx) in organisations.iter().enumerate() {
        let partition = u32::try_from(index).unwrap_or(u32::MAX);
        let mut cursor = None;
        loop {
            let batch = bus.fetch(
                &TenantCtx::Single(ctx.clone()),
                STREAM,
                partition,
                cursor,
                page,
            )?;
            let Some(last) = batch.last().map(|m| m.offset) else {
                break;
            };
            present.extend(batch.iter().map(|m| (partition, m.offset)));
            cursor = Some(last);
        }
    }
    let lost = phases
        .iter()
        .flat_map(|phase| phase.acked.iter())
        .filter(|acked| !present.contains(&(acked.partition, acked.offset)))
        .count();
    Ok(u64::try_from(lost).unwrap_or(u64::MAX))
}

/// Acknowledged messages no consumer processed: detection would never have seen them.
fn unseen_by_consumer(phases: &[Phase]) -> u64 {
    let seen: BTreeSet<(u32, u64)> = phases
        .iter()
        .flat_map(|phase| phase.seen.iter().copied())
        .collect();
    let unseen = phases
        .iter()
        .flat_map(|phase| phase.acked.iter())
        .filter(|acked| !seen.contains(&(acked.partition, acked.offset)))
        .count();
    u64::try_from(unseen).unwrap_or(u64::MAX)
}

fn log_bytes(path: &Path) -> u64 {
    LOG_SUFFIXES
        .iter()
        .map(|suffix| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            fs::metadata(PathBuf::from(name)).map_or(0, |meta| meta.len())
        })
        .sum()
}

fn now_ms() -> i64 {
    Timestamp::now().as_millisecond()
}

fn report(plan: &Plan, phases: &[Phase], loss: u64, unseen: u64, log_bytes: u64) -> Report {
    let mut ack = Samples::default();
    let mut lag = Samples::default();
    for phase in phases {
        for sample in phase.ack_samples() {
            ack.push(sample);
        }
        for sample in phase.lag_samples() {
            lag.push(sample);
        }
    }
    let events = plan.events_total().max(1);
    let per_event = log_bytes / events;
    let ingest = &plan.limits.server.ingest;
    let metrics = vec![
        Metric::count("events_sent", plan.events_total()),
        Metric::at_most(
            "ack_p99_ms",
            Unit::Milliseconds,
            ack.percentile_ms(PERCENT_99),
            f64::from(ingest.ack_p99_ms),
        ),
        Metric::at_most(
            "detection_lag_p99_ms",
            Unit::Milliseconds,
            lag.percentile_ms(PERCENT_99),
            f64::from(ingest.detection_lag_p99_ms),
        ),
        Metric::at_most(
            "log_bytes_per_event",
            Unit::Bytes,
            Metric::counted(per_event),
            f64::from(plan.limits.server.lake.wal_bytes_per_event_max),
        ),
        Metric::at_most("acknowledged_loss", Unit::Count, Metric::counted(loss), 0.0),
        Metric::at_most(
            "unseen_by_consumer",
            Unit::Count,
            Metric::counted(unseen),
            0.0,
        ),
    ];
    Report::new(Suite::S03, plan.name.as_str(), plan.scale.seed, metrics)
}

impl Phase {
    fn ack_samples(&self) -> impl Iterator<Item = Duration> + '_ {
        self.ack.iter()
    }

    fn lag_samples(&self) -> impl Iterator<Item = Duration> + '_ {
        self.lag.iter()
    }
}
