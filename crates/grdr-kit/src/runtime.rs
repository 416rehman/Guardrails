// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime scheduler loop, system clock adapter, and source polling pipeline.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use grdr_kit_schema::{
    KIT_SCHEMA_REV, KitEnvelope, KitEvent, ProtoTimestamp, ProvenanceKind, Source,
};
use grdr_ports::{Clock, LocalFsPort};
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;

use crate::config::{KitConfig, validate_kit_config};
use crate::error::KitError;
use crate::filter::CaptureFilter;
use crate::queue::{HealthEnvelopeTemplate, SubscriberHub, SubscriberHubConfig};
use crate::source::{TelemetrySource, build_sources};
use crate::version;

static NEXT_RUNTIME_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct SystemKitClock {
    pub(crate) origin: Instant,
}

pub(crate) struct RuntimeInstance {
    pub(crate) id: u64,
    pub(crate) callback_poll_ms: u64,
    pub(crate) hub: SubscriberHub,
    pub(crate) stop_state: Arc<(Mutex<bool>, Condvar)>,
    pub(crate) worker: Option<JoinHandle<()>>,
}

struct SourceLoopArgs {
    sources: Vec<Box<dyn TelemetrySource>>,
    hub: SubscriberHub,
    filter: Arc<CaptureFilter>,
    clock: Arc<dyn Clock>,
    seq: Arc<AtomicU64>,
    device_id: String,
    idle_wait_ms: u64,
    stop_state: Arc<(Mutex<bool>, Condvar)>,
}

impl Clock for SystemKitClock {
    fn now_timestamp(&self) -> Timestamp {
        Timestamp::now()
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

pub(crate) fn spawn_runtime(
    config: KitConfig,
    fs: Arc<dyn LocalFsPort>,
    clock: Arc<dyn Clock>,
) -> Result<RuntimeInstance, KitError> {
    let limits = load_embedded_limits().map_err(|err| KitError::Limits {
        detail: err.to_string(),
    })?;
    let validated = validate_kit_config(&config, &limits.kit)?;
    let filter = Arc::new(CaptureFilter::new(
        validated.capture_level,
        config.pseudonym_key(),
        config.digest_key(),
    )?);

    let seq = Arc::new(AtomicU64::new(1));
    let health_template = HealthEnvelopeTemplate {
        kit_version: version().to_owned(),
        host_id: validated.device_id.clone(),
        user_id: validated.user_id.clone(),
    };
    let hub_cfg = SubscriberHubConfig {
        capacity: validated.queue_capacity,
        max_subscribers: validated.max_subscribers,
        max_sources: limits.kit.max_sources,
        gap_cadence_ms: validated.gap_report_cadence_ms,
    };
    let hub = SubscriberHub::new(
        hub_cfg,
        Arc::clone(&filter),
        Arc::clone(&clock),
        Arc::clone(&seq),
        health_template,
    );

    let mut sources = build_sources(&validated, &config.catalogue, &fs, &clock)?;
    let stop_state = Arc::new((Mutex::new(false), Condvar::new()));

    // Perform initial snapshot synchronously before returning Running so startup failures surface
    // cleanly and initial events sit ready in the pre-subscribe buffer.
    run_source_poll_round(
        &mut sources,
        &hub,
        &filter,
        clock.as_ref(),
        &seq,
        &validated.device_id,
    )?;

    let worker_hub = hub.clone();
    let worker_stop = Arc::clone(&stop_state);
    let worker_clock = Arc::clone(&clock);
    let worker_filter = Arc::clone(&filter);
    let worker_seq = Arc::clone(&seq);
    let device_id = validated.device_id;
    let idle_wait_ms = validated.default_discovery_interval_ms;
    let callback_poll_ms = limits
        .kit
        .discovery_min_interval_ms
        .min(limits.kit.gap_report_cadence_ms);

    let worker_args = SourceLoopArgs {
        sources,
        hub: worker_hub,
        filter: worker_filter,
        clock: worker_clock,
        seq: worker_seq,
        device_id,
        idle_wait_ms,
        stop_state: worker_stop,
    };
    let worker = thread::Builder::new()
        .name("grdr-kit-sources".to_owned())
        .spawn(move || {
            source_loop(worker_args);
        })
        .map_err(|err| KitError::Internal {
            detail: format!("failed spawning source scheduler thread: {err}"),
        })?;

    Ok(RuntimeInstance {
        id: NEXT_RUNTIME_ID.fetch_add(1, Ordering::Relaxed),
        callback_poll_ms,
        hub,
        stop_state,
        worker: Some(worker),
    })
}

fn source_loop(mut args: SourceLoopArgs) {
    if args.sources.is_empty() {
        if let Ok(mut guard) = args.stop_state.0.lock() {
            while !*guard {
                guard = match args.stop_state.1.wait(guard) {
                    Ok(g) => g,
                    Err(_) => break,
                };
            }
        }
        return;
    }

    let now = Instant::now();
    let mut next_due: Vec<Option<Instant>> = args
        .sources
        .iter()
        .map(|s| now.checked_add(s.poll_interval()))
        .collect();

    loop {
        let now = Instant::now();
        for (src, due_slot) in args.sources.iter_mut().zip(next_due.iter_mut()) {
            let due = due_slot.unwrap_or(now);
            if now >= due {
                let _ = run_single_source(
                    src.as_mut(),
                    &args.hub,
                    &args.filter,
                    args.clock.as_ref(),
                    &args.seq,
                    &args.device_id,
                );
                *due_slot = Instant::now().checked_add(src.poll_interval());
            }
        }

        let wait_until = next_due.iter().flatten().min().copied();
        let remaining = match wait_until {
            Some(target) => target.saturating_duration_since(Instant::now()),
            None => Duration::from_millis(args.idle_wait_ms),
        };

        let Ok(guard) = args.stop_state.0.lock() else {
            break;
        };
        if *guard {
            break;
        }
        if !remaining.is_zero() {
            let (after, _) = match args.stop_state.1.wait_timeout(guard, remaining) {
                Ok(pair) => pair,
                Err(_) => break,
            };
            if *after {
                break;
            }
        }
    }
}

fn run_source_poll_round(
    sources: &mut [Box<dyn TelemetrySource>],
    hub: &SubscriberHub,
    filter: &CaptureFilter,
    clock: &dyn Clock,
    seq: &AtomicU64,
    device_id: &str,
) -> Result<(), KitError> {
    for src in sources {
        run_single_source(src.as_mut(), hub, filter, clock, seq, device_id)?;
    }
    Ok(())
}

fn run_single_source(
    src: &mut dyn TelemetrySource,
    hub: &SubscriberHub,
    filter: &CaptureFilter,
    clock: &dyn Clock,
    seq_alloc: &AtomicU64,
    device_id: &str,
) -> Result<(), KitError> {
    let source_name = src.name();
    let observations = src.poll().map_err(|err| match err {
        KitError::Discovery { detail } => KitError::Discovery {
            detail: format!("source `{source_name}`: {detail}"),
        },
        other => other,
    })?;
    for obs in observations {
        let seq = seq_alloc.fetch_add(1, Ordering::Relaxed);
        let ts = clock.now_timestamp();
        let mono_ns = clock.monotonic_ms().saturating_mul(1_000_000);
        let raw_event = KitEvent {
            envelope: Some(KitEnvelope {
                event_id: format!("evt_kit_{mono_ns}_{seq}"),
                schema_rev: KIT_SCHEMA_REV,
                kit_version: version().to_owned(),
                host_pseudonym: device_id.to_owned(),
                observed_time: Some(ProtoTimestamp {
                    seconds: ts.as_second(),
                    nanos: ts.subsec_nanosecond(),
                }),
                monotonic_ns: mono_ns,
                seq,
                source: Some(Source {
                    control_point: obs.control_point as i32,
                    channel: obs.channel as i32,
                    channel_other: Some(obs.source_component),
                    provenance: ProvenanceKind::Observed as i32,
                    component: "grdr-kit".to_owned(),
                    adapter: None,
                    agent_version: obs.agent_version,
                }),
                capture_level: 0,
                redaction: None,
            }),
            identity: Some(obs.identity),
            payload: Some(obs.payload),
        };
        let filtered = filter.apply(raw_event)?;
        hub.publish_filtered(filtered)?;
    }
    Ok(())
}
