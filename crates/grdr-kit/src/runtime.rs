// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime scheduler loop, system clock adapter, and source polling pipeline.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use grdr_kit_schema::{
    GapReason, KIT_SCHEMA_REV, KitEnvelope, KitEvent, KitHealth, KitHealthKind,
    KitSourceDegradationReason, KitSourceGap, KitSourceStatus, ProtoTimestamp, ProvenanceKind,
    Source,
};
use grdr_ports::{Clock, LocalFsPort};
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;

use crate::config::{KitConfig, validate_kit_config};
use crate::error::KitError;
use crate::filter::CaptureFilter;
use crate::queue::{SubscriberHub, SubscriberHubConfig};
use crate::queue_gaps::{HealthEnvelopeTemplate, build_kit_health_event};
use crate::source::{TelemetrySource, build_sources};
use crate::version;

static NEXT_RUNTIME_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct SystemKitClock {
    pub(crate) origin: Instant,
}

pub(crate) struct RuntimeInstance {
    pub(crate) id: u64,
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
    health_template: HealthEnvelopeTemplate,
    device_id: String,
    idle_wait_ms: u64,
    stop_state: Arc<(Mutex<bool>, Condvar)>,
}

struct SourceHealthCtx<'a> {
    hub: &'a SubscriberHub,
    filter: &'a CaptureFilter,
    clock: &'a dyn Clock,
    seq: &'a AtomicU64,
    health_template: &'a HealthEnvelopeTemplate,
}

impl Clock for SystemKitClock {
    fn now_timestamp(&self) -> Timestamp {
        Timestamp::now()
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl RuntimeInstance {
    pub(crate) fn shutdown(&mut self) {
        if let Ok(mut stop_flag) = self.stop_state.0.lock() {
            *stop_flag = true;
            self.stop_state.1.notify_all();
        }
        self.hub.close_all();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RuntimeInstance {
    fn drop(&mut self) {
        self.shutdown();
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
    let validated = validate_kit_config(&config, &limits)?;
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
        max_inventory_entries: limits.kit.max_inventory_entries,
    };
    let hub = SubscriberHub::new(
        hub_cfg,
        Arc::clone(&filter),
        Arc::clone(&clock),
        health_template.clone(),
    );

    let mut sources = build_sources(&validated, &config.catalogue, &fs, config.pseudonym_key())?;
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

    let worker_args = SourceLoopArgs {
        sources,
        hub: worker_hub,
        filter: worker_filter,
        clock: worker_clock,
        seq: worker_seq,
        health_template,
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
    let mut source_errors: Vec<Option<&'static str>> = vec![None; args.sources.len()];

    loop {
        let now = Instant::now();
        for ((src, due_slot), prev_err) in args
            .sources
            .iter_mut()
            .zip(next_due.iter_mut())
            .zip(source_errors.iter_mut())
        {
            // `None` means `now + poll_interval` overflowed `Instant`; skip instead of spinning.
            let Some(due) = *due_slot else {
                continue;
            };
            if now >= due {
                match run_single_source(
                    src.as_mut(),
                    &args.hub,
                    &args.filter,
                    args.clock.as_ref(),
                    &args.seq,
                    &args.device_id,
                ) {
                    Ok(()) => {
                        if prev_err.take().is_some() {
                            let ctx = SourceHealthCtx {
                                hub: &args.hub,
                                filter: &args.filter,
                                clock: args.clock.as_ref(),
                                seq: &args.seq,
                                health_template: &args.health_template,
                            };
                            emit_source_health(&ctx, src.as_ref(), None);
                        }
                    }
                    Err(err) => {
                        let code = err.code();
                        if *prev_err != Some(code) {
                            *prev_err = Some(code);
                            let ctx = SourceHealthCtx {
                                hub: &args.hub,
                                filter: &args.filter,
                                clock: args.clock.as_ref(),
                                seq: &args.seq,
                                health_template: &args.health_template,
                            };
                            emit_source_health(&ctx, src.as_ref(), Some(&err));
                        }
                    }
                }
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

fn emit_source_health(
    ctx: &SourceHealthCtx<'_>,
    src: &dyn TelemetrySource,
    error: Option<&KitError>,
) {
    let ts = ctx.clock.now_timestamp();
    let stamp = ProtoTimestamp {
        seconds: ts.as_second(),
        nanos: ts.subsec_nanosecond(),
    };
    let (kind, status, status_reason, gap_reason, gap_reason_other, drop_count) = match error {
        Some(err) => (
            KitHealthKind::SourceDegraded as i32,
            KitSourceStatus::Degraded as i32,
            KitSourceDegradationReason::SensorError as i32,
            GapReason::CollectorLoss as i32,
            Some(err.code().to_owned()),
            u64::from(matches!(err, KitError::CaptureFilter { .. })),
        ),
        None => (
            KitHealthKind::SourceRecovered as i32,
            KitSourceStatus::Available as i32,
            KitSourceDegradationReason::Unspecified as i32,
            GapReason::Unspecified as i32,
            None,
            0,
        ),
    };

    let seq = ctx.seq.fetch_add(1, Ordering::Relaxed);
    let mono_ns = ctx.clock.monotonic_ms().saturating_mul(1_000_000);
    let health = KitHealth {
        kind,
        total_drop_count: drop_count,
        first_dropped_seq: None,
        last_dropped_seq: None,
        window_start: Some(stamp),
        window_end: Some(stamp),
        source_gaps: vec![KitSourceGap {
            control_point: src.control_point() as i32,
            channel: src.channel() as i32,
            channel_other: Some(src.name().to_owned()),
            status,
            status_reason,
            gap_reason,
            gap_reason_other,
            drop_count,
            first_dropped_seq: None,
            last_dropped_seq: None,
            window_start: Some(stamp),
            window_end: Some(stamp),
        }],
    };
    let event = build_kit_health_event(
        ctx.health_template,
        ctx.clock,
        format!("evt_kit_{mono_ns}_{seq}"),
        seq,
        health,
    );
    if let Ok(filtered) = ctx.filter.apply(event)
        && let Err(_publish_err) = ctx.hub.publish_filtered(filtered)
    {
        ctx.hub.close_all();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::SourceObservation;
    use grdr_kit_schema::{CaptureLevel, kit_event};

    struct StaticClock;

    impl Clock for StaticClock {
        fn now_timestamp(&self) -> Timestamp {
            Timestamp::UNIX_EPOCH
        }

        fn monotonic_ms(&self) -> u64 {
            100
        }
    }

    struct FlakySource {
        step: u64,
        poll_interval: Duration,
    }

    impl TelemetrySource for FlakySource {
        fn name(&self) -> &'static str {
            "flaky-test"
        }

        fn poll_interval(&self) -> Duration {
            self.poll_interval
        }

        fn poll(&mut self) -> Result<Vec<SourceObservation>, KitError> {
            self.step = self.step.saturating_add(1);
            match self.step {
                1 => Err(KitError::Discovery {
                    detail: "read failure".to_owned(),
                }),
                _ => Ok(Vec::new()),
            }
        }
    }

    #[test]
    fn runtime_instance_drop_shuts_down_and_joins_worker_thread() {
        let cfg = KitConfig::new(vec![0x11u8; 32], vec![0x22u8; 32])
            .with_sources(Vec::new())
            .with_identity_hints(Some("test-host".to_owned()), None);
        let rt = spawn_runtime(
            cfg,
            Arc::new(crate::os_fs::ReadOnlyOsFs),
            Arc::new(StaticClock),
        )
        .expect("spawn empty runtime");
        let stop_state = Arc::clone(&rt.stop_state);
        drop(rt);
        let stopped = *stop_state.0.lock().expect("lock stop_state");
        assert!(stopped, "Drop for RuntimeInstance must signal worker stop");
    }

    #[test]
    fn source_loop_emits_source_degraded_and_recovered_health_events() {
        let filter = Arc::new(
            CaptureFilter::new(CaptureLevel::Metadata, &[0x11u8; 32], &[0x22u8; 32])
                .expect("capture filter"),
        );
        let clock: Arc<dyn Clock> = Arc::new(StaticClock);
        let health_template = HealthEnvelopeTemplate {
            kit_version: version().to_owned(),
            host_id: "host".to_owned(),
            user_id: None,
        };
        let hub = SubscriberHub::new(
            SubscriberHubConfig {
                capacity: 16,
                max_subscribers: 4,
                max_sources: 4,
                max_inventory_entries: 16,
            },
            Arc::clone(&filter),
            Arc::clone(&clock),
            health_template.clone(),
        );
        let rx = hub.subscribe().expect("subscribe");
        let stop_state = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_stop = Arc::clone(&stop_state);
        let worker_hub = hub.clone();

        let worker = thread::spawn(move || {
            source_loop(SourceLoopArgs {
                sources: vec![Box::new(FlakySource {
                    step: 0,
                    poll_interval: Duration::from_millis(5),
                })],
                hub: worker_hub,
                filter,
                clock,
                seq: Arc::new(AtomicU64::new(1)),
                health_template,
                device_id: "host".to_owned(),
                idle_wait_ms: 10,
                stop_state: worker_stop,
            });
        });

        let mut degraded = None;
        let mut recovered = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && (degraded.is_none() || recovered.is_none()) {
            if let Some(ev) = rx
                .recv_timeout(Duration::from_millis(50))
                .expect("recv_timeout")
                && let Some(kit_event::Payload::KitHealth(health)) = ev.payload
            {
                if health.kind == KitHealthKind::SourceDegraded as i32 {
                    degraded = Some(health);
                } else if health.kind == KitHealthKind::SourceRecovered as i32 {
                    recovered = Some(health);
                }
            }
        }

        if let Ok(mut flag) = stop_state.0.lock() {
            *flag = true;
            stop_state.1.notify_all();
        }
        hub.close_all();
        worker.join().expect("join worker");

        let deg = degraded.expect("expected SourceDegraded event");
        assert_eq!(deg.source_gaps.len(), 1);
        assert_eq!(deg.source_gaps[0].status, KitSourceStatus::Degraded as i32);
        assert_eq!(
            deg.source_gaps[0].status_reason,
            KitSourceDegradationReason::SensorError as i32
        );
        assert_eq!(
            deg.source_gaps[0].gap_reason_other.as_deref(),
            Some(crate::error::CODE_DISCOVERY)
        );

        let rec = recovered.expect("expected SourceRecovered event");
        assert_eq!(rec.source_gaps.len(), 1);
        assert_eq!(rec.source_gaps[0].status, KitSourceStatus::Available as i32);
    }
}
