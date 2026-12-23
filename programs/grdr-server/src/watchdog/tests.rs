// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The synthetic sensor against tokio's paused clock, so every deadline is deterministic.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::oneshot;

use super::*;
use crate::metrics::{Registry, test_limits};
use crate::store::{AppState, BackendTrust, SeedMode, StorageBackend};

/// A probe whose answer the test flips, and which can hang instead of answering.
struct Switch {
    path: ProbePath,
    passing: Arc<AtomicBool>,
    hanging: Arc<AtomicBool>,
}

impl Probe for Switch {
    fn path(&self) -> ProbePath {
        self.path
    }

    fn run(&self) -> ProbeFuture<'_> {
        Box::pin(async move {
            if self.hanging.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.passing.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(ProbeFailure::Refused)
            }
        })
    }
}

struct Rig {
    watchdog: Watchdog,
    registry: Registry,
    passing: Arc<AtomicBool>,
    hanging: Arc<AtomicBool>,
}

fn schedule() -> Schedule {
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    Schedule::from_limits(&limits.server.watchdog)
}

fn rig(path: ProbePath) -> Rig {
    let passing = Arc::new(AtomicBool::new(true));
    let hanging = Arc::new(AtomicBool::new(false));
    let probe = Switch {
        path,
        passing: Arc::clone(&passing),
        hanging: Arc::clone(&hanging),
    };
    Rig {
        watchdog: Watchdog::new(vec![Box::new(probe)], schedule(), Instant::now()),
        registry: Registry::new(&test_limits()).unwrap(),
        passing,
        hanging,
    }
}

fn failures(registry: &Registry, path: ProbePath) -> u64 {
    registry.probe_failure_count(path)
}

#[tokio::test(start_paused = true)]
async fn a_stalled_path_raises_its_alarm_inside_ten_minutes() {
    let mut rig = rig(ProbePath::Detect);
    let schedule = schedule();
    rig.watchdog.tick(&rig.registry).await;
    let last_pass = Instant::now();
    rig.passing.store(false, Ordering::SeqCst);

    let mut alarmed_at = None;
    for _ in 0..8 {
        tokio::time::advance(schedule.interval).await;
        rig.watchdog.tick(&rig.registry).await;
        if rig.registry.alarm(ProbePath::Detect) {
            alarmed_at = Some(Instant::now());
            break;
        }
    }
    let alarmed_at = alarmed_at.expect("the alarm must be raised");
    assert!(alarmed_at.duration_since(last_pass) <= Duration::from_secs(600));
    assert!(alarmed_at.duration_since(last_pass) >= schedule.alarm_after);
    assert!(matches!(
        rig.watchdog.state_of(ProbePath::Detect),
        Some(PathState::Alarmed { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn one_missed_probe_is_failing_not_alarmed() {
    let mut rig = rig(ProbePath::Query);
    rig.watchdog.tick(&rig.registry).await;
    rig.passing.store(false, Ordering::SeqCst);
    tokio::time::advance(schedule().interval).await;
    rig.watchdog.tick(&rig.registry).await;
    assert!(!rig.registry.alarm(ProbePath::Query));
    assert!(matches!(
        rig.watchdog.state_of(ProbePath::Query),
        Some(PathState::Failing { .. })
    ));
    assert_eq!(failures(&rig.registry, ProbePath::Query), 1);
}

#[tokio::test(start_paused = true)]
async fn a_passing_probe_clears_the_alarm() {
    let mut rig = rig(ProbePath::Ingest);
    rig.passing.store(false, Ordering::SeqCst);
    for _ in 0..4 {
        tokio::time::advance(schedule().interval).await;
        rig.watchdog.tick(&rig.registry).await;
    }
    assert!(rig.registry.alarm(ProbePath::Ingest));
    rig.passing.store(true, Ordering::SeqCst);
    tokio::time::advance(schedule().interval).await;
    rig.watchdog.tick(&rig.registry).await;
    assert!(!rig.registry.alarm(ProbePath::Ingest));
    assert!(matches!(
        rig.watchdog.state_of(ProbePath::Ingest),
        Some(PathState::Healthy { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn a_probe_that_never_answers_fails_at_its_deadline() {
    let mut rig = rig(ProbePath::Approval);
    rig.hanging.store(true, Ordering::SeqCst);
    let started = Instant::now();
    rig.watchdog.tick(&rig.registry).await;
    assert_eq!(Instant::now().duration_since(started), schedule().timeout);
    assert_eq!(failures(&rig.registry, ProbePath::Approval), 1);
}

#[tokio::test(start_paused = true)]
async fn the_running_sensor_alarms_without_being_driven_by_hand() {
    let rig = rig(ProbePath::Decide);
    rig.passing.store(false, Ordering::SeqCst);
    let Rig {
        watchdog, registry, ..
    } = rig;
    let registry = Arc::new(registry);
    let (stop, stopped) = oneshot::channel::<()>();
    let running = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move {
            watchdog
                .run(&registry, async {
                    let _ = stopped.await;
                })
                .await;
        })
    };
    tokio::time::sleep(Duration::from_secs(601)).await;
    assert!(registry.alarm(ProbePath::Decide));
    let _ = stop.send(());
    running.await.unwrap();
}

#[test]
fn only_a_failure_after_the_alarm_window_changes_a_healthy_path_to_alarmed() {
    let window = Duration::from_secs(600);
    let start = Instant::now();
    let healthy = PathState::Healthy { last_pass: start };
    let (failing, change) = healthy.after(false, start + Duration::from_secs(599), window);
    assert_eq!(
        (failing, change),
        (PathState::Failing { last_pass: start }, Change::Nothing)
    );
    let (alarmed, change) = failing.after(false, start + window, window);
    assert_eq!(
        (alarmed, change),
        (PathState::Alarmed { last_pass: start }, Change::Raised)
    );
    let (still, change) = alarmed.after(false, start + window * 2, window);
    assert_eq!((still, change), (alarmed, Change::Nothing));
}

fn server_state() -> AppState {
    AppState::init_with_boot_trust(
        grdr_ports::ProfileKind::Embedded,
        StorageBackend::Memory,
        SeedMode::Empty,
        BackendTrust::default(),
    )
    .unwrap()
}

fn real_watchdog(state: &AppState) -> Watchdog {
    let sequence = Arc::new(KnownBad::embedded().unwrap());
    Watchdog::new(for_state(state, &sequence), schedule(), Instant::now())
}

#[tokio::test(start_paused = true)]
async fn every_probe_of_a_healthy_server_passes() {
    let state = server_state();
    let mut watchdog = real_watchdog(&state);
    let registry = Registry::new(&test_limits()).unwrap();
    watchdog.tick(&registry).await;
    for path in ProbePath::ALL {
        assert_eq!(failures(&registry, *path), 0, "{}", path.as_str());
    }
}

#[tokio::test(start_paused = true)]
async fn a_wedged_store_alarms_the_paths_that_need_it_and_not_the_detector() {
    let state = server_state();
    let mut watchdog = real_watchdog(&state);
    let registry = Registry::new(&test_limits()).unwrap();
    let wedge = state.inner.write().await;
    for _ in 0..4 {
        tokio::time::advance(schedule().interval).await;
        watchdog.tick(&registry).await;
    }
    drop(wedge);
    for path in [
        ProbePath::Decide,
        ProbePath::Ingest,
        ProbePath::Approval,
        ProbePath::Query,
    ] {
        assert!(registry.alarm(path), "{} must alarm", path.as_str());
    }
    assert!(!registry.alarm(ProbePath::Detect));
}

#[tokio::test(start_paused = true)]
async fn a_detector_that_misses_the_known_bad_sequence_alarms_the_detect_path() {
    let state = server_state();
    let mut sequence = KnownBad::embedded().unwrap();
    sequence.expect_rule = "grdr.det.core.no-such-rule".to_owned();
    let mut watchdog = Watchdog::new(
        for_state(&state, &Arc::new(sequence)),
        schedule(),
        Instant::now(),
    );
    let registry = Registry::new(&test_limits()).unwrap();
    for _ in 0..4 {
        tokio::time::advance(schedule().interval).await;
        watchdog.tick(&registry).await;
    }
    assert!(registry.alarm(ProbePath::Detect));
    assert!(!registry.alarm(ProbePath::Query));
}

#[test]
fn the_synthetic_sequence_never_counts_as_detection_traffic() {
    let state = server_state();
    let registry = crate::metrics::init_for_tests();
    let before = registry.detect_events_total();
    let sequence = KnownBad::embedded().unwrap();
    let now = jiff::Timestamp::now();
    let fired = state
        .detect
        .judge_on_scratch_store(
            &sequence.organisation,
            sequence.device(),
            sequence.actions(now),
            state.detect_clock(now),
        )
        .unwrap();
    assert!(fired.contains(&sequence.expect_rule), "{fired:?}");
    assert_eq!(registry.detect_events_total(), before);
}
