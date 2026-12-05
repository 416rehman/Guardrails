// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;

use grdr_ipc_os::proto_io::{DuplexPipe, ProtoIpcStream};
use grdr_os_clock::SystemClock;
use grdr_os_service::supervision::ChildLifecycle;
use grdr_wire::frame::embedded_max_frame_bytes;
use grdr_wire::messages::{
    BundleLoadFrame, EngineForwardFrame, EngineResultFrame, ErrorFrame, HandoverStage,
    LocalResponseFrame, UplinkEventFrame,
};
use grdr_wire::peer_auth::{OsPeerClaims, Profile, ServerIdentityPolicy, accept};

use super::io_thread::check_reply;
use super::slots::LinkShared;
use super::*;
use crate::child_loop::supervise_children;
use crate::state::DaemonState;
use crate::supervisor::{RestartSpec, SupervisedChild, open_child_channel};
use crate::uplink_transport::{UplinkOrigin, UplinkSession};

const IDLE_CHILD_ENV: &str = "GRDR_TEST_IDLE_CHILD";
/// The daemon runs one supervision tick per second; every tick must finish inside it.
const SUPERVISION_PERIOD: Duration = Duration::from_secs(1);

type PipeStream = ProtoIpcStream<DuplexPipe<std::io::PipeReader, std::io::PipeWriter>>;

#[derive(Clone, Copy)]
enum EngineBehaviour {
    /// Answers every frame after `delay`.
    Respond { delay: Duration },
    /// Answers heartbeats but never answers a decision or a command until `release` fires.
    StallOnForward,
    /// Answers nothing, like a suspended process, until `release` fires.
    Frozen,
    /// Answers every frame at once, but reports every engine control command as failed.
    RefuseControls,
}

struct FakeEngine {
    thread: JoinHandle<()>,
    release: SyncSender<()>,
    bundle_epochs: Receiver<u64>,
    /// The argument of every engine control command received, in order.
    controls: Receiver<String>,
}

fn budget(frame_io: Duration) -> LinkBudget {
    let limits = LinkBudget::from_limits().expect("limits");
    LinkBudget {
        frame_io,
        queue_wait: frame_io,
        hang_after: frame_io.saturating_mul(3),
        ..limits
    }
}

fn pipe_stream(
    reader: std::io::PipeReader,
    writer: std::io::PipeWriter,
    timeout: Duration,
) -> PipeStream {
    ProtoIpcStream::with_timeouts(DuplexPipe::new(reader, writer), timeout, timeout)
}

/// Opens a daemon channel to an in-process child of `role` that follows `behaviour`.
fn connect_fake(
    role: ChildRole,
    behaviour: EngineBehaviour,
    daemon_timeout: Duration,
) -> (AuthenticatedChannel<PipeStream>, FakeEngine) {
    let (engine_r, daemon_w) = std::io::pipe().expect("pipe");
    let (daemon_r, engine_w) = std::io::pipe().expect("pipe");
    let (release, release_rx) = sync_channel::<()>(1);
    let (bundle_tx, bundle_epochs) = mpsc::channel::<u64>();
    let (control_tx, controls) = mpsc::channel::<String>();
    let thread = std::thread::spawn(move || {
        run_fake_engine(
            role,
            pipe_stream(engine_r, engine_w, Duration::from_secs(30)),
            behaviour,
            &release_rx,
            (&bundle_tx, &control_tx),
        );
    });
    // The handshake is not under test; only the link's frames use the short timeout.
    let mut channel = open_child_channel(
        role,
        pipe_stream(daemon_r, daemon_w, Duration::from_secs(30)),
    )
    .expect("handshake with fake child");
    channel
        .stream_mut()
        .set_timeouts(daemon_timeout, daemon_timeout)
        .expect("link timeouts");
    (
        channel,
        FakeEngine {
            thread,
            release,
            bundle_epochs,
            controls,
        },
    )
}

fn connect_fake_engine(
    behaviour: EngineBehaviour,
    daemon_timeout: Duration,
) -> (AuthenticatedChannel<PipeStream>, FakeEngine) {
    connect_fake(ChildRole::Engine, behaviour, daemon_timeout)
}

fn run_fake_engine(
    role: ChildRole,
    stream: PipeStream,
    behaviour: EngineBehaviour,
    release: &Receiver<()>,
    (bundles, controls): (&mpsc::Sender<u64>, &mpsc::Sender<String>),
) {
    let policy = ServerIdentityPolicy {
        profile: Profile::Inherited,
        allowed_client_uids: vec![],
        allowed_windows_sids: vec![],
        minimum_integrity_rid: 0,
        reject_app_container: false,
        require_start_time_before_connect: false,
        require_open_as_self_pipe_check: false,
        require_kernel_peer_token: false,
    };
    let max = embedded_max_frame_bytes().expect("limits");
    let Ok(pending) = accept(stream, &OsPeerClaims::Inherited, 0, &policy) else {
        return;
    };
    let Ok((mut chan, _)) =
        pending.first_frame(role.service_kind(), "", 1, HandoverStage::Normal, max)
    else {
        return;
    };
    let answers_request = || match behaviour {
        EngineBehaviour::Respond { delay } => {
            std::thread::sleep(delay);
            true
        }
        EngineBehaviour::RefuseControls => true,
        EngineBehaviour::StallOnForward | EngineBehaviour::Frozen => {
            let _ = release.recv_timeout(Duration::from_secs(20));
            false
        }
    };
    let mut held_epoch = None;
    while let Ok(frame) = chan.recv_frame() {
        if matches!(behaviour, EngineBehaviour::Frozen) {
            let _ = release.recv_timeout(Duration::from_secs(20));
            return;
        }
        let reply = match frame.payload {
            // Like grdr-engine, a heartbeat reply reports the epoch of the loaded bundle.
            Some(WirePayload::Heartbeat(hb)) => WirePayload::Heartbeat(HeartbeatFrame {
                epoch: held_epoch.unwrap_or(hb.epoch),
                ..hb
            }),
            Some(WirePayload::BundleLoad(bundle)) => {
                held_epoch = Some(bundle.epoch);
                let _ = bundles.send(bundle.epoch);
                continue;
            }
            Some(WirePayload::EngineForward(fwd)) => {
                // Like grdr-engine, a decision for another epoch than the loaded bundle's ends it.
                if held_epoch.is_some_and(|held| held != fwd.epoch) || !answers_request() {
                    return;
                }
                WirePayload::EngineResult(EngineResultFrame {
                    request_id: fwd.request_id,
                    attempt_id: fwd.attempt_id,
                    epoch: fwd.epoch,
                    ..EngineResultFrame::default()
                })
            }
            Some(WirePayload::UplinkCommand(cmd)) => {
                if !answers_request() {
                    return;
                }
                WirePayload::UplinkEvent(UplinkEventFrame {
                    command_id: cmd.command_id,
                    ..UplinkEventFrame::default()
                })
            }
            Some(WirePayload::LocalRequest(req)) => {
                let _ = controls.send(req.argument);
                WirePayload::LocalResponse(LocalResponseFrame {
                    request_id: req.request_id,
                    ok: !matches!(behaviour, EngineBehaviour::RefuseControls),
                    ..LocalResponseFrame::default()
                })
            }
            _ => continue,
        };
        if chan
            .send_frame(WireFrame::with_payload(1, 0, reply))
            .is_err()
        {
            return;
        }
    }
}

fn forward(n: u64) -> EngineForwardFrame {
    EngineForwardFrame {
        request_id: format!("fwd-{n}"),
        attempt_id: format!("att-{n}"),
        epoch: n,
        ..EngineForwardFrame::default()
    }
}

fn heartbeat(seq: u64) -> HeartbeatFrame {
    HeartbeatFrame {
        seq,
        ..HeartbeatFrame::default()
    }
}

/// A real process that stays idle until killed, so supervision can kill and reap it.
fn idle_child_process() -> Child {
    Command::new(std::env::current_exe().expect("test exe"))
        .args([
            "--exact",
            "supervisor::child_link::tests::idle_child_process_entry",
            "--ignored",
        ])
        .env(IDLE_CHILD_ENV, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn idle child")
}

fn test_state(tag: &str) -> (std::path::PathBuf, DaemonState) {
    let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
        "grdr-daemon-{tag}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let state = DaemonState::initialize_unprivileged_for_test(
        base.join("data"),
        base.join("state"),
        grdr_model::InstallProfile::User,
    )
    .expect("daemon state");
    (base, state)
}

fn child_spec(role: ChildRole, base: &std::path::Path) -> RestartSpec {
    RestartSpec {
        role,
        bin_path: base.join(format!("{}-not-installed", role.name())),
        extra_args: Vec::new(),
        work_dir: base.join(format!("{}-work", role.label())),
        ladder_path: base.join(format!("{}-ladder.bin", role.label())),
        protected_profile: false,
        uplink_origin: None,
    }
}

#[test]
#[ignore = "entry point for the idle child process started by the supervision tests"]
fn idle_child_process_entry() {
    if std::env::var_os(IDLE_CHILD_ENV).is_some() {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[test]
fn reply_checks_refuse_uncorrelated_and_unexpected_frames() {
    let engine_expect = ReplyExpectation::EngineResult {
        request_id: "r1".into(),
        attempt_id: "a1".into(),
    };
    let result = |request_id: &str, attempt_id: &str| {
        WireFrame::with_payload(
            1,
            0,
            WirePayload::EngineResult(EngineResultFrame {
                request_id: request_id.into(),
                attempt_id: attempt_id.into(),
                ..EngineResultFrame::default()
            }),
        )
    };
    assert_eq!(check_reply(&engine_expect, &result("r1", "a1")), Ok(()));
    assert_eq!(
        check_reply(&engine_expect, &result("r2", "a1")),
        Err(LinkFault::StreamDesync)
    );
    assert_eq!(
        check_reply(&engine_expect, &result("r1", "a2")),
        Err(LinkFault::StreamDesync)
    );
    let hb = WireFrame::with_payload(1, 0, WirePayload::Heartbeat(heartbeat(7)));
    assert_eq!(
        check_reply(&engine_expect, &hb),
        Err(LinkFault::UnexpectedFrame)
    );
    assert_eq!(
        check_reply(&ReplyExpectation::Heartbeat { seq: 8 }, &hb),
        Err(LinkFault::StreamDesync)
    );
    assert_eq!(
        check_reply(
            &ReplyExpectation::LocalResponse {
                request_id: "c1".into()
            },
            &hb
        ),
        Err(LinkFault::UnexpectedFrame)
    );
    let uplink = |command_id: &str| {
        WireFrame::with_payload(
            1,
            0,
            WirePayload::UplinkEvent(UplinkEventFrame {
                command_id: command_id.into(),
                ..UplinkEventFrame::default()
            }),
        )
    };
    let uplink_expect = ReplyExpectation::UplinkEvent {
        command_id: "u1".into(),
    };
    assert_eq!(check_reply(&uplink_expect, &uplink("u1")), Ok(()));
    for uncorrelated in ["", "u2"] {
        assert_eq!(
            check_reply(&uplink_expect, &uplink(uncorrelated)),
            Err(LinkFault::StreamDesync)
        );
    }
    let unnamed = ReplyExpectation::UplinkEvent {
        command_id: String::new(),
    };
    assert_eq!(
        check_reply(&unnamed, &uplink("")),
        Err(LinkFault::StreamDesync)
    );
    let error = WireFrame::with_payload(
        1,
        0,
        WirePayload::Error(ErrorFrame {
            code: "GRDR-DAEM-0014".into(),
            ..ErrorFrame::default()
        }),
    );
    assert_eq!(
        check_reply(&uplink_expect, &error),
        Err(LinkFault::UnexpectedFrame)
    );
    assert_eq!(
        check_reply(
            &ReplyExpectation::UpdaterEvent {
                command_id: "p1".into()
            },
            &error
        ),
        Err(LinkFault::UnexpectedFrame)
    );
}

#[test]
fn concurrent_requests_multiplex_without_starving_heartbeats() {
    let budget = budget(Duration::from_millis(1_500));
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::from_millis(2),
        },
        budget.frame_io,
    );
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");

    let workers: Vec<_> = (0..8u64)
        .map(|worker| {
            let link = link.clone();
            std::thread::spawn(move || {
                for i in 0..20u64 {
                    let n = worker.saturating_mul(100).saturating_add(i);
                    let res = link.forward_to_engine(forward(n)).expect("forward");
                    assert_eq!(res.request_id, format!("fwd-{n}"));
                    assert_eq!(res.attempt_id, format!("att-{n}"));
                    assert_eq!(res.epoch, n);
                }
            })
        })
        .collect();

    let mut acked = 0u32;
    let mut seq = 0u64;
    while !workers.iter().all(JoinHandle::is_finished) {
        let tick = Instant::now();
        match link.health(Instant::now()) {
            LinkHealth::Live { acked: Some(hb) } => {
                assert!(hb.seq <= seq);
                acked = acked.saturating_add(1);
            }
            LinkHealth::Live { acked: None } => {}
            LinkHealth::Faulted(fault) => panic!("link faulted: {fault:?}"),
        }
        seq = seq.saturating_add(1);
        link.queue_heartbeat(heartbeat(seq));
        assert!(
            tick.elapsed() < Duration::from_millis(250),
            "a supervision tick must not wait on requests in flight"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    for worker in workers {
        worker.join().expect("worker");
    }
    std::thread::sleep(Duration::from_millis(50));
    if let LinkHealth::Live { acked: Some(_) } = link.health(Instant::now()) {
        acked = acked.saturating_add(1);
    }
    assert!(acked > 0, "heartbeats must be answered between requests");
    assert_eq!(link.pending(), 0);
    drop(link);
    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
}

#[test]
fn heartbeats_jump_a_queue_longer_than_the_queue_wait() {
    let budget = budget(Duration::from_millis(300));
    let (base, _state) = test_state("hb-priority");
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::from_millis(50),
        },
        budget.frame_io,
    );
    let spec = child_spec(ChildRole::Engine, &base);
    let mut child = SupervisedChild::from_channel(
        &spec,
        idle_child_process(),
        channel,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    let stop = Arc::new(AtomicBool::new(false));
    let workers: Vec<_> = (0..16u64)
        .map(|worker| {
            let link = link.clone();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut n = worker.saturating_mul(10_000);
                while !stop.load(Ordering::Acquire) {
                    n = n.saturating_add(1);
                    let _ = link.forward_to_engine(forward(n));
                }
            })
        })
        .collect();

    let mut peak_missed = 0u32;
    for seq in 1..=15u64 {
        assert!(
            child.heartbeat_tick(seq, 0, 1, jiff::Timestamp::now()),
            "a busy but answering child must stay supervised: {:?}",
            child.unhealthy_reason
        );
        if let ChildLifecycle::Running { missed_beats, .. } = child.monitor.lifecycle() {
            peak_missed = peak_missed.max(*missed_beats);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    stop.store(true, Ordering::Release);
    for worker in workers {
        worker.join().expect("worker");
    }
    assert!(child.is_healthy());
    assert!(
        peak_missed < 2,
        "heartbeats must not wait behind queued requests ({peak_missed} missed)"
    );
    drop(child);
    drop(link);
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_child_that_stops_answering_faults_the_link_and_frees_callers() {
    let budget = budget(Duration::from_millis(200));
    let (channel, engine) = connect_fake_engine(EngineBehaviour::StallOnForward, budget.frame_io);
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");

    let started = Instant::now();
    let err = link.forward_to_engine(forward(1)).expect_err("stalled");
    assert!(started.elapsed() < budget.caller_wait());
    let text = err.to_string();
    assert!(text.starts_with("GRDR-DAEM-0014"), "{text}");
    assert!(text.contains("engine-reply-timeout-or-eof"), "{text}");
    assert_eq!(
        link.health(Instant::now()),
        LinkHealth::Faulted(LinkFault::ReplyFailed)
    );
    let refused = link.forward_to_engine(forward(2)).expect_err("faulted");
    assert!(refused.to_string().contains("engine-reply-timeout-or-eof"));
    assert!(!link.queue_heartbeat(heartbeat(1)));
    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
}

#[test]
fn an_unanswered_heartbeat_reports_the_child_unresponsive() {
    let budget = budget(Duration::from_millis(200));
    let (channel, engine) = connect_fake_engine(EngineBehaviour::Frozen, budget.frame_io);
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");

    assert!(link.queue_heartbeat(heartbeat(1)));
    let deadline = Instant::now() + Duration::from_secs(5);
    let fault = loop {
        if let LinkHealth::Faulted(fault) = link.health(Instant::now()) {
            break fault;
        }
        assert!(Instant::now() < deadline, "the link must fault");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(fault, LinkFault::Unresponsive);
    assert_eq!(fault.reason(ChildRole::Engine), CHILD_UNRESPONSIVE);
    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
}

#[test]
fn requests_beyond_the_pending_bound_are_refused_as_overload() {
    let budget = LinkBudget {
        frame_io: Duration::from_secs(5),
        queue_wait: Duration::from_secs(5),
        hang_after: Duration::from_secs(15),
        ..budget(Duration::from_secs(5))
    };
    let max = budget.pending_max;
    let (channel, engine) = connect_fake_engine(EngineBehaviour::StallOnForward, budget.frame_io);
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let (done_tx, done_rx) = mpsc::channel::<bool>();
    let callers: Vec<_> = (0..u64::from(max))
        .map(|n| {
            let link = link.clone();
            let done = done_tx.clone();
            std::thread::spawn(move || {
                let _ = done.send(link.forward_to_engine(forward(n)).is_err());
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    while link.pending() < max && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(link.pending(), max);
    let err = link.forward_to_engine(forward(999)).expect_err("overload");
    assert_eq!(
        err,
        SupervisorError::Overloaded {
            role: ChildRole::Engine.name()
        }
    );
    assert!(err.to_string().starts_with("GRDR-DAEM-0013"));
    assert!(
        link.queue_heartbeat(heartbeat(1)),
        "a full queue must still take a heartbeat"
    );

    link.close();
    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
    for caller in callers {
        caller.join().expect("caller");
    }
    drop(done_tx);
    assert!(done_rx.iter().all(|failed| failed));
}

#[test]
fn concurrent_bundle_pushes_reach_the_engine_in_epoch_order() {
    let (base, state) = test_state("bundle-order");
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    let spec = child_spec(ChildRole::Engine, &base);
    let child = SupervisedChild::from_channel(
        &spec,
        idle_child_process(),
        channel,
        budget(Duration::from_secs(5)),
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    state.engine.lock().expect("slot").child = Some(child);

    let pushers: Vec<_> = (0..4)
        .map(|_| {
            let state = state.clone();
            std::thread::spawn(move || {
                for _ in 0..8 {
                    let _ = state.recompile_floor(None);
                }
            })
        })
        .collect();
    for pusher in pushers {
        pusher.join().expect("pusher");
    }
    let mut seen = Vec::new();
    while let Ok(epoch) = engine
        .bundle_epochs
        .recv_timeout(Duration::from_millis(500))
    {
        seen.push(epoch);
    }
    assert!(
        seen.len() >= 32,
        "every push must reach the engine: {seen:?}"
    );
    assert!(
        seen.windows(2).all(|pair| pair.first() <= pair.get(1)),
        "bundles must never go back in epoch: {seen:?}"
    );
    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_bundle_waits_for_the_push_in_progress() {
    let (base, state) = test_state("bundle-wait");
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    let child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Engine, &base),
        idle_child_process(),
        channel,
        budget(Duration::from_secs(5)),
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    state.engine.lock().expect("slot").child = Some(child);

    let in_progress = state.bundle_push.lock().expect("push lock");
    let pusher = {
        let state = state.clone();
        std::thread::spawn(move || {
            let _ = state.recompile_floor(None);
        })
    };
    assert!(
        engine
            .bundle_epochs
            .recv_timeout(Duration::from_millis(300))
            .is_err(),
        "a bundle must not be sent while another push is in progress"
    );
    drop(in_progress);
    pusher.join().expect("pusher");
    assert!(
        engine
            .bundle_epochs
            .recv_timeout(Duration::from_secs(5))
            .is_ok()
    );
    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_bundle_is_delivered_however_long_it_queued_while_decisions_are_shed() {
    let budget = LinkBudget {
        frame_io: Duration::from_secs(2),
        queue_wait: Duration::from_millis(100),
        hang_after: Duration::from_secs(6),
        ..budget(Duration::from_secs(2))
    };
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::from_millis(500),
        },
        budget.frame_io,
    );
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let slow = {
        let link = link.clone();
        std::thread::spawn(move || link.forward_to_engine(forward(1)))
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while link.pending() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let bundle = {
        let link = link.clone();
        std::thread::spawn(move || {
            link.send_bundle(BundleLoadFrame {
                epoch: 7,
                ..BundleLoadFrame::default()
            })
        })
    };
    let shed = {
        let link = link.clone();
        std::thread::spawn(move || {
            link.forward_to_engine(EngineForwardFrame {
                epoch: 7,
                ..forward(2)
            })
        })
    };
    assert!(slow.join().expect("slow").is_ok());
    assert!(bundle.join().expect("bundle").is_ok());
    assert_eq!(
        shed.join().expect("shed"),
        Err(SupervisorError::Overloaded {
            role: ChildRole::Engine.name()
        })
    );
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(2)),
        Ok(7)
    );
    assert!(matches!(
        link.health(Instant::now()),
        LinkHealth::Live { .. }
    ));
    drop(link);
    engine.thread.join().expect("engine thread");
}

#[test]
fn a_decision_is_never_sent_behind_a_bundle_of_another_epoch() {
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    let link =
        ChildLink::start(ChildRole::Engine, channel, budget(Duration::from_secs(5))).expect("link");
    link.send_bundle(BundleLoadFrame {
        epoch: 3,
        ..BundleLoadFrame::default()
    })
    .expect("bundle");
    for stale in [2, 4] {
        assert_eq!(
            link.forward_to_engine(forward(stale)),
            Err(SupervisorError::EpochMismatch {
                role: ChildRole::Engine.name(),
                requested: stale,
                held: 3,
            })
        );
    }
    assert_eq!(
        link.forward_to_engine(forward(3)).map(|res| res.epoch),
        Ok(3)
    );
    assert!(matches!(
        link.health(Instant::now()),
        LinkHealth::Live { .. }
    ));
    drop(link);
    engine.thread.join().expect("engine thread");
}

#[test]
fn a_bundle_sent_while_the_queue_is_full_brings_decisions_back_to_the_engine() {
    let budget = LinkBudget {
        frame_io: Duration::from_secs(2),
        queue_wait: Duration::from_secs(2),
        hang_after: Duration::from_secs(6),
        pending_max: 4,
        ..budget(Duration::from_secs(2))
    };
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::from_millis(200),
        },
        budget.frame_io,
    );
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let under = |epoch: u64, n: u64| EngineForwardFrame {
        epoch,
        ..forward(n)
    };
    link.send_bundle(BundleLoadFrame {
        epoch: 1,
        ..BundleLoadFrame::default()
    })
    .expect("first bundle");
    let queued: Vec<_> = (0..u64::from(budget.pending_max))
        .map(|n| {
            let link = link.clone();
            std::thread::spawn(move || link.forward_to_engine(under(1, n)))
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    while link.pending() < budget.pending_max && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        link.forward_to_engine(under(1, 99)),
        Err(SupervisorError::Overloaded {
            role: ChildRole::Engine.name()
        }),
        "the queue must be full"
    );

    link.send_bundle(BundleLoadFrame {
        epoch: 2,
        ..BundleLoadFrame::default()
    })
    .expect("a full queue must not refuse a bundle");
    assert_eq!(
        link.forward_to_engine(under(2, 100)).map(|res| res.epoch),
        Ok(2)
    );
    for caller in queued {
        let result = caller.join().expect("caller");
        assert!(
            result.as_ref().is_ok_and(|res| res.epoch == 1)
                || result
                    == Err(SupervisorError::EpochMismatch {
                        role: ChildRole::Engine.name(),
                        requested: 1,
                        held: 2,
                    }),
            "{result:?}"
        );
    }
    assert_eq!(engine.bundle_epochs.try_iter().collect::<Vec<_>>(), [1, 2]);
    assert!(matches!(
        link.health(Instant::now()),
        LinkHealth::Live { .. }
    ));
    drop(link);
    engine.thread.join().expect("engine thread");
}

#[test]
fn a_faulted_link_reports_the_link_failure_before_an_epoch_mismatch() {
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    let link =
        ChildLink::start(ChildRole::Engine, channel, budget(Duration::from_secs(5))).expect("link");
    link.send_bundle(BundleLoadFrame {
        epoch: 3,
        ..BundleLoadFrame::default()
    })
    .expect("bundle");
    link.close();
    let err = link.forward_to_engine(forward(2)).expect_err("closed link");
    assert!(err.to_string().starts_with("GRDR-DAEM-0014"), "{err}");
    drop(link);
    engine.thread.join().expect("engine thread");
}

#[test]
fn policy_placed_after_the_io_thread_stopped_is_refused_at_once() {
    let shared = LinkShared::new();
    assert!(shared.close_policy().is_empty());
    let op = Box::new(LinkOp {
        frame: WireFrame::with_payload(1, 0, WirePayload::BundleLoad(BundleLoadFrame::default())),
        expect: ReplyExpectation::NoReply,
        shed_after: None,
        reply: None,
    });
    assert_eq!(shared.place_policy(op), Err(LinkFault::Closed));
    assert!(shared.take_policy().is_none());
}

/// Fills an engine's queue with decisions under the daemon's epoch and returns their callers.
fn fill_engine_queue(
    state: &DaemonState,
    link: &ChildLink,
    pending_max: u32,
) -> Vec<JoinHandle<Result<EngineResultFrame, SupervisorError>>> {
    let epoch = state.inner.lock().expect("state").epoch;
    let callers = (0..u64::from(pending_max))
        .map(|n| {
            let link = link.clone();
            std::thread::spawn(move || {
                link.forward_to_engine(EngineForwardFrame {
                    epoch,
                    ..forward(n)
                })
            })
        })
        .collect();
    let deadline = deadline_after(Duration::from_secs(5));
    while link.pending() < pending_max && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(link.pending(), pending_max, "the queue must be full");
    callers
}

#[test]
fn a_check_in_under_a_full_queue_still_brings_the_engine_its_keys_and_bundle() {
    let (base, state) = test_state("checkin-full-queue");
    let budget = LinkBudget {
        frame_io: Duration::from_secs(2),
        queue_wait: Duration::from_secs(2),
        hang_after: Duration::from_secs(6),
        pending_max: 4,
        ..budget(Duration::from_secs(2))
    };
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::from_millis(300),
        },
        budget.frame_io,
    );
    let child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Engine, &base),
        idle_child_process(),
        channel,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    state.engine.lock().expect("slot").child = Some(child);
    state.recompile_floor(None).expect("first bundle");
    let before = state.inner.lock().expect("state").epoch;
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(before)
    );

    let queued = fill_engine_queue(&state, &link, budget.pending_max);
    // What a check-in does once the reply is applied: new keys, then the new policy.
    crate::engine_snapshot::sync_engine_trust_keys(&state).expect("trust keys");
    state
        .recompile_floor(None)
        .expect("a full queue must not fail a saved policy change");
    let after = state.inner.lock().expect("state").epoch;
    assert!(after > before);

    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(after)
    );
    assert!(
        engine
            .controls
            .try_iter()
            .any(|argument| argument == "trust_keys_sync"),
        "the trust keys must reach the engine"
    );
    assert!(matches!(
        link.health(Instant::now()),
        LinkHealth::Live { .. }
    ));
    for caller in queued {
        let _ = caller.join().expect("caller");
    }
    state.engine.lock().expect("slot").child = None;
    drop(link);
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_failed_trust_key_sync_restarts_the_engine() {
    let (base, state) = test_state("key-sync-failed");
    let (channel, engine) =
        connect_fake_engine(EngineBehaviour::RefuseControls, Duration::from_secs(5));
    let spec = child_spec(ChildRole::Engine, &base);
    let child = SupervisedChild::from_channel(
        &spec,
        idle_child_process(),
        channel,
        budget(Duration::from_secs(5)),
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    {
        let mut slot = state.engine.lock().expect("slot");
        slot.spec = Some(spec);
        slot.child = Some(child);
    }

    crate::engine_snapshot::sync_engine_trust_keys(&state)
        .expect("a refused key sync must not fail the saved change");
    assert_eq!(
        engine
            .controls
            .recv_timeout(Duration::from_secs(5))
            .as_deref(),
        Ok("trust_keys_sync")
    );
    assert_eq!(
        link.health(Instant::now()),
        LinkHealth::Faulted(LinkFault::Closed),
        "an engine without the new keys must not keep serving"
    );

    supervise_children(&state, &SystemClock::new(), 1);
    let slot = state.engine.lock().expect("slot");
    assert!(slot.child.is_none(), "the engine must be restarted");
    assert!(slot.spec.is_some(), "the restart spec must be kept");
    drop(slot);
    drop(link);
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn an_engine_that_missed_a_bundle_is_sent_it_again() {
    let (base, state) = test_state("policy-lag");
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    let spec = child_spec(ChildRole::Engine, &base);
    let child = SupervisedChild::from_channel(
        &spec,
        idle_child_process(),
        channel,
        budget(Duration::from_secs(5)),
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    {
        let mut slot = state.engine.lock().expect("slot");
        slot.spec = Some(spec);
        slot.child = Some(child);
    }
    let held = state.inner.lock().expect("state").epoch;
    link.send_bundle(BundleLoadFrame {
        epoch: held,
        ..BundleLoadFrame::default()
    })
    .expect("bundle");
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(held)
    );
    // The daemon moves on to a policy whose bundle never reached the engine.
    let missed = held.saturating_add(1);
    state.inner.lock().expect("state").epoch = missed;

    let clock = SystemClock::new();
    let mut resent = None;
    for seq in 1..=10u64 {
        supervise_children(&state, &clock, seq);
        if let Ok(epoch) = engine.bundle_epochs.try_recv() {
            resent = Some((seq, epoch));
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let (seq, epoch) = resent.expect("the missed bundle must be sent again");
    assert_eq!(epoch, missed);
    assert!(
        seq >= 3,
        "one lagging heartbeat reply alone must not resend: tick {seq}"
    );
    assert!(
        state.engine.lock().expect("slot").child.is_some(),
        "no restart needed"
    );

    state.engine.lock().expect("slot").child = None;
    drop(link);
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn supervision_ticks_on_schedule_and_restarts_a_stalled_engine() {
    let (base, state) = test_state("stall");
    let budget = LinkBudget {
        frame_io: Duration::from_millis(100),
        queue_wait: Duration::from_millis(100),
        hang_after: Duration::from_millis(400),
        ..budget(Duration::from_millis(100))
    };
    let (channel, engine) =
        connect_fake_engine(EngineBehaviour::StallOnForward, Duration::from_secs(30));
    let spec = child_spec(ChildRole::Engine, &base);
    let child = SupervisedChild::from_channel(
        &spec,
        idle_child_process(),
        channel,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    {
        let mut slot = state.engine.lock().expect("slot");
        slot.spec = Some(spec);
        slot.child = Some(child);
    }

    let caller = std::thread::spawn(move || link.forward_to_engine(forward(1)));
    let clock = SystemClock::new();
    let tick_every = Duration::from_millis(100);
    let started = Instant::now();
    let mut restarted_after = None;
    for seq in 1..=30u64 {
        let tick = Instant::now();
        supervise_children(&state, &clock, seq);
        assert!(
            tick.elapsed() < SUPERVISION_PERIOD,
            "supervision tick {seq} took {:?} with a request in flight",
            tick.elapsed()
        );
        let slot = state.engine.lock().expect("slot");
        if slot.child.is_none() {
            assert!(slot.spec.is_some(), "the restart spec must be kept");
            assert!(
                slot.retry_not_before_s > 0,
                "a failed respawn must back off"
            );
            restarted_after = Some(started.elapsed());
            break;
        }
        drop(slot);
        std::thread::sleep(tick_every);
    }
    let detected = restarted_after.expect("stalled engine must be detected");
    assert!(
        detected < budget.hang_after + SUPERVISION_PERIOD,
        "detected after {detected:?}"
    );
    let degraded = state.inner.lock().expect("state").degraded_reason.clone();
    assert!(
        degraded.starts_with("engine-respawn-failed") || degraded == CHILD_UNRESPONSIVE,
        "{degraded}"
    );
    assert!(caller.join().expect("caller").is_err());

    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn an_uplink_transport_refresh_never_holds_up_supervision() {
    let (base, state) = test_state("uplink-refresh");
    let budget = LinkBudget {
        frame_io: Duration::from_millis(500),
        queue_wait: Duration::from_millis(500),
        hang_after: Duration::from_secs(2),
        ..budget(Duration::from_millis(500))
    };
    let (channel, uplink) = connect_fake(
        ChildRole::Uplink,
        EngineBehaviour::StallOnForward,
        Duration::from_secs(30),
    );
    let spec = RestartSpec {
        uplink_origin: Some(UplinkOrigin {
            server_url: "https://fleet.example".into(),
            deployment_id: "dep-test".into(),
        }),
        ..child_spec(ChildRole::Uplink, &base)
    };
    let child = SupervisedChild::from_channel(
        &spec,
        idle_child_process(),
        channel,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised uplink");
    let link = child.link().clone();
    state.uplink_child.lock().expect("slot").child = Some(child);

    let refresher = {
        let state = state.clone();
        std::thread::spawn(move || {
            UplinkSession::from_slot(&state.uplink_child)
                .expect("session")
                .ready_link(&state)
                .map(|_| ())
        })
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while link.pending() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        link.pending(),
        1,
        "the refresh must be waiting on the uplink"
    );
    drop(link);
    let clock = SystemClock::new();
    for seq in 1..=5u64 {
        let tick = Instant::now();
        supervise_children(&state, &clock, seq);
        assert!(
            tick.elapsed() < Duration::from_millis(250),
            "supervision tick {seq} waited {:?} on an uplink refresh",
            tick.elapsed()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(refresher.join().expect("refresher").is_err());

    state.uplink_child.lock().expect("slot").child = None;
    let _ = uplink.release.try_send(());
    uplink.thread.join().expect("uplink thread");
    let _ = std::fs::remove_dir_all(&base);
}
