// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;

use grdr_ipc_os::proto_io::{DuplexPipe, ProtoIpcStream};
use grdr_os_clock::SystemClock;
use grdr_wire::frame::embedded_max_frame_bytes;
use grdr_wire::messages::{
    EndpointServiceKind, HandoverStage, LocalResponseFrame, UplinkEventFrame,
};
use grdr_wire::peer_auth::{OsPeerClaims, Profile, ServerIdentityPolicy, accept};

use super::*;
use crate::child_loop::supervise_children;
use crate::state::DaemonState;
use crate::supervisor::{RestartSpec, SupervisedChild, open_child_channel};

const IDLE_CHILD_ENV: &str = "GRDR_TEST_IDLE_CHILD";
/// The daemon runs one supervision tick per second; every tick must finish inside it.
const SUPERVISION_PERIOD: Duration = Duration::from_secs(1);

type PipeStream = ProtoIpcStream<DuplexPipe<std::io::PipeReader, std::io::PipeWriter>>;

#[derive(Clone, Copy)]
enum EngineBehaviour {
    /// Answers every frame after `delay`.
    Respond { delay: Duration },
    /// Answers heartbeats but never answers a decision until `release` fires or ends.
    StallOnForward,
}

struct FakeEngine {
    thread: JoinHandle<()>,
    release: SyncSender<()>,
}

fn pipe_stream(
    reader: std::io::PipeReader,
    writer: std::io::PipeWriter,
    timeout: Duration,
) -> PipeStream {
    ProtoIpcStream::with_timeouts(DuplexPipe::new(reader, writer), timeout, timeout)
}

/// Opens a daemon channel to an in-process engine that follows `behaviour`.
fn connect_fake_engine(
    behaviour: EngineBehaviour,
    daemon_timeout: Duration,
) -> (AuthenticatedChannel<PipeStream>, FakeEngine) {
    let (engine_r, daemon_w) = std::io::pipe().expect("pipe");
    let (daemon_r, engine_w) = std::io::pipe().expect("pipe");
    let (release, release_rx) = sync_channel::<()>(1);
    let thread = std::thread::spawn(move || {
        run_fake_engine(
            pipe_stream(engine_r, engine_w, Duration::from_secs(30)),
            behaviour,
            &release_rx,
        );
    });
    let channel = open_child_channel(
        ChildRole::Engine,
        pipe_stream(daemon_r, daemon_w, daemon_timeout),
    )
    .expect("handshake with fake engine");
    (channel, FakeEngine { thread, release })
}

fn run_fake_engine(stream: PipeStream, behaviour: EngineBehaviour, release: &Receiver<()>) {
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
    let Ok((mut chan, _)) = pending.first_frame(
        EndpointServiceKind::ProviderEngine,
        "",
        1,
        HandoverStage::Normal,
        max,
    ) else {
        return;
    };
    while let Ok(frame) = chan.recv_frame() {
        let reply = match frame.payload {
            Some(WirePayload::Heartbeat(hb)) => WirePayload::Heartbeat(hb),
            Some(WirePayload::EngineForward(fwd)) => {
                match behaviour {
                    EngineBehaviour::Respond { delay } => std::thread::sleep(delay),
                    EngineBehaviour::StallOnForward => {
                        let _ = release.recv_timeout(Duration::from_secs(20));
                        return;
                    }
                }
                WirePayload::EngineResult(EngineResultFrame {
                    request_id: fwd.request_id,
                    attempt_id: fwd.attempt_id,
                    epoch: fwd.epoch,
                    ..EngineResultFrame::default()
                })
            }
            Some(WirePayload::LocalRequest(req)) => {
                WirePayload::LocalResponse(LocalResponseFrame {
                    request_id: req.request_id,
                    ok: true,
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
    assert_eq!(check_reply(&uplink_expect, &uplink("")), Ok(()));
    assert_eq!(check_reply(&uplink_expect, &uplink("u1")), Ok(()));
    assert_eq!(
        check_reply(&uplink_expect, &uplink("u2")),
        Err(LinkFault::StreamDesync)
    );
}

#[test]
fn concurrent_requests_multiplex_without_starving_heartbeats() {
    let budget = LinkBudget::from_frame_io(Duration::from_millis(1_500));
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
fn a_child_that_stops_answering_faults_the_link_and_frees_callers() {
    let budget = LinkBudget::from_frame_io(Duration::from_millis(200));
    let (channel, engine) = connect_fake_engine(EngineBehaviour::StallOnForward, budget.frame_io);
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");

    let started = Instant::now();
    let err = link.forward_to_engine(forward(1)).expect_err("stalled");
    assert!(started.elapsed() < budget.caller_wait());
    assert!(
        err.to_string().contains("engine-reply-timeout-or-eof"),
        "{err}"
    );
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
fn requests_beyond_the_pending_bound_are_refused_as_overload() {
    let budget = LinkBudget {
        frame_io: Duration::from_secs(5),
        queue_wait: Duration::from_secs(5),
        hang_after: Duration::from_secs(15),
    };
    let (channel, engine) = connect_fake_engine(EngineBehaviour::StallOnForward, budget.frame_io);
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let (done_tx, done_rx) = mpsc::channel::<bool>();
    let callers: Vec<_> = (0..u64::from(MAX_LINK_PENDING))
        .map(|n| {
            let link = link.clone();
            let done = done_tx.clone();
            std::thread::spawn(move || {
                let _ = done.send(link.forward_to_engine(forward(n)).is_err());
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    while link.pending() < MAX_LINK_PENDING && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(link.pending(), MAX_LINK_PENDING);
    let err = link.forward_to_engine(forward(999)).expect_err("overload");
    assert_eq!(
        err.to_string(),
        SupervisorError::ChildError("overload".into()).to_string()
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

fn engine_spec(base: &std::path::Path) -> RestartSpec {
    RestartSpec {
        role: ChildRole::Engine,
        bin_path: base.join("grdr-engine-not-installed"),
        extra_args: Vec::new(),
        work_dir: base.join("engine-work"),
        ladder_path: base.join("engine-ladder.bin"),
        protected_profile: false,
        uplink_origin: None,
    }
}

#[test]
fn supervision_ticks_on_schedule_and_restarts_a_stalled_engine() {
    let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
        "grdr-daemon-stall-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let state = DaemonState::initialize_unprivileged_for_test(
        base.join("data"),
        base.join("state"),
        grdr_model::InstallProfile::User,
    )
    .expect("daemon state");
    let budget = LinkBudget {
        frame_io: Duration::from_millis(100),
        queue_wait: Duration::from_millis(100),
        hang_after: Duration::from_millis(400),
    };
    let (channel, engine) =
        connect_fake_engine(EngineBehaviour::StallOnForward, Duration::from_secs(30));
    let spec = engine_spec(&base);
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
        degraded.starts_with("engine-respawn-failed") || degraded == "engine-request-hung",
        "{degraded}"
    );
    assert!(caller.join().expect("caller").is_err());

    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}
