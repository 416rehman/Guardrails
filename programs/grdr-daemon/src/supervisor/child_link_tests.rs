// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;

use grdr_ipc_os::proto_io::{DuplexPipe, ProtoIpcStream};
use grdr_os_clock::SystemClock;
use grdr_os_service::supervision::ChildLifecycle;
use grdr_wire::frame::embedded_max_frame_bytes;
use grdr_wire::messages::{ErrorFrame, HandoverStage, LocalResponseFrame, UplinkEventFrame};
use grdr_wire::peer_auth::{OsPeerClaims, Profile, ServerIdentityPolicy, accept};

use super::*;
use crate::child_loop::supervise_children;
use crate::engine_bundle::ENGINE_UPDATE_PENDING;
use crate::state::DaemonState;
use crate::supervisor::bundle_delivery::ENGINE_POLICY_BEHIND;
use crate::supervisor::link_fault::CHILD_UNRESPONSIVE;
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
    /// Loads bundles and answers heartbeats, but refuses every engine command.
    RefusesCommands,
    /// Like `RefusesCommands`, and allows every decision under `rule_id`, spending every grant
    /// the daemon offers.
    SpendsGrants { rule_id: &'static str },
    /// Answers heartbeats and decisions with its own policy epoch: `initial`, then each bundle's
    /// epoch when `applies_bundles`. With `hold_first` the first decision waits for `release`.
    AtEpoch {
        initial: u64,
        applies_bundles: bool,
        hold_first: bool,
    },
}

struct FakeEngine {
    thread: JoinHandle<()>,
    release: SyncSender<()>,
    bundle_epochs: Receiver<u64>,
    /// How many grants each bundle carried, in the order the bundles arrived.
    bundle_grants: Receiver<usize>,
    refuse_commands: Arc<AtomicBool>,
    events: Receiver<String>,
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

struct FakeEngineChannels {
    release: Receiver<()>,
    bundles: mpsc::Sender<u64>,
    grants: mpsc::Sender<usize>,
    events: mpsc::Sender<String>,
    refuse_commands: Arc<AtomicBool>,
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
    let (grants_tx, bundle_grants) = mpsc::channel::<usize>();
    let (events_tx, events) = mpsc::channel::<String>();
    let refuse_commands = Arc::new(AtomicBool::new(false));
    let hooks = FakeEngineChannels {
        release: release_rx,
        bundles: bundle_tx,
        grants: grants_tx,
        events: events_tx,
        refuse_commands: Arc::clone(&refuse_commands),
    };
    let thread = std::thread::spawn(move || {
        run_fake_engine(
            role,
            pipe_stream(engine_r, engine_w, Duration::from_secs(30)),
            behaviour,
            hooks,
        );
    });
    let channel = open_child_channel(role, pipe_stream(daemon_r, daemon_w, daemon_timeout))
        .expect("handshake with fake child");
    (
        channel,
        FakeEngine {
            thread,
            release,
            bundle_epochs,
            bundle_grants,
            refuse_commands,
            events,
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
    hooks: FakeEngineChannels,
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
        EngineBehaviour::AtEpoch { .. }
        | EngineBehaviour::RefusesCommands
        | EngineBehaviour::SpendsGrants { .. } => true,
        EngineBehaviour::StallOnForward | EngineBehaviour::Frozen => {
            let _ = hooks.release.recv_timeout(Duration::from_secs(20));
            false
        }
    };
    let mut own_epoch = match behaviour {
        EngineBehaviour::AtEpoch { initial, .. } => Some(initial),
        _ => None,
    };
    let mut hold_next = matches!(
        behaviour,
        EngineBehaviour::AtEpoch {
            hold_first: true,
            ..
        }
    );
    while let Ok(frame) = chan.recv_frame() {
        if matches!(behaviour, EngineBehaviour::Frozen) {
            let _ = hooks.release.recv_timeout(Duration::from_secs(20));
            return;
        }
        let reply = match frame.payload {
            Some(WirePayload::Heartbeat(hb)) => WirePayload::Heartbeat(HeartbeatFrame {
                epoch: own_epoch.unwrap_or(hb.epoch),
                ..hb
            }),
            Some(WirePayload::BundleLoad(bundle)) => {
                if matches!(
                    behaviour,
                    EngineBehaviour::AtEpoch {
                        applies_bundles: true,
                        ..
                    }
                ) {
                    own_epoch = Some(bundle.epoch);
                }
                let _ = hooks.bundles.send(bundle.epoch);
                let _ = hooks.grants.send(bundle.grant_blobs.len());
                let _ = hooks.events.send(format!("bundle:{}", bundle.epoch));
                continue;
            }
            Some(WirePayload::EngineForward(fwd)) => {
                if !answers_request() {
                    return;
                }
                if std::mem::take(&mut hold_next) {
                    let _ = hooks.release.recv_timeout(Duration::from_secs(20));
                }
                let decided = match behaviour {
                    EngineBehaviour::SpendsGrants { rule_id } => EngineResultFrame {
                        verdict: grdr_wire::messages::WireVerdict::Allow as i32,
                        rule_id: rule_id.to_owned(),
                        consumed_grant_ids: fwd.eligible_grant_ids,
                        ..EngineResultFrame::default()
                    },
                    _ => EngineResultFrame::default(),
                };
                WirePayload::EngineResult(EngineResultFrame {
                    request_id: fwd.request_id,
                    attempt_id: fwd.attempt_id,
                    epoch: own_epoch.unwrap_or(fwd.epoch),
                    ..decided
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
                let refused = hooks.refuse_commands.load(Ordering::Acquire)
                    || matches!(
                        behaviour,
                        EngineBehaviour::RefusesCommands | EngineBehaviour::SpendsGrants { .. }
                    );
                let _ = hooks.events.send(format!(
                    "ctl:{}:{}",
                    req.argument,
                    if refused { "err" } else { "ok" }
                ));
                let payload = if !refused && req.argument == "snapshot_export" {
                    b"{}".to_vec()
                } else {
                    Vec::new()
                };
                WirePayload::LocalResponse(LocalResponseFrame {
                    request_id: req.request_id,
                    ok: !refused,
                    payload,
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
fn a_request_queued_behind_a_failed_heartbeat_reports_the_cause() {
    let budget = budget(Duration::from_millis(200));
    let (channel, engine) = connect_fake_engine(EngineBehaviour::Frozen, budget.frame_io);
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");

    assert!(link.queue_heartbeat(heartbeat(1)));
    std::thread::sleep(Duration::from_millis(50));
    let err = link
        .send_control_request("snapshot_export", Vec::new())
        .expect_err("frozen engine");
    let text = err.to_string();
    assert!(text.starts_with("GRDR-DAEM-0014"), "{text}");
    assert!(text.contains(CHILD_UNRESPONSIVE), "{text}");
    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
}

#[test]
fn an_exited_child_is_reported_with_its_exit_status() {
    let (base, _state) = test_state("exited");
    let budget = budget(Duration::from_millis(200));
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        budget.frame_io,
    );
    let mut child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Engine, &base),
        idle_child_process(),
        channel,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    child.child.kill().expect("kill");
    let status = child.child.wait().expect("wait");

    assert!(!child.heartbeat_tick(1, 0, 1, jiff::Timestamp::now()));
    let expected = format!("engine-exited:{status}");
    assert_eq!(child.unhealthy_reason.as_deref(), Some(expected.as_str()));
    let err = link
        .send_control_request("snapshot_export", Vec::new())
        .expect_err("exited child");
    assert!(err.to_string().contains(&expected), "{err}");
    drop(child);
    drop(link);
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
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

    link.close(LinkFault::Closed);
    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
    for caller in callers {
        caller.join().expect("caller");
    }
    drop(done_tx);
    assert!(done_rx.iter().all(|failed| failed));
}

#[test]
fn a_bundle_is_queued_past_a_full_decision_queue_up_to_its_own_bound() {
    let budget = LinkBudget {
        pending_max: 1,
        required_max: 1,
        ..budget(Duration::from_secs(5))
    };
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::AtEpoch {
            initial: 1,
            applies_bundles: true,
            hold_first: true,
        },
        budget.frame_io,
    );
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let busy = SupervisorError::Overloaded {
        role: ChildRole::Engine.name(),
    };
    let held = {
        let link = link.clone();
        std::thread::spawn(move || link.forward_to_engine(forward(1)))
    };
    wait_for_pending(&link, 1);
    assert_eq!(link.forward_to_engine(forward(2)), Err(busy.clone()));
    let bundle = {
        let link = link.clone();
        std::thread::spawn(move || {
            link.send_bundle(BundleLoadFrame {
                epoch: 2,
                ..BundleLoadFrame::default()
            })
        })
    };
    wait_for_pending(&link, 2);
    let refused = link.send_bundle(BundleLoadFrame {
        epoch: 3,
        ..BundleLoadFrame::default()
    });
    assert_eq!(refused, Err(busy));
    assert!(
        link.bundle().missing(3, Some(3)),
        "a refused bundle is owed"
    );

    let _ = engine.release.try_send(());
    assert!(held.join().expect("held").is_ok());
    assert_eq!(bundle.join().expect("bundle"), Ok(()));
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(2)
    );
    assert_eq!(link.bundle().queued_epoch(), 2);
    drop(link);
    engine.thread.join().expect("engine thread");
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
        std::thread::spawn(move || link.forward_to_engine(forward(2)))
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

fn decide_request(n: u64) -> grdr_wire::messages::DecideRequestFrame {
    grdr_wire::messages::DecideRequestFrame {
        request_id: format!("epoch-{n}"),
        agent: "claude-code".into(),
        control_point: grdr_wire::messages::WireControlPoint::Hook as i32,
        action_class: grdr_wire::messages::WireActionClass::Exec as i32,
        session_id: "epoch-session".into(),
        target: "ls".into(),
        command_line: "ls".into(),
        ..Default::default()
    }
}

/// Installs a fake engine that answers at its own policy epoch and returns it with its link.
fn install_engine_at_epoch(
    state: &DaemonState,
    base: &std::path::Path,
    behaviour: EngineBehaviour,
    budget: LinkBudget,
) -> (FakeEngine, ChildLink, u32) {
    let (channel, engine) = connect_fake_engine(behaviour, budget.frame_io);
    let child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Engine, base),
        idle_child_process(),
        channel,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    let pid = child.child.id();
    state.engine.lock().expect("slot").child = Some(child);
    (engine, link, pid)
}

fn engine_pid(state: &DaemonState) -> Option<u32> {
    let slot = state.engine.lock().expect("slot");
    slot.child
        .as_ref()
        .filter(|child| child.is_healthy())
        .map(|child| child.child.id())
}

/// Whether the engine link has not yet queued a bundle for the daemon's current epoch.
fn link_epoch_behind(state: &DaemonState) -> bool {
    let current = state.inner.lock().expect("state").epoch;
    crate::child_loop::live_link(&state.engine)
        .is_some_and(|link| link.bundle().queued_epoch() < current)
}

#[test]
fn a_decision_answered_at_an_older_epoch_fails_closed_without_side_effects() {
    let (base, state) = test_state("stale-answer");
    let older = state.inner.lock().expect("state").epoch;
    let (engine, _link, pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: false,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );

    if let Err(err) = state.recompile_floor(None) {
        assert!(!err.contains("GRDR-DAEM-0014"), "{err}");
    }
    let current = state.inner.lock().expect("state").epoch;
    assert!(current > older);
    assert_eq!(
        engine
            .bundle_epochs
            .recv_timeout(Duration::from_secs(5))
            .ok(),
        Some(current)
    );
    let (grants, receipts) = {
        let data = state.inner.lock().expect("state");
        (data.grants.clone(), data.receipts_total)
    };

    let err = state
        .decide_request(&decide_request(1), None)
        .expect_err("a stale answer must not decide");
    assert_eq!(
        err,
        "GRDR-DAEM-0004: current policy unavailable for the action"
    );
    assert_eq!(
        engine_pid(&state),
        Some(pid),
        "the engine must keep running"
    );
    {
        let data = state.inner.lock().expect("state");
        assert_eq!(data.grants, grants, "no grant may be spent");
        assert_eq!(data.receipts_total, receipts, "no receipt may be committed");
    }

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

/// Queues a decision the engine holds until `release`, and waits until it has reached the engine.
fn hold_a_decision(link: &ChildLink, epoch: u64) -> JoinHandle<()> {
    let caller = {
        let link = link.clone();
        std::thread::spawn(move || {
            let _ = link.forward_to_engine(forward(epoch));
        })
    };
    let started = Instant::now();
    while !matches!(link.shared.status().phase, LinkPhase::InFlight { .. }) {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the decision must reach the engine"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    caller
}

/// Waits until `link` holds `count` requests, queued or in flight.
fn wait_for_pending(link: &ChildLink, count: u32) {
    let started = Instant::now();
    while link.pending() < count {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{count} requests must be queued"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Runs a supervision tick and waits for the engine to answer its heartbeat.
fn ack_a_heartbeat(state: &DaemonState, link: &ChildLink, clock: &SystemClock) {
    supervise_children(state, clock, 1);
    let started = Instant::now();
    while link.shared.status().acked.is_none() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the engine must answer a heartbeat"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn engine_owes_bundle(state: &DaemonState) -> bool {
    let epoch = state.inner.lock().expect("state").epoch;
    let slot = state.engine.lock().expect("slot");
    slot.child
        .as_ref()
        .is_some_and(|child| child.owes_bundle(epoch))
}

#[test]
fn a_bundle_refused_as_busy_fails_the_change_and_is_sent_again() {
    let (base, state) = test_state("epoch-drift");
    let older = state.inner.lock().expect("state").epoch;
    let budget = LinkBudget {
        pending_max: 1,
        required_max: 1,
        ..budget(Duration::from_secs(5))
    };
    let (engine, link, pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: true,
        },
        budget,
    );

    let held = hold_a_decision(&link, older);
    let command = {
        let link = link.clone();
        std::thread::spawn(move || link.send_control_request("snapshot_export", Vec::new()))
    };
    wait_for_pending(&link, 2);
    let err = state
        .recompile_floor(None)
        .expect_err("a change the engine refused must not report success");
    assert!(err.starts_with(ENGINE_UPDATE_PENDING), "{err}");
    assert!(err.contains("GRDR-DAEM-0013"), "{err}");
    assert!(link_epoch_behind(&state));
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);
    let _ = engine.release.try_send(());
    held.join().expect("held");
    command.join().expect("command").expect("answered");
    let current = state.inner.lock().expect("state").epoch;
    assert!(current > older);

    let stale = state
        .decide_request(&decide_request(1), None)
        .expect_err("the engine still runs the older policy");
    assert!(stale.starts_with("GRDR-DAEM-0004"), "{stale}");

    let clock = SystemClock::new();
    let started = Instant::now();
    let mut seq = 0u64;
    while link_epoch_behind(&state) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the missed bundle must be sent again"
        );
        seq = seq.saturating_add(1);
        supervise_children(&state, &clock, seq);
        std::thread::sleep(Duration::from_millis(20));
    }
    state.finish_bundle_resend();
    assert_eq!(
        engine
            .bundle_epochs
            .recv_timeout(Duration::from_secs(5))
            .ok(),
        Some(current),
        "the missed bundle must be sent again"
    );
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);
    let verdict = state
        .decide_request(&decide_request(2), None)
        .expect("the engine answers under the new policy");
    assert!(
        !verdict.floor_fallback,
        "the engine, not the floor, must decide: {verdict:?}"
    );
    assert_eq!(engine_pid(&state), Some(pid), "the engine must not restart");

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn an_approval_answered_behind_queued_decisions_succeeds_once_the_engine_has_its_grant() {
    let (base, state) = test_state("grant-busy");
    let current = state.inner.lock().expect("state").epoch;
    let budget = LinkBudget {
        pending_max: 1,
        required_max: 1,
        ..budget(Duration::from_secs(5))
    };
    let (engine, link, pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: current,
            applies_bundles: true,
            hold_first: true,
        },
        budget,
    );
    let approver = crate::state::CallerPrincipal {
        uid: Some(101),
        windows_sid: None,
        containment: crate::types::Containment::Standard,
    };
    let answer = crate::approvals::tests::approvable(&state, &approver);

    let held = hold_a_decision(&link, current);
    let answering = {
        let state = state.clone();
        std::thread::spawn(move || {
            crate::local_dispatch::dispatch_local_command(
                &grdr_wire::messages::LocalRequestFrame {
                    kind: grdr_wire::messages::LocalCommandKind::AnswerApproval as i32,
                    payload: answer,
                    ..Default::default()
                },
                &state,
                true,
                &approver,
            )
        })
    };
    wait_for_pending(&link, 2);
    assert!(
        !state.resend_bundle_in_background(),
        "no resend may start while another push is under way"
    );
    let _ = engine.release.try_send(());
    held.join().expect("held");
    let reply = answering.join().expect("answering");
    assert!(
        reply.ok,
        "the approval succeeds once the engine has it: {reply:?}"
    );
    assert_eq!(link.bundle().queued_epoch(), current);
    assert_eq!(
        engine.bundle_grants.recv_timeout(Duration::from_secs(5)),
        Ok(1),
        "the engine must receive the approval's grant"
    );
    assert_eq!(state.inner.lock().expect("state").epoch, current);
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);
    assert_eq!(engine_pid(&state), Some(pid), "the engine must not restart");

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_bundle_the_engine_loads_but_does_not_confirm_reports_the_change_pending() {
    let (base, state) = test_state("unconfirmed");
    let (engine, _link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::RefusesCommands,
        budget(Duration::from_secs(5)),
    );

    let err = state
        .recompile_floor(None)
        .expect_err("an unconfirmed change must not report success");
    assert!(err.starts_with(ENGINE_UPDATE_PENDING), "{err}");
    let current = state.inner.lock().expect("state").epoch;
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    assert!(
        engine_owes_bundle(&state),
        "a bundle whose snapshot was not saved is sent again"
    );
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    supervise_children(&state, &SystemClock::new(), 1);
    state.finish_bundle_resend();
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current),
        "supervision sends the bundle again to retry the export"
    );
    assert!(engine_owes_bundle(&state), "the export still fails");

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_push_in_progress_is_not_reported_as_the_engine_behind() {
    let (base, state) = test_state("push-in-progress");
    let older = state.inner.lock().expect("state").epoch;
    let (engine, link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: true,
        },
        budget(Duration::from_secs(5)),
    );
    let clock = SystemClock::new();
    ack_a_heartbeat(&state, &link, &clock);
    let held = hold_a_decision(&link, older);
    let pusher = {
        let state = state.clone();
        std::thread::spawn(move || state.recompile_floor(None))
    };
    wait_for_pending(&link, 2);
    supervise_children(&state, &clock, 2);

    assert!(state.bundle_push_in_progress());
    assert!(
        !engine_owes_bundle(&state),
        "a bundle waiting in the queue is not owed, though the engine reports the older epoch"
    );
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    let _ = engine.release.try_send(());
    held.join().expect("held");
    pusher.join().expect("pusher").expect("the push completes");
    assert!(!link_epoch_behind(&state));
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_new_epoch_is_a_push_in_progress_until_the_engine_has_it() {
    let (base, state) = test_state("epoch-in-order");
    let older = state.inner.lock().expect("state").epoch;
    let (engine, link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );
    let clock = SystemClock::new();
    ack_a_heartbeat(&state, &link, &clock);

    let order = state.bundle_order();
    {
        let mut data = state.inner.lock().expect("state");
        state
            .prepare_engine_bundle_from_data(&mut data)
            .expect("advance the epoch");
    }
    supervise_children(&state, &clock, 2);
    assert!(
        engine_owes_bundle(&state),
        "the engine still reports the older epoch"
    );
    assert!(
        state.bundle_resend.lock().expect("resend").is_none(),
        "supervision starts no resend for a push in progress"
    );
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    state
        .push_bundle_in_order(&order)
        .expect("the engine has the change");
    drop(order);
    let current = state.inner.lock().expect("state").epoch;
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    assert!(!engine_owes_bundle(&state));

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn supervision_never_waits_on_a_bundle_resend() {
    let (base, state) = test_state("resend-stall");
    let older = state.inner.lock().expect("state").epoch;
    let (engine, link, pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: true,
        },
        budget(Duration::from_secs(5)),
    );
    {
        let mut data = state.inner.lock().expect("state");
        state
            .prepare_engine_bundle_from_data(&mut data)
            .expect("advance the epoch without telling the engine");
    }
    let clock = SystemClock::new();
    ack_a_heartbeat(&state, &link, &clock);
    let held = hold_a_decision(&link, older);

    supervise_children(&state, &clock, 2);
    wait_for_pending(&link, 2);
    assert!(
        state.bundle_push_in_progress(),
        "the resend waits on the engine while holding the push"
    );
    supervise_children(&state, &clock, 3);
    assert!(
        state.bundle_push_in_progress(),
        "the tick must return while the resend still waits on the engine"
    );
    assert!(
        !state.resend_bundle_in_background(),
        "one resend runs at a time"
    );
    assert_eq!(engine_pid(&state), Some(pid));

    let _ = engine.release.try_send(());
    held.join().expect("held");
    state.finish_bundle_resend();
    let current = state.inner.lock().expect("state").epoch;
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    assert!(!link_epoch_behind(&state));

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_helper_that_ends_during_a_request_reports_the_closed_pipe_and_its_exit() {
    let (base, _state) = test_state("exit-mid-request");
    let budget = budget(Duration::from_secs(5));
    let (channel, engine) =
        connect_fake_engine(EngineBehaviour::StallOnForward, Duration::from_secs(30));
    let mut child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Engine, &base),
        idle_child_process(),
        channel,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised child");
    let link = child.link().clone();
    let caller = {
        let link = link.clone();
        std::thread::spawn(move || link.forward_to_engine(forward(1)))
    };
    wait_for_pending(&link, 1);

    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
    child.child.kill().expect("kill");
    let status = child.child.wait().expect("wait");
    let err = caller.join().expect("caller").expect_err("the pipe closed");
    assert!(
        err.to_string().contains("engine-reply-timeout-or-eof"),
        "{err}"
    );

    assert!(!child.heartbeat_tick(1, 0, 1, jiff::Timestamp::now()));
    let expected = format!("engine-exited:{status}");
    assert_eq!(child.unhealthy_reason.as_deref(), Some(expected.as_str()));
    let later = link
        .send_control_request("snapshot_export", Vec::new())
        .expect_err("the helper ended");
    assert!(later.to_string().contains(&expected), "{later}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_decision_that_overtakes_the_bundle_for_its_epoch_fails_closed() {
    let (base, state) = test_state("overtake");
    let older = state.inner.lock().expect("state").epoch;
    let (engine, link, pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: true,
        },
        budget(Duration::from_secs(5)),
    );
    let held = hold_a_decision(&link, older);

    let order = state.bundle_order();
    state
        .prepare_engine_bundle_from_data(&mut state.inner.lock().expect("state"))
        .expect("advance the epoch");
    let (current, grants, receipts) = {
        let data = state.inner.lock().expect("state");
        (data.epoch, data.grants.clone(), data.receipts_total)
    };
    assert!(current > older);
    let deciding = {
        let state = state.clone();
        std::thread::spawn(move || state.decide_request(&decide_request(1), None))
    };
    wait_for_pending(&link, 2);
    let releasing = {
        let link = link.clone();
        let release = engine.release.clone();
        std::thread::spawn(move || {
            wait_for_pending(&link, 3);
            let _ = release.try_send(());
        })
    };
    state
        .push_bundle_in_order(&order)
        .expect("the engine loads the bundle queued behind the decision");
    drop(order);
    releasing.join().expect("releasing");
    held.join().expect("held");

    let err = deciding
        .join()
        .expect("deciding")
        .expect_err("a decision the engine answered under the older policy must not decide");
    assert_eq!(
        err,
        "GRDR-DAEM-0004: current policy unavailable for the action"
    );
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    assert_eq!(
        engine_pid(&state),
        Some(pid),
        "the engine must keep running"
    );
    {
        let data = state.inner.lock().expect("state");
        assert_eq!(data.grants, grants, "no grant may be spent");
        assert_eq!(data.receipts_total, receipts, "no receipt may be committed");
    }

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_bundle_written_after_its_caller_stopped_waiting_settles_only_if_it_is_the_newest() {
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::AtEpoch {
            initial: 1,
            applies_bundles: true,
            hold_first: true,
        },
        Duration::from_secs(30),
    );
    let budget = LinkBudget {
        pending_max: 1,
        required_max: 1,
        ..budget(Duration::from_millis(100))
    };
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let held = hold_a_decision(&link, 1);

    let err = link
        .send_bundle(BundleLoadFrame {
            epoch: 2,
            ..BundleLoadFrame::default()
        })
        .expect_err("the caller stops waiting behind the held decision");
    assert!(err.to_string().contains("reply-wait-timeout"), "{err}");
    assert!(
        !link.bundle().missing(2, Some(1)),
        "a bundle still queued is not missed"
    );
    let busy = SupervisorError::Overloaded {
        role: ChildRole::Engine.name(),
    };
    assert_eq!(
        link.send_bundle(BundleLoadFrame {
            epoch: 2,
            ..BundleLoadFrame::default()
        }),
        Err(busy),
        "a newer bundle at the same epoch is refused behind the first"
    );

    let _ = engine.release.try_send(());
    held.join().expect("held");
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(2)
    );
    let started = Instant::now();
    while link.pending() > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the link must settle the bundle"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(link.bundle().queued_epoch(), 2);
    assert!(
        link.bundle().missing(2, Some(2)),
        "writing the older bundle must not settle the newer one it refused"
    );

    drop(link);
    engine.thread.join().expect("engine thread");
}

#[test]
fn a_decision_that_spends_a_grant_is_answered_when_the_engine_misses_the_spend() {
    let (base, state) = test_state("spend-unconfirmed");
    let approver = crate::state::CallerPrincipal {
        uid: Some(101),
        windows_sid: None,
        containment: crate::types::Containment::Standard,
    };
    let answer = crate::approvals::tests::approvable(&state, &approver);
    let answered = crate::local_dispatch::dispatch_local_command(
        &grdr_wire::messages::LocalRequestFrame {
            kind: grdr_wire::messages::LocalCommandKind::AnswerApproval as i32,
            payload: answer,
            ..Default::default()
        },
        &state,
        true,
        &approver,
    );
    assert!(answered.ok, "{answered:?}");
    let (engine, _link, pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::SpendsGrants {
            rule_id: crate::approvals::tests::APPROVABLE_RULE,
        },
        budget(Duration::from_secs(5)),
    );
    let grants = state.inner.lock().expect("state").grants.clone();

    let verdict = state
        .decide_request(
            &crate::approvals::tests::approvable_request(),
            Some(&approver),
        )
        .expect("a committed spend is answered even though the engine missed it");
    assert_eq!(
        verdict.verdict,
        grdr_wire::messages::WireVerdict::Allow as i32
    );
    assert!(!verdict.floor_fallback, "{verdict:?}");
    assert_ne!(
        state.inner.lock().expect("state").grants,
        grants,
        "the grant is spent"
    );
    assert!(
        engine_owes_bundle(&state),
        "the spend is sent to the engine again"
    );
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);
    assert_eq!(engine_pid(&state), Some(pid), "the engine must not restart");

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

fn persisted_snapshot_hwm_epoch(data_dir: &std::path::Path) -> Option<u64> {
    let raw = std::fs::read_to_string(data_dir.join("engine-snapshot-hwm.sig")).ok()?;
    let decoded: serde_json::Value = serde_json::from_str(&raw).ok()?;
    decoded.get("epoch")?.as_u64()
}

#[test]
fn a_bundle_timed_out_waiting_for_its_write_exports_its_snapshot_once_written() {
    let (base, state) = test_state("timeout-export");
    let older = state.inner.lock().expect("state").epoch;
    let budget = LinkBudget {
        pending_max: 1,
        required_max: 1,
        ..budget(Duration::from_millis(100))
    };
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: true,
        },
        Duration::from_secs(30),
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
    let held = hold_a_decision(&link, older);

    let err = state
        .recompile_floor(None)
        .expect_err("bundle waiting behind held decision must return pending");
    assert!(err.starts_with(ENGINE_UPDATE_PENDING), "{err}");
    assert!(err.contains("reply-wait-timeout"), "{err}");
    assert!(engine_owes_bundle(&state));
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    let _ = engine.release.try_send(());
    held.join().expect("held");
    let current = state.inner.lock().expect("state").epoch;
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    let started = Instant::now();
    while link.pending() > 0 {
        assert!(started.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }

    let data_dir = state.inner.lock().expect("state").data_dir.clone();
    assert_ne!(
        persisted_snapshot_hwm_epoch(&data_dir),
        Some(current),
        "snapshot was not exported when the caller timed out"
    );
    assert!(
        engine_owes_bundle(&state),
        "export must remain owed after the queued write settles"
    );
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    supervise_children(&state, &SystemClock::new(), 1);
    state.finish_bundle_resend();
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    assert!(!engine_owes_bundle(&state));
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);
    assert_eq!(persisted_snapshot_hwm_epoch(&data_dir), Some(current));

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_failing_bundle_resend_backs_off_before_retrying() {
    let (base, state) = test_state("resend-backoff");
    let budget = LinkBudget {
        bundle_resend_initial_backoff: Duration::from_secs(2),
        bundle_resend_max_backoff: Duration::from_secs(8),
        bundle_resend_max_attempts: 4,
        ..budget(Duration::from_secs(5))
    };
    let (engine, _link, _pid) =
        install_engine_at_epoch(&state, &base, EngineBehaviour::RefusesCommands, budget);

    let err = state.recompile_floor(None).expect_err("export refused");
    assert!(err.starts_with(ENGINE_UPDATE_PENDING), "{err}");
    let current = state.inner.lock().expect("state").epoch;
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );

    let clock = SystemClock::new();
    supervise_children(&state, &clock, 1);
    state.finish_bundle_resend();
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current),
        "first resend attempt runs immediately"
    );

    for seq in 2..=5u64 {
        supervise_children(&state, &clock, seq);
        state.finish_bundle_resend();
        assert!(
            engine.bundle_epochs.try_recv().is_err(),
            "tick {seq} must respect backoff and avoid resending"
        );
    }
    assert!(engine_owes_bundle(&state));
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn repeated_bundle_sync_failures_escalate_to_an_engine_restart() {
    let (base, state) = test_state("resend-escalate");
    let budget = LinkBudget {
        bundle_resend_initial_backoff: Duration::from_millis(10),
        bundle_resend_max_backoff: Duration::from_millis(20),
        bundle_resend_max_attempts: 2,
        ..budget(Duration::from_secs(5))
    };
    let (engine, _link, _pid) =
        install_engine_at_epoch(&state, &base, EngineBehaviour::RefusesCommands, budget);

    let err = state.recompile_floor(None).expect_err("export refused");
    assert!(err.starts_with(ENGINE_UPDATE_PENDING), "{err}");
    let current = state.inner.lock().expect("state").epoch;
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );

    let clock = SystemClock::new();
    supervise_children(&state, &clock, 1);
    state.finish_bundle_resend();
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    std::thread::sleep(Duration::from_millis(25));
    supervise_children(&state, &clock, 2);
    state.finish_bundle_resend();
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );

    supervise_children(&state, &clock, 3);
    assert!(
        state.engine.lock().expect("slot").child.is_none(),
        "exhausted retries must stop the stuck engine for restart"
    );
    assert_eq!(
        state.inner.lock().expect("state").degraded_reason,
        "engine-bundle-sync-failed"
    );
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_failed_trust_key_sync_on_checkin_reports_pending_and_resyncs_before_sending_the_bundle() {
    use grdr_model::SigningKeypairExt as _;
    let (base, state) = test_state("checkin-trust-sync");
    let fleet = grdr_crypto::SigningKeypair::generate().expect("fleet");
    let response = grdr_crypto::SigningKeypair::generate().expect("response");
    let now = jiff::Timestamp::now();
    let cert = grdr_wire::fleet_response::ResponseKeyCertificate::issue(
        &fleet,
        "dep-test",
        "dep-test",
        &response,
        now.as_second().saturating_sub(3_600),
        now.as_second().saturating_add(3_600),
    )
    .expect("cert")
    .to_header_b64()
    .expect("cert b64");
    {
        let mut guard = state.inner.lock().expect("state");
        guard.trusted_keys = vec![fleet.public_info()];
        crate::pinned_keys::apply_pins(&mut guard, Vec::new());
    }
    let older = state.inner.lock().expect("state").epoch;
    let (engine, _link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );
    engine.refuse_commands.store(true, Ordering::Release);

    let (bytes, sig) = {
        use grdr_model::SigningKeypairExt as _;
        let guard = state.inner.lock().expect("state");
        let mut pack = grdr_model::PolicyPack {
            id: "pack.fleet".to_owned(),
            name: "Fleet".to_owned(),
            description: "signed".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: Vec::new(),
            key_id: None,
            signature: None,
        };
        fleet.sign_pack(&mut pack).expect("sign pack");
        let reply = grdr_model::DeviceCheckinResponse {
            device: grdr_model::Device {
                id: guard.device_id.clone(),
                hostname: guard.hostname.clone(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                install_profile: grdr_model::InstallProfile::User,
                daemon_version: "0.1.0".to_owned(),
                online: true,
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                last_seen: now,
                public_key: None,
                last_refusal: None,
            },
            packs: vec![pack],
            grants: Vec::new(),
            kill_switch: grdr_model::KillSwitchState::Inactive,
            server_time: now,
            trusted_keys: vec![fleet.public_info()],
            tls_pins: Vec::new(),
        };
        let bytes = serde_json::to_vec(&grdr_wire::checkin_reply::checkin_reply_to_proto(&reply))
            .expect("json");
        let sig = grdr_wire::checkin_reply::sign_checkin_reply(&response, &bytes);
        (bytes, sig)
    };

    let err = crate::uplink::apply_checkin_reply(
        &state,
        "https://fleet.example.test",
        &bytes,
        &sig,
        &cert,
    )
    .expect_err("failed trust_keys_sync must report pending");
    assert!(err.starts_with(ENGINE_UPDATE_PENDING), "{err}");
    assert!(
        engine.bundle_epochs.try_recv().is_err(),
        "bundle signed by new keys must not be sent before trust_keys_sync succeeds"
    );
    assert!(engine_owes_bundle(&state));
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    engine.refuse_commands.store(false, Ordering::Release);
    supervise_children(&state, &SystemClock::new(), 1);
    state.finish_bundle_resend();
    let current = state.inner.lock().expect("state").epoch;
    assert!(current > older);
    assert_eq!(
        engine.bundle_epochs.recv_timeout(Duration::from_secs(5)),
        Ok(current)
    );
    assert!(!engine_owes_bundle(&state));
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    let mut observed = Vec::new();
    while let Ok(ev) = engine.events.try_recv() {
        observed.push(ev);
    }
    assert_eq!(
        observed,
        vec![
            "ctl:trust_keys_sync:err".to_owned(),
            "ctl:trust_keys_sync:ok".to_owned(),
            format!("bundle:{current}"),
            "ctl:snapshot_export:ok".to_owned(),
        ]
    );

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}
