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

type FakeCheckinSlot = Arc<Mutex<Option<(UplinkEventFrame, Option<Arc<AtomicBool>>)>>>;

struct FakeEngine {
    thread: JoinHandle<()>,
    release: SyncSender<()>,
    bundle_epochs: Receiver<u64>,
    /// How many grants each bundle carried, in the order the bundles arrived.
    bundle_grants: Receiver<usize>,
    bundle_frames: Receiver<BundleLoadFrame>,
    refuse_commands: Arc<AtomicBool>,
    events: Receiver<String>,
    checkin_reply: FakeCheckinSlot,
    uplink_commands: Receiver<(String, Vec<u8>)>,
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
    bundle_frames: mpsc::Sender<BundleLoadFrame>,
    events: mpsc::Sender<String>,
    refuse_commands: Arc<AtomicBool>,
    checkin_reply: FakeCheckinSlot,
    uplink_commands: mpsc::Sender<(String, Vec<u8>)>,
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
    let (bundle_frames_tx, bundle_frames) = mpsc::channel::<BundleLoadFrame>();
    let (events_tx, events) = mpsc::channel::<String>();
    let (uplink_tx, uplink_commands) = mpsc::channel::<(String, Vec<u8>)>();
    let refuse_commands = Arc::new(AtomicBool::new(false));
    let checkin_reply = Arc::new(Mutex::new(None));
    let hooks = FakeEngineChannels {
        release: release_rx,
        bundles: bundle_tx,
        grants: grants_tx,
        bundle_frames: bundle_frames_tx,
        events: events_tx,
        refuse_commands: Arc::clone(&refuse_commands),
        checkin_reply: Arc::clone(&checkin_reply),
        uplink_commands: uplink_tx,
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
            bundle_frames,
            refuse_commands,
            events,
            checkin_reply,
            uplink_commands,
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
                let _ = hooks.bundle_frames.send(bundle);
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
                let _ = hooks.events.send(format!("uplink:{}", cmd.action));
                let _ = hooks
                    .uplink_commands
                    .send((cmd.action.clone(), cmd.payload.clone()));
                if cmd.action == "check_in"
                    && let Some((mut ev, flip_refuse)) =
                        hooks.checkin_reply.lock().expect("checkin").clone()
                {
                    if let Some(flag) = flip_refuse {
                        flag.store(true, Ordering::Release);
                    }
                    ev.command_id = cmd.command_id;
                    WirePayload::UplinkEvent(ev)
                } else {
                    let ack_lane = match cmd.action.as_str() {
                        "configure_auth" => "auth-configured".to_owned(),
                        "configure_transport" => "transport-configured".to_owned(),
                        _ => String::new(),
                    };
                    WirePayload::UplinkEvent(UplinkEventFrame {
                        command_id: cmd.command_id,
                        ack_lane,
                        ..UplinkEventFrame::default()
                    })
                }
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
                } else if !refused && req.argument == "intel_packs_sync" {
                    let loaded = serde_json::from_slice::<serde_json::Value>(&req.payload)
                        .ok()
                        .and_then(|v| v["packs"].as_array().map(|a| a.len()))
                        .unwrap_or(0);
                    format!(r#"{{"loaded":{loaded},"refused":[]}}"#).into_bytes()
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
        helper_bins: Vec::new(),
        uplink_origin: None,
        #[cfg(windows)]
        windows_egress: None,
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
    let budget = budget(Duration::from_millis(600));
    let (base, _state) = test_state("hb-priority");
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::from_millis(100),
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
    for seq in 1..=10u64 {
        assert!(
            child.heartbeat_tick(seq, 0, 1, jiff::Timestamp::now()),
            "a busy but answering child must stay supervised: {:?}",
            child.unhealthy_reason
        );
        if let ChildLifecycle::Running { missed_beats, .. } = child.monitor.lifecycle() {
            peak_missed = peak_missed.max(*missed_beats);
        }
        std::thread::sleep(Duration::from_millis(250));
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
fn transient_frame_io_timeouts_within_hang_after_deliver_reply() {
    let budget = LinkBudget {
        frame_io: Duration::from_millis(80),
        queue_wait: Duration::from_secs(2),
        hang_after: Duration::from_millis(800),
        ..budget(Duration::from_millis(80))
    };
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::from_millis(220),
        },
        Duration::from_secs(5),
    );
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let reply = link
        .forward_to_engine(forward(1))
        .expect("transient frame_io read timeouts within hang_after must deliver reply");
    assert_eq!(reply.attempt_id, "att-1");
    drop(link);
    engine.thread.join().expect("engine thread");
}

#[test]
fn a_forward_just_over_the_frame_limit_is_refused_without_faulting_the_link() {
    let budget = budget(Duration::from_secs(2));
    let (channel, engine) = connect_fake_engine(
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        budget.frame_io,
    );
    let link = ChildLink::start(ChildRole::Engine, channel, budget).expect("link");
    let oversized = EngineForwardFrame {
        target: "a".repeat(budget.frame_max.saturating_sub(1)),
        ..forward(1)
    };
    let err = link
        .forward_to_engine(oversized)
        .expect_err("a frame over the limit must not be sent");
    assert!(err.to_string().starts_with("GRDR-DAEM-0018"), "{err}");
    assert!(matches!(
        link.health(Instant::now()),
        LinkHealth::Live { .. }
    ));
    assert_eq!(link.pending(), 0);
    let answered = link
        .forward_to_engine(forward(2))
        .expect("the link still serves");
    assert_eq!(answered.request_id, "fwd-2");
    let _ = engine.release.try_send(());
    engine.thread.join().expect("engine thread");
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
    let started = Instant::now();
    while matches!(link.shared.status().phase, LinkPhase::Idle) {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the heartbeat must enter flight"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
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
    assert_eq!(state.health_summary().stale_bundle, Some(true));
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
    assert_eq!(state.health_summary().stale_bundle, Some(false));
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
        process_key: None,
        logon_session: None,
        peer_hold: None,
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
        process_key: None,
        logon_session: None,
        peer_hold: None,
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

fn signed_checkin_fixture(
    state: &DaemonState,
) -> (Vec<u8>, String, String, Vec<grdr_model::TrustedKeyInfo>) {
    use grdr_model::SigningKeypairExt as _;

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
    let (bytes, sig) = {
        let guard = state.inner.lock().expect("state");
        let mut pack = grdr_model::PolicyPack {
            id: "pack.fleet".to_owned(),
            name: "Fleet".to_owned(),
            description: "signed".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: Vec::new(),
            declared_reads: Default::default(),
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
            enrolment: None,
            org_intel_packs: Vec::new(),
        };
        let bytes = serde_json::to_vec(&grdr_wire::checkin_reply::checkin_reply_to_proto(&reply))
            .expect("json");
        let sig = grdr_wire::checkin_reply::sign_checkin_reply(&response, &bytes);
        (bytes, sig)
    };
    (bytes, sig, cert, vec![fleet.public_info()])
}

#[test]
fn a_failed_trust_key_sync_on_checkin_reports_pending_and_resyncs_before_sending_the_bundle() {
    let (base, state) = test_state("checkin-trust-sync");
    let (bytes, sig, cert, _) = signed_checkin_fixture(&state);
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

fn dispatch_local(
    state: &DaemonState,
    kind: grdr_wire::messages::LocalCommandKind,
    argument: String,
    payload: Vec<u8>,
    caller: &crate::state::CallerPrincipal,
) -> LocalResponseFrame {
    crate::local_dispatch::dispatch_local_command(
        &grdr_wire::messages::LocalRequestFrame {
            request_id: format!("req-{}", uuid::Uuid::now_v7().simple()),
            kind: kind as i32,
            argument,
            payload,
            limit: 0,
        },
        state,
        true,
        caller,
    )
}

#[test]
fn mutating_local_commands_preserve_engine_update_pending_error_code() {
    use crate::approval_ops::tests::{command_statement, install_approver, signed_note};
    use grdr_model::{ActionClass, ApprovalGrade, Grant, GrantScope, SigningKeypairExt as _};
    use grdr_wire::approval::{
        FREEZE_TARGET, RELOAD_TARGET, SpecialActionClass, StatementPurpose, rule_id_for_class,
    };
    use grdr_wire::messages::{LocalCommandKind, SetRuleModeFrame};
    use prost::Message as _;

    let (base, state) = test_state("ipc-pending-codes");
    let caller = crate::state::CallerPrincipal {
        uid: Some(601),
        windows_sid: None,
        containment: crate::types::Containment::Standard,
        process_key: None,
        logon_session: None,
        peer_hold: None,
    };
    let answer = crate::approvals::tests::approvable(&state, &caller);

    let (engine, _link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::RefusesCommands,
        budget(Duration::from_secs(5)),
    );

    let answer_resp = dispatch_local(
        &state,
        LocalCommandKind::AnswerApproval,
        String::new(),
        answer,
        &caller,
    );
    assert!(!answer_resp.ok);
    assert_eq!(answer_resp.error_code, ENGINE_UPDATE_PENDING);
    assert!(answer_resp.message.starts_with(ENGINE_UPDATE_PENDING));
    assert!(engine_owes_bundle(&state));

    let rule_resp = dispatch_local(
        &state,
        LocalCommandKind::SetRuleMode,
        String::new(),
        SetRuleModeFrame {
            rule_id: "essentials.secret-exfil-egress".to_owned(),
            mode: "block".to_owned(),
        }
        .encode_to_vec(),
        &caller,
    );
    assert!(!rule_resp.ok);
    assert_eq!(rule_resp.error_code, ENGINE_UPDATE_PENDING);
    assert_eq!(
        state.rule_mode("essentials.secret-exfil-egress"),
        Some(grdr_model::Mode::Block)
    );

    let grant_signer = grdr_crypto::SigningKeypair::generate().expect("grant key");
    let now = jiff::Timestamp::now();
    let device_id = {
        let mut guard = state.inner.lock().expect("state");
        guard
            .trusted_keys
            .push(grant_signer.public_info_for(&[grdr_model::KeyPurpose::Grant]));
        guard.device_id.clone()
    };
    let mut grant = Grant {
        grant_id: "grant-ipc-pending".to_owned(),
        rule_id: "essentials.secret-exfil-egress".to_owned(),
        session_id: "sess-ipc".to_owned(),
        device_id,
        action_class: ActionClass::Exec,
        target_pattern: "echo *".to_owned(),
        scope: GrantScope::OneHour,
        grade: ApprovalGrade::G2,
        granted_at: now,
        expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
        remaining_uses: None,
        note: String::new(),
        key_id: None,
        signature: None,
    };
    grant_signer.sign_grant(&mut grant).expect("sign grant");
    let grant_bytes = grdr_store_local::daemon_codecs::encode_grant_json(&grant).expect("json");
    let issue_resp = dispatch_local(
        &state,
        LocalCommandKind::IssueGrant,
        String::new(),
        grant_bytes,
        &caller,
    );
    assert!(!issue_resp.ok);
    assert_eq!(issue_resp.error_code, ENGINE_UPDATE_PENDING);

    let (revoke_arg, freeze_arg, reload_arg, enrolled_reload_arg) = {
        let mut guard = state.inner.lock().expect("state");
        let approver = install_approver(&mut guard, ApprovalGrade::G1);
        let revoke_stmt = command_statement(
            &guard,
            StatementPurpose::RevokeGrant,
            "",
            &grant.grant_id,
            ApprovalGrade::G0,
            now,
        );
        let revoke_note = signed_note(&mut guard, &revoke_stmt, &approver, &caller, now);
        let ks_rule = rule_id_for_class(SpecialActionClass::KillSwitch).expect("ks rule");
        let freeze_stmt = command_statement(
            &guard,
            StatementPurpose::KillSwitch,
            ks_rule,
            FREEZE_TARGET,
            ApprovalGrade::G0,
            now,
        );
        let freeze_note = signed_note(&mut guard, &freeze_stmt, &approver, &caller, now);
        let reload_stmt = command_statement(
            &guard,
            StatementPurpose::Reload,
            "",
            RELOAD_TARGET,
            ApprovalGrade::G0,
            now,
        );
        let reload_note = signed_note(&mut guard, &reload_stmt, &approver, &caller, now);
        let enrolled_stmt = command_statement(
            &guard,
            StatementPurpose::Reload,
            "",
            RELOAD_TARGET,
            ApprovalGrade::G0,
            now,
        );
        let enrolled_note = signed_note(&mut guard, &enrolled_stmt, &approver, &caller, now);
        (
            serde_json::to_string(&revoke_note).expect("json"),
            serde_json::to_string(&freeze_note).expect("json"),
            serde_json::to_string(&reload_note).expect("json"),
            serde_json::to_string(&enrolled_note).expect("json"),
        )
    };

    let revoke_resp = dispatch_local(
        &state,
        LocalCommandKind::RevokeGrant,
        revoke_arg,
        Vec::new(),
        &caller,
    );
    assert!(!revoke_resp.ok);
    assert_eq!(revoke_resp.error_code, ENGINE_UPDATE_PENDING);

    let ks_resp = dispatch_local(
        &state,
        LocalCommandKind::SetKillSwitch,
        freeze_arg,
        Vec::new(),
        &caller,
    );
    assert!(!ks_resp.ok);
    assert_eq!(ks_resp.error_code, ENGINE_UPDATE_PENDING);

    let reload_resp = dispatch_local(
        &state,
        LocalCommandKind::Reload,
        reload_arg,
        Vec::new(),
        &caller,
    );
    assert!(!reload_resp.ok);
    assert_eq!(reload_resp.error_code, ENGINE_UPDATE_PENDING);

    // Enrolled reload: recompile succeeds, then check-in apply fails trust_keys_sync with 0017.
    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");

    let (checkin_bytes, checkin_sig, checkin_cert, _) = signed_checkin_fixture(&state);
    let (engine2, _link2, _pid2) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: state.inner.lock().expect("state").epoch,
            applies_bundles: true,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );
    let (uplink_chan, uplink) = connect_fake(
        ChildRole::Uplink,
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    *uplink.checkin_reply.lock().expect("checkin") = Some((
        UplinkEventFrame {
            ack_lane: "https://fleet.example.test".to_owned(),
            checkin_blob: checkin_bytes,
            checkin_signature_b64: checkin_sig,
            checkin_response_cert_b64: checkin_cert,
            ..UplinkEventFrame::default()
        },
        Some(Arc::clone(&engine2.refuse_commands)),
    ));
    let uplink_child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Uplink, &base),
        idle_child_process(),
        uplink_chan,
        budget(Duration::from_secs(5)),
        jiff::Timestamp::now(),
    )
    .expect("supervised uplink");
    state.uplink_child.lock().expect("slot").child = Some(uplink_child);
    state.inner.lock().expect("state").fleet = crate::state::FleetEnrollment::Enrolled;

    let enrolled_reload_resp = dispatch_local(
        &state,
        LocalCommandKind::Reload,
        enrolled_reload_arg,
        Vec::new(),
        &caller,
    );
    assert!(!enrolled_reload_resp.ok);
    assert_eq!(enrolled_reload_resp.error_code, ENGINE_UPDATE_PENDING);
    assert!(engine_owes_bundle(&state));

    state.uplink_child.lock().expect("slot").child = None;
    uplink.thread.join().expect("uplink thread");
    state.engine.lock().expect("slot").child = None;
    engine2.thread.join().expect("engine2 thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn reconcile_trusted_keys_distinguishes_engine_pending_from_local_store_failure() {
    let (base, state) = test_state("reconcile-classify");
    let (engine, _link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::RefusesCommands,
        budget(Duration::from_secs(5)),
    );
    let enrolled = crate::enrolment_record::EnrolledLink {
        server_url: crate::enrolment_record::fixtures::SERVER.to_owned(),
        server_org_id: None,
        trust: grdr_model::enrolment::FleetTrust {
            deployment_id: Some("dep-reconcile".to_owned()),
            pinned_keys: vec![grdr_model::TrustedKeyInfo::new(
                "fleet-k1",
                crate::enrolment_record::fixtures::KEY_B64,
                &[grdr_model::KeyPurpose::CheckinReply],
            )],
            ..Default::default()
        },
        deployment_root_fingerprint: None,
        joined_at: None,
    };

    let err = crate::fleet_trust::reconcile_trusted_keys(&state, Some(&enrolled), &[])
        .expect_err("engine refuses trust_keys_sync");
    assert!(err.starts_with(ENGINE_UPDATE_PENDING), "{err}");
    assert!(engine_owes_bundle(&state));
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    let data_dir = state.inner.lock().expect("state").data_dir.clone();
    std::fs::write(data_dir.join("applied-fleet.json"), "{corrupt").expect("corrupt marker");
    let local_err = crate::fleet_trust::reconcile_trusted_keys(&state, Some(&enrolled), &[])
        .expect_err("corrupt marker must fail locally");
    assert!(
        !local_err.starts_with(ENGINE_UPDATE_PENDING),
        "local store error must not be classified as engine pending: {local_err}"
    );

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn runtime_follow_record_local_store_failure_degrades_uplink_without_launching() {
    use crate::enrolment_record::CODE_ENROLMENT;
    use crate::enrolment_record::fixtures::{KEY_B64, PIN, SERVER, enrolled, record_json};
    use crate::types::UplinkState;
    use crate::uplink_launch::UplinkLauncher;
    use grdr_model::enrolment::{ENROLMENT_RECORD_FILE, FleetTrust};

    let (base, state) = test_state("follow-local-err");
    let mut uplink = UplinkLauncher::new(
        Some(std::path::PathBuf::from("grdr-uplink-missing")),
        grdr_wire::peer_auth::Profile::Protected,
        false,
        crate::enrolment_record::UplinkOverrides::default(),
    )
    .expect("launcher");
    uplink.start(&state, &[]).expect("start unenrolled");

    let (data_dir, state_dir, signing_key) = {
        let guard = state.inner.lock().expect("state");
        (
            guard.data_dir.clone(),
            guard.state_dir.clone(),
            guard.signing_key.clone(),
        )
    };
    std::fs::write(data_dir.join("applied-fleet.json"), "{corrupt").expect("corrupt marker");
    let trust = FleetTrust {
        deployment_id: Some("dep-local-err".to_owned()),
        spki_pins: vec![PIN.to_owned()],
        pinned_keys: vec![grdr_model::TrustedKeyInfo::new(
            "fleet-k1",
            KEY_B64,
            &[grdr_model::KeyPurpose::CheckinReply],
        )],
        ..FleetTrust::default()
    };
    grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir(
        &state_dir.join(ENROLMENT_RECORD_FILE),
        record_json(&enrolled(SERVER, trust), &signing_key).as_bytes(),
    )
    .expect("write record");

    uplink.follow_record(&state);

    assert!(
        state.uplink_child.lock().expect("slot").spec.is_none(),
        "local trust-store error must retire uplink instead of launching"
    );
    match &state.inner.lock().expect("state").uplink {
        UplinkState::Degraded { reason } => {
            assert!(reason.starts_with(CODE_ENROLMENT), "{reason}");
            assert!(!reason.contains(ENGINE_UPDATE_PENDING), "{reason}");
        }
        other => panic!("expected UplinkState::Degraded, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn runtime_trust_key_sync_failure_launches_uplink_sets_applied_and_recovers_with_backoff() {
    use crate::enrolment_record::fixtures::{KEY_B64, PIN, SERVER, enrolled, record_json};
    use crate::uplink_launch::UplinkLauncher;
    use grdr_model::enrolment::{ENROLMENT_RECORD_FILE, FleetTrust};

    let (base, state) = test_state("runtime-trust-recovery");
    let budget = LinkBudget {
        bundle_resend_initial_backoff: Duration::from_secs(2),
        bundle_resend_max_backoff: Duration::from_secs(8),
        bundle_resend_max_attempts: 4,
        ..budget(Duration::from_secs(5))
    };
    let (engine, _link, _pid) =
        install_engine_at_epoch(&state, &base, EngineBehaviour::RefusesCommands, budget);
    let mut uplink = UplinkLauncher::new(
        Some(std::path::PathBuf::from("grdr-uplink-missing")),
        grdr_wire::peer_auth::Profile::Protected,
        false,
        crate::enrolment_record::UplinkOverrides::default(),
    )
    .expect("launcher");
    uplink.start(&state, &[]).expect("start unenrolled");
    assert_eq!(
        engine
            .events
            .recv_timeout(Duration::from_secs(5))
            .as_deref(),
        Ok("ctl:trust_keys_sync:err"),
        "initial sync failure on startup is handled cleanly as engine update pending"
    );
    assert!(engine_owes_bundle(&state));

    let trust = FleetTrust {
        deployment_id: Some("dep-rt-1".to_owned()),
        spki_pins: vec![PIN.to_owned()],
        pinned_keys: vec![grdr_model::TrustedKeyInfo::new(
            "fleet-k1",
            KEY_B64,
            &[grdr_model::KeyPurpose::CheckinReply],
        )],
        ..FleetTrust::default()
    };
    let (state_dir, signing_key) = {
        let guard = state.inner.lock().expect("state");
        (guard.state_dir.clone(), guard.signing_key.clone())
    };
    grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir(
        &state_dir.join(ENROLMENT_RECORD_FILE),
        record_json(&enrolled(SERVER, trust), &signing_key).as_bytes(),
    )
    .expect("write record");

    uplink.follow_record(&state);
    state.finish_bundle_resend();

    assert_eq!(
        state.inner.lock().expect("state").fleet,
        crate::state::FleetEnrollment::Enrolled
    );
    assert!(
        state.uplink_child.lock().expect("slot").spec.is_some(),
        "uplink must launch even while engine trust-key sync is pending"
    );
    assert!(engine_owes_bundle(&state));
    assert_eq!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    let first_event = engine.events.recv_timeout(Duration::from_secs(5));
    assert_eq!(first_event.as_deref(), Ok("ctl:trust_keys_sync:err"));

    let clock = SystemClock::new();
    for seq in 2..=5u64 {
        uplink.follow_record(&state);
        state.finish_bundle_resend();
        supervise_children(&state, &clock, seq);
        state.finish_bundle_resend();
        assert_eq!(
            engine.events.try_recv().ok(),
            None,
            "tick {seq} must neither re-apply nor bypass backoff"
        );
    }

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");

    let short_budget = LinkBudget {
        bundle_resend_initial_backoff: Duration::from_millis(10),
        bundle_resend_max_backoff: Duration::from_millis(20),
        bundle_resend_max_attempts: 4,
        ..budget
    };
    let (rec_engine, _rec_link, _rec_pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        short_budget,
    );
    rec_engine.refuse_commands.store(true, Ordering::Release);
    let trust2 = FleetTrust {
        deployment_id: Some("dep-rt-2".to_owned()),
        spki_pins: vec![PIN.to_owned()],
        pinned_keys: vec![grdr_model::TrustedKeyInfo::new(
            "fleet-k2",
            KEY_B64,
            &[grdr_model::KeyPurpose::CheckinReply],
        )],
        ..FleetTrust::default()
    };
    grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir(
        &state_dir.join(ENROLMENT_RECORD_FILE),
        record_json(&enrolled(SERVER, trust2), &signing_key).as_bytes(),
    )
    .expect("write updated record");

    uplink.follow_record(&state);
    state.finish_bundle_resend();
    assert_eq!(
        rec_engine
            .events
            .recv_timeout(Duration::from_secs(5))
            .as_deref(),
        Ok("ctl:trust_keys_sync:err")
    );
    rec_engine.refuse_commands.store(false, Ordering::Release);
    std::thread::sleep(Duration::from_millis(25));
    supervise_children(&state, &clock, 6);
    state.finish_bundle_resend();
    assert_eq!(
        rec_engine
            .events
            .recv_timeout(Duration::from_secs(5))
            .as_deref(),
        Ok("ctl:trust_keys_sync:ok")
    );
    assert!(!engine_owes_bundle(&state));
    assert_ne!(state.health_summary().degraded_reason, ENGINE_POLICY_BEHIND);

    state.engine.lock().expect("slot").child = None;
    rec_engine.thread.join().expect("rec engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn supervision_never_blocks_on_followup_or_scheduled_checkin() {
    use crate::enrolment_record::fixtures::{KEY_B64, PIN, SERVER, enrolled, record_json};
    use crate::runtime_loops::SchedulerCadence;
    use crate::uplink_launch::UplinkLauncher;
    use grdr_model::enrolment::{ENROLMENT_RECORD_FILE, FleetTrust};

    let (base, state) = test_state("nonblocking-loop");
    let budget = budget(Duration::from_millis(1_500));
    let (engine, _link, _pid) =
        install_engine_at_epoch(&state, &base, EngineBehaviour::Frozen, budget);
    let (checkin_bytes, checkin_sig, checkin_cert, _) = signed_checkin_fixture(&state);

    let mut launcher = UplinkLauncher::new(
        Some(std::path::PathBuf::from("grdr-uplink-missing")),
        grdr_wire::peer_auth::Profile::Protected,
        false,
        crate::enrolment_record::UplinkOverrides::default(),
    )
    .expect("launcher");
    let (device_id, state_dir, signing_key) = {
        let guard = state.inner.lock().expect("state");
        (
            guard.device_id.clone(),
            guard.state_dir.clone(),
            guard.signing_key.clone(),
        )
    };
    let trust = FleetTrust {
        deployment_id: Some("dep-nb".to_owned()),
        spki_pins: vec![PIN.to_owned()],
        pinned_keys: vec![grdr_model::TrustedKeyInfo::new(
            "fleet-k1",
            KEY_B64,
            &[grdr_model::KeyPurpose::CheckinReply],
        )],
        ..FleetTrust::default()
    };
    grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir(
        &state_dir.join(ENROLMENT_RECORD_FILE),
        record_json(&enrolled(SERVER, trust), &signing_key).as_bytes(),
    )
    .expect("write record");

    let held_order = state.bundle_order();
    let deferred_elapsed = Instant::now();
    launcher.follow_record(&state);
    assert!(
        deferred_elapsed.elapsed() < Duration::from_secs(1),
        "follow_record blocked while bundle_order was held: {:?}",
        deferred_elapsed.elapsed()
    );
    assert_eq!(
        state.inner.lock().expect("state").fleet,
        crate::state::FleetEnrollment::Unenrolled
    );
    drop(held_order);

    let follow_elapsed = Instant::now();
    launcher.follow_record(&state);
    assert!(
        follow_elapsed.elapsed() < Duration::from_secs(1),
        "follow_record blocked supervision loop on frozen engine for {:?}",
        follow_elapsed.elapsed()
    );
    assert_eq!(
        state.inner.lock().expect("state").fleet,
        crate::state::FleetEnrollment::Enrolled
    );

    let (uplink_chan, uplink_proc) = connect_fake(
        ChildRole::Uplink,
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    *uplink_proc.checkin_reply.lock().expect("checkin") = Some((
        UplinkEventFrame {
            ack_lane: "https://fleet.example.test".to_owned(),
            checkin_blob: checkin_bytes,
            checkin_signature_b64: checkin_sig,
            checkin_response_cert_b64: checkin_cert,
            ..UplinkEventFrame::default()
        },
        None,
    ));
    let uplink_child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Uplink, &base),
        idle_child_process(),
        uplink_chan,
        budget,
        jiff::Timestamp::now(),
    )
    .expect("supervised uplink");
    state.uplink_child.lock().expect("slot").child = Some(uplink_child);

    let mut scheduler = SchedulerCadence::new(&device_id);
    let tick_elapsed = Instant::now();
    scheduler.tick(10, &state, &state_dir);
    assert!(
        tick_elapsed.elapsed() < Duration::from_secs(1),
        "scheduler.tick blocked supervision loop for {:?}",
        tick_elapsed.elapsed()
    );
    assert_eq!(
        uplink_proc
            .events
            .recv_timeout(Duration::from_secs(5))
            .as_deref(),
        Ok("uplink:check_in")
    );

    let clock = SystemClock::new();
    let started = Instant::now();
    let mut seq = 1u64;
    while state.engine.lock().expect("slot").child.is_some() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "supervise_children must detect hang_after and stop the frozen engine"
        );
        supervise_children(&state, &clock, seq);
        seq = seq.saturating_add(1);
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = engine.release.try_send(());
    state.finish_bundle_resend();
    state.uplink_child.lock().expect("slot").child = None;
    scheduler.finish();
    uplink_proc.thread.join().expect("uplink thread");
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn enrol_settle_clears_running_uplink_token_and_invalidates_lease_before_retire() {
    use grdr_model::enrolment::{DeviceAdmission, FleetTrust};
    use grdr_model::enrolment_join::JoinRequest;
    use grdr_model::{DeviceEnrolment, KeyPurpose, SigningKeypairExt as _, TrustedKeyInfo};
    use grdr_wire::messages::{
        CheckinIntent, LocalCommandKind, LocalRequestFrame, UplinkCheckinCommand,
    };

    let (base, state) = test_state("settle-clear-auth");
    let fleet = grdr_crypto::SigningKeypair::generate().expect("fleet");
    let response = grdr_crypto::SigningKeypair::generate().expect("response");
    let now = jiff::Timestamp::now();
    let cert = grdr_wire::fleet_response::ResponseKeyCertificate::issue(
        &fleet,
        "dep-settle",
        "dep-settle",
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
    let reply_bytes = {
        let guard = state.inner.lock().expect("state");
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
            packs: Vec::new(),
            grants: Vec::new(),
            kill_switch: grdr_model::KillSwitchState::Inactive,
            server_time: now,
            trusted_keys: vec![fleet.public_info()],
            tls_pins: Vec::new(),
            org_intel_packs: Vec::new(),
            enrolment: Some(DeviceEnrolment {
                org_id: "org-settled".to_owned(),
                admission: DeviceAdmission::Admitted,
                readers: Vec::new(),
                locked_rules: Vec::new(),
                capture_level: Default::default(),
            }),
        };
        serde_json::to_vec(&grdr_wire::checkin_reply::checkin_reply_to_proto(&reply)).expect("json")
    };
    let reply_sig = grdr_wire::checkin_reply::sign_checkin_reply(&response, &reply_bytes);

    let server_url = "https://fleet.example.test";
    let join_payload = serde_json::to_vec(&JoinRequest {
        server_url: server_url.to_owned(),
        enrol_token: "grdr_wk_test-enrolment-key".to_owned(),
        backfill_audit: false,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: FleetTrust {
            deployment_id: Some("dep-settle".to_owned()),
            pinned_keys: vec![TrustedKeyInfo::new(
                fleet.key_id(),
                fleet.public_key_b64(),
                &[KeyPurpose::CheckinReply],
            )],
            spki_pins: vec!["ab".repeat(32)],
            ..FleetTrust::default()
        },
    })
    .expect("join payload");
    let join_resp = crate::local_dispatch::dispatch_with_access(
        &LocalRequestFrame {
            request_id: "join-req".into(),
            kind: LocalCommandKind::Join as i32,
            argument: String::new(),
            payload: join_payload.clone(),
            limit: 0,
        },
        &state,
        crate::types::LocalAccess::Privileged,
        &crate::dir_guard::default_principal(),
    );
    assert!(join_resp.ok, "{join_resp:?}");

    let (uplink_chan, uplink_proc) = connect_fake(
        ChildRole::Uplink,
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    *uplink_proc.checkin_reply.lock().expect("checkin") = Some((
        UplinkEventFrame {
            ack_lane: server_url.to_owned(),
            checkin_blob: reply_bytes,
            checkin_signature_b64: reply_sig,
            checkin_response_cert_b64: cert,
            ..UplinkEventFrame::default()
        },
        None,
    ));
    let spec = RestartSpec {
        uplink_origin: Some(UplinkOrigin {
            server_url: server_url.to_owned(),
            deployment_id: "dep-settle".to_owned(),
        }),
        ..child_spec(ChildRole::Uplink, &base)
    };
    let uplink_child = SupervisedChild::from_channel(
        &spec,
        idle_child_process(),
        uplink_chan,
        budget(Duration::from_secs(5)),
        jiff::Timestamp::now(),
    )
    .expect("supervised uplink");
    state.uplink_child.lock().expect("slot").child = Some(uplink_child);

    crate::enrol_settle::drive(&state);

    let parse_auth = |payload: &[u8]| -> Option<String> {
        let v: serde_json::Value = serde_json::from_slice(payload).expect("auth json");
        v.get("enroll_token")
            .and_then(|val| val.as_str())
            .map(ToOwned::to_owned)
    };
    let parse_intent = |payload: &[u8]| -> CheckinIntent {
        serde_json::from_slice::<UplinkCheckinCommand>(payload)
            .expect("checkin cmd json")
            .intent
    };

    let mut settled_cmds = Vec::new();
    for _ in 0..4 {
        settled_cmds.push(
            uplink_proc
                .uplink_commands
                .recv_timeout(Duration::from_secs(5))
                .expect("uplink command"),
        );
    }
    assert_eq!(settled_cmds[0].0, "configure_auth");
    assert_eq!(
        parse_auth(&settled_cmds[0].1).as_deref(),
        Some("grdr_wk_test-enrolment-key")
    );
    assert_eq!(settled_cmds[1].0, "configure_transport");
    assert_eq!(settled_cmds[2].0, "check_in");
    assert_eq!(parse_intent(&settled_cmds[2].1), CheckinIntent::Join);
    assert_eq!(settled_cmds[3].0, "configure_auth");
    assert_eq!(
        parse_auth(&settled_cmds[3].1),
        None,
        "settling enrolment must clear the running uplink's enroll_token synchronously"
    );
    assert!(
        !base
            .join("data")
            .join(crate::uplink_transport::UPLINK_CONFIG_FILE)
            .exists()
    );

    // Routine check-in against the same un-retired uplink must re-sync auth as None and use Routine intent.
    crate::runtime_loops::check_in_now(
        "routine-after-settle".into(),
        &state,
        CheckinIntent::Routine,
    )
    .expect("routine check-in after settle");
    let mut routine_cmds = Vec::new();
    for _ in 0..3 {
        routine_cmds.push(
            uplink_proc
                .uplink_commands
                .recv_timeout(Duration::from_secs(5))
                .expect("routine uplink command"),
        );
    }
    assert_eq!(routine_cmds[0].0, "configure_auth");
    assert_eq!(parse_auth(&routine_cmds[0].1), None);
    assert_eq!(routine_cmds[1].0, "configure_transport");
    assert_eq!(routine_cmds[2].0, "check_in");
    assert_eq!(parse_intent(&routine_cmds[2].1), CheckinIntent::Routine);

    // Cancelling an active join via Leave also clears the running uplink's enroll_token synchronously.
    let join2_resp = crate::local_dispatch::dispatch_with_access(
        &LocalRequestFrame {
            request_id: "join-req-2".into(),
            kind: LocalCommandKind::Join as i32,
            argument: String::new(),
            payload: join_payload,
            limit: 0,
        },
        &state,
        crate::types::LocalAccess::Privileged,
        &crate::dir_guard::default_principal(),
    );
    assert!(join2_resp.ok, "{join2_resp:?}");
    let _link = UplinkSession::from_slot(&state.uplink_child)
        .expect("session")
        .ready_link(&state)
        .expect("provision join2 auth");
    let auth2 = uplink_proc
        .uplink_commands
        .recv_timeout(Duration::from_secs(5))
        .expect("join2 configure_auth");
    let _tr2 = uplink_proc
        .uplink_commands
        .recv_timeout(Duration::from_secs(5))
        .expect("join2 configure_transport");
    assert_eq!(
        parse_auth(&auth2.1).as_deref(),
        Some("grdr_wk_test-enrolment-key")
    );

    let leave_resp = crate::local_dispatch::dispatch_with_access(
        &LocalRequestFrame {
            request_id: "leave-cancel".into(),
            kind: LocalCommandKind::Leave as i32,
            argument: String::new(),
            payload: Vec::new(),
            limit: 0,
        },
        &state,
        crate::types::LocalAccess::Privileged,
        &crate::dir_guard::default_principal(),
    );
    assert!(leave_resp.ok, "{leave_resp:?}");
    let cleared = uplink_proc
        .uplink_commands
        .recv_timeout(Duration::from_secs(5))
        .expect("cancel configure_auth");
    assert_eq!(cleared.0, "configure_auth");
    assert_eq!(parse_auth(&cleared.1), None);

    if let Some(mut child) = state.uplink_child.lock().expect("slot").child.take() {
        child.kill_and_wait();
    }
    uplink_proc.thread.join().expect("uplink thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn standalone_cleanup_pushes_bundle_without_org_packs_grants_or_kill_switch_to_engine() {
    use grdr_model::enrolment::{
        CaptureLevel, DeviceAdmission, DeviceLifecycleState, FleetTrust, LOCAL_ORG_ID,
    };
    use grdr_model::{
        ActionClass, ApprovalGrade, DeviceEnrolment, Grant, GrantScope, KillScope, KillSwitchState,
        Mode, PolicyPack, PolicyRule, RuleMatch, SigningKeypairExt as _,
    };

    let (base, state) = test_state("standalone-engine-push");
    let (engine, _link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: 1,
            applies_bundles: true,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );
    let fleet = grdr_crypto::SigningKeypair::generate().expect("fleet key");
    let now = jiff::Timestamp::now();
    let exp = now
        .checked_add(jiff::SignedDuration::from_secs(300))
        .expect("expiry");

    let mut local_pack = PolicyPack {
        id: "pack-local-only".into(),
        name: "Local".into(),
        description: String::new(),
        version: "1".into(),
        channel: "local".into(),
        rules: vec![PolicyRule {
            id: "local.ask".into(),
            title: "Local".into(),
            description: String::new(),
            mode: Mode::Ask,
            min_grade: ApprovalGrade::G0,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: Vec::new(),
                target_contains: vec!["local-secret".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "local".into(),
            cedar: None,
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    };
    let mut org_pack = local_pack.clone();
    org_pack.id = "pack-org-only".into();
    fleet.sign_pack(&mut org_pack).expect("sign org pack");

    let enrolled = DeviceLifecycleState::Enrolled {
        server_url: "https://fleet.example.test".into(),
        profile: grdr_model::InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: LOCAL_ORG_ID.into(),
        server_org_id: "org-a".into(),
        readers: Vec::new(),
        locked_rules: Vec::new(),
        admission: DeviceAdmission::Admitted,
        backfill_audit: false,
        history_preserved_entries: 0,
        joined_at: now,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: Box::new(FleetTrust::default()),
    };
    crate::enrol_files::write_record(&state, &enrolled).expect("seed enrolled");

    let expected_local_grant_id = format!("{}engine-1", Grant::LOCAL_APPROVAL_PREFIX);
    {
        let mut guard = state.inner.lock().expect("state");
        guard
            .signing_key
            .sign_pack(&mut local_pack)
            .expect("sign local pack");
        guard.grant_signer = crate::grant_signer::LocalGrantSigner::open().expect("grant signer");
        let device_id = guard.device_id.clone();

        let mut org_grant = Grant {
            grant_id: "gr-org-engine".into(),
            rule_id: "essentials.credential-stores".into(),
            session_id: "sess-org".into(),
            device_id: device_id.clone(),
            action_class: ActionClass::FileRead,
            target_pattern: "/tmp/org".into(),
            scope: GrantScope::OneHour,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: Some(exp),
            remaining_uses: None,
            note: "org".into(),
            key_id: None,
            signature: None,
        };
        fleet.sign_grant(&mut org_grant).expect("sign org grant");

        let mut local_grant = Grant {
            grant_id: expected_local_grant_id.clone(),
            rule_id: "local.ask".into(),
            session_id: "sess-local".into(),
            device_id,
            action_class: ActionClass::FileRead,
            target_pattern: "/tmp/local".into(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G0,
            granted_at: now,
            expires_at: Some(exp),
            remaining_uses: Some(1),
            note: "local".into(),
            key_id: None,
            signature: None,
        };
        guard
            .grant_signer
            .sign(&mut local_grant)
            .expect("sign local grant");

        guard.trusted_keys =
            vec![fleet.public_info_for(&grdr_model::KeyPurpose::fleet_delegable())];
        guard.packs = vec![local_pack, org_pack];
        guard.grants = vec![org_grant, local_grant];
        guard.kill_switch = KillSwitchState::Frozen {
            scope: KillScope::Organisation,
            target_id: "*".into(),
            reason: "org freeze".into(),
            issued_at: now,
            expires_at: exp,
        };
        guard.fleet = crate::state::FleetEnrollment::Enrolled;
        guard.server_enrolment.observe(DeviceEnrolment {
            org_id: "org-a".into(),
            admission: DeviceAdmission::Released,
            readers: Vec::new(),
            locked_rules: Vec::new(),
            capture_level: Default::default(),
        });
    }

    crate::enrol_settle::drive(&state);

    let pushed = engine
        .bundle_frames
        .recv_timeout(Duration::from_secs(5))
        .expect("engine bundle pushed on release");
    assert!(!pushed.kill_switch_active);
    assert!(pushed.kill_switch_reason.is_empty());
    let pushed_packs: Vec<String> = pushed
        .pack_blobs
        .iter()
        .map(|blob| serde_json::from_slice::<PolicyPack>(blob).expect("pack").id)
        .collect();
    assert_eq!(pushed_packs, ["pack-local-only"]);
    let pushed_grants: Vec<String> = pushed
        .grant_blobs
        .iter()
        .map(|blob| {
            serde_json::from_slice::<Grant>(blob)
                .expect("grant")
                .grant_id
        })
        .collect();
    assert_eq!(pushed_grants, [expected_local_grant_id]);

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn uplink_launch_retires_joining_uplink_even_when_trust_sync_is_deferred() {
    use grdr_model::enrolment::{DeviceAdmission, DeviceLifecycleState, FleetTrust};
    use grdr_model::enrolment_join::JoinRequest;
    use grdr_model::{DeviceEnrolment, KeyPurpose, TrustedKeyInfo};
    use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame};

    let (base, state) = test_state("deferred-retire");
    let fleet = grdr_crypto::SigningKeypair::generate().expect("fleet");
    let server_url = "https://fleet.example.test";
    let join_payload = serde_json::to_vec(&JoinRequest {
        server_url: server_url.to_owned(),
        enrol_token: "grdr_wk_test-enrolment-key".to_owned(),
        backfill_audit: false,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: FleetTrust {
            deployment_id: Some("dep-def".to_owned()),
            pinned_keys: vec![TrustedKeyInfo::new(
                fleet.key_id(),
                fleet.public_key_b64(),
                &[KeyPurpose::CheckinReply],
            )],
            spki_pins: vec!["ab".repeat(32)],
            ..FleetTrust::default()
        },
    })
    .expect("join payload");
    let join_resp = crate::local_dispatch::dispatch_with_access(
        &LocalRequestFrame {
            request_id: "join-def".into(),
            kind: LocalCommandKind::Join as i32,
            argument: String::new(),
            payload: join_payload,
            limit: 0,
        },
        &state,
        crate::types::LocalAccess::Privileged,
        &crate::dir_guard::default_principal(),
    );
    assert!(join_resp.ok, "{join_resp:?}");

    let mut launcher = crate::uplink_launch::UplinkLauncher::new(
        Some(std::path::PathBuf::from("grdr-uplink-missing")),
        grdr_wire::peer_auth::Profile::User,
        false,
        crate::enrolment_record::UplinkOverrides::default(),
    )
    .expect("launcher");
    launcher.follow_record(&state);

    let (uplink_chan, uplink_proc) = connect_fake(
        ChildRole::Uplink,
        EngineBehaviour::Respond {
            delay: Duration::ZERO,
        },
        Duration::from_secs(5),
    );
    let uplink_child = SupervisedChild::from_channel(
        &child_spec(ChildRole::Uplink, &base),
        idle_child_process(),
        uplink_chan,
        budget(Duration::from_secs(5)),
        jiff::Timestamp::now(),
    )
    .expect("supervised uplink");
    state.uplink_child.lock().expect("slot").child = Some(uplink_child);

    state
        .inner
        .lock()
        .expect("state")
        .server_enrolment
        .observe(DeviceEnrolment {
            org_id: "org-def".to_owned(),
            admission: DeviceAdmission::Admitted,
            readers: Vec::new(),
            locked_rules: Vec::new(),
            capture_level: Default::default(),
        });
    crate::enrol_settle::drive(&state);
    assert!(matches!(
        crate::enrol_files::current_record(&state),
        Ok(Some(DeviceLifecycleState::Enrolled { .. }))
    ));

    let held_order = state.bundle_order();
    launcher.follow_record(&state);
    assert!(
        state.uplink_child.lock().expect("slot").child.is_none(),
        "joining uplink must be retired on settle even when trust-key sync is deferred"
    );
    drop(held_order);

    uplink_proc.thread.join().expect("uplink thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn forced_leave_retry_when_standalone_pushes_unconfirmed_standalone_bundle_to_engine() {
    use grdr_model::enrolment::{
        CaptureLevel, DeviceAdmission, DeviceLifecycleState, FleetTrust, LOCAL_ORG_ID,
    };
    use grdr_model::enrolment_join::LeaveRequest;
    use grdr_model::{KillScope, KillSwitchState};
    use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame};

    let (base, state) = test_state("forced-leave-retry-engine");
    let older = state.inner.lock().expect("state").epoch;
    let engine_budget = LinkBudget {
        pending_max: 1,
        required_max: 1,
        ..budget(Duration::from_secs(5))
    };
    let (engine, link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: older,
            applies_bundles: true,
            hold_first: true,
        },
        engine_budget,
    );

    let now = jiff::Timestamp::now();
    let enrolled = DeviceLifecycleState::Enrolled {
        server_url: "https://fleet.example.test".into(),
        profile: grdr_model::InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: LOCAL_ORG_ID.into(),
        server_org_id: "org-a".into(),
        readers: Vec::new(),
        locked_rules: Vec::new(),
        admission: DeviceAdmission::Admitted,
        backfill_audit: false,
        history_preserved_entries: 0,
        joined_at: now,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: Box::new(FleetTrust::default()),
    };
    crate::enrol_files::write_record(&state, &enrolled).expect("seed enrolled");
    {
        let mut guard = state.inner.lock().expect("state");
        guard.kill_switch = KillSwitchState::Killed {
            scope: KillScope::Organisation,
            target_id: "*".into(),
            reason: "org kill".into(),
            issued_at: now,
        };
        guard.fleet = crate::state::FleetEnrollment::Enrolled;
    }

    let held = hold_a_decision(&link, older);
    let command = {
        let link = link.clone();
        std::thread::spawn(move || link.send_control_request("snapshot_export", Vec::new()))
    };
    wait_for_pending(&link, 2);

    let leave_payload = serde_json::to_vec(&LeaveRequest { force: true }).expect("leave payload");
    let send_leave = || {
        crate::local_dispatch::dispatch_with_access(
            &LocalRequestFrame {
                request_id: "leave-retry-engine".into(),
                kind: LocalCommandKind::Leave as i32,
                argument: String::new(),
                payload: leave_payload.clone(),
                limit: 0,
            },
            &state,
            crate::types::LocalAccess::Privileged,
            &crate::dir_guard::default_principal(),
        )
    };

    let first = send_leave();
    assert!(!first.ok);
    assert_eq!(first.error_code, ENGINE_UPDATE_PENDING);
    assert!(matches!(
        crate::enrol_files::current_record(&state),
        Ok(Some(DeviceLifecycleState::Standalone { .. }))
    ));
    assert!(engine_owes_bundle(&state));

    let _ = engine.release.try_send(());
    held.join().expect("held");
    command.join().expect("command").expect("answered");

    let second = send_leave();
    assert!(second.ok, "{second:?}");
    let pushed = engine
        .bundle_frames
        .recv_timeout(Duration::from_secs(5))
        .expect("standalone bundle delivered on forced-leave retry");
    assert!(!pushed.kill_switch_active);
    assert!(!engine_owes_bundle(&state));

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn startup_handshake_budget_allows_slow_launch_before_restoring_frame_io() {
    let loaded = LinkBudget::from_limits().expect("limits");
    assert!(loaded.startup_handshake >= loaded.frame_io);

    let frame_io = Duration::from_millis(60);
    let startup_handshake = Duration::from_secs(2);
    let (engine_r, daemon_w) = std::io::pipe().expect("pipe");
    let (daemon_r, engine_w) = std::io::pipe().expect("pipe");
    let thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(180));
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
        let stream = pipe_stream(engine_r, engine_w, startup_handshake);
        let Ok(pending) = accept(stream, &OsPeerClaims::Inherited, 0, &policy) else {
            return;
        };
        let Ok((_chan, _)) = pending.first_frame(
            ChildRole::Engine.service_kind(),
            "",
            1,
            HandoverStage::Normal,
            max,
        ) else {
            return;
        };
        std::thread::sleep(Duration::from_millis(300));
    });

    let mut channel = open_child_channel(
        ChildRole::Engine,
        pipe_stream(daemon_r, daemon_w, startup_handshake),
    )
    .expect("startup handshake budget covers slow launch");
    channel
        .stream_mut()
        .set_timeouts(frame_io, frame_io)
        .expect("restore steady-state frame_io timeouts");
    let started = Instant::now();
    let err = channel
        .recv_frame()
        .expect_err("restored frame_io timeout must bound post-handshake reads");
    assert!(matches!(
        err,
        grdr_wire::peer_auth::Refusal::ProtocolRejected(_)
    ));
    assert!(started.elapsed() < Duration::from_secs(1));
    thread.join().expect("child thread");
}

#[test]
fn org_intel_live_key_reload_and_whole_set_health_summary_work_on_daemon_state() {
    use grdr_crypto::SigningKeypair;
    use grdr_intel::{OrgIntelPackDraft, OrgIntelSignerRole, sign_org_intel_pack};
    use grdr_model::{KeyPurpose, Mode, SigningKeypairExt as _};

    let (base, state) = test_state("org-intel-live");
    let epoch = state.inner.lock().expect("state").epoch;
    let (engine, link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: epoch,
            applies_bundles: true,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );

    let (data_dir, state_dir) = {
        let guard = state.inner.lock().expect("state");
        (guard.data_dir.clone(), guard.state_dir.clone())
    };
    let intel_dir = data_dir.join("intel-packs");
    grdr_peer_os::fs_open::create_private_dir_all(&intel_dir).expect("intel dir");

    let key = SigningKeypair::generate().expect("key");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .expect("future");
    let env = sign_org_intel_pack(
        &key,
        OrgIntelPackDraft {
            id: "org.live",
            version: 1,
            expires_at: exp,
            mode: Mode::Ask,
            signer_role: OrgIntelSignerRole::Deployment,
            pack: include_str!(
                "../../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json"
            ),
        },
    )
    .expect("sign");
    let raw_env = serde_json::to_string(&env).expect("json");
    let limit_files = grdr_wire::limits::embedded_limits()
        .expect("limits")
        .org_intel_max_files;
    for idx in 0..=limit_files {
        std::fs::write(intel_dir.join(format!("p-{idx:02}.json")), &raw_env).expect("write");
    }
    crate::intel_packs::sync_org_intel_packs(&link, &state);
    assert_eq!(state.health_summary().degraded_reason, "org-intel-refused");
    let findings =
        std::fs::read_to_string(state_dir.join("engine-state").join("findings-spool.jsonl"))
            .expect("findings log");
    assert!(findings.contains("GRDR-DAEM-0007"), "{findings}");

    let _ = std::fs::remove_dir_all(&intel_dir);
    grdr_peer_os::fs_open::create_private_dir_all(&intel_dir).expect("recreate intel dir");
    std::fs::write(intel_dir.join("live.json"), &raw_env).expect("write live pack");
    crate::intel_packs::sync_org_intel_packs(&link, &state);
    assert_eq!(state.health_summary().degraded_reason, "");
    assert!(
        !state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine
    );

    while engine.events.try_recv().is_ok() {}

    let enrolled = crate::enrolment_record::EnrolledLink {
        server_url: "https://fleet.example.test".to_owned(),
        server_org_id: None,
        deployment_root_fingerprint: None,
        joined_at: None,
        trust: grdr_model::enrolment::FleetTrust {
            deployment_id: Some("dep-live".to_owned()),
            pinned_keys: vec![key.public_info_for(&[KeyPurpose::OrgIntel])],
            ..Default::default()
        },
    };
    crate::fleet_trust::reconcile_trusted_keys(&state, Some(&enrolled), &[])
        .expect("reconcile trusts OrgIntel key and reloads engine org intel live");
    assert!(
        state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine,
        "org intel must activate on running engine when key becomes trusted"
    );
    let mut events = Vec::new();
    while let Ok(ev) = engine.events.try_recv() {
        events.push(ev);
    }
    assert_eq!(
        events,
        vec![
            "ctl:trust_keys_sync:ok".to_owned(),
            "ctl:intel_packs_sync:ok".to_owned(),
        ]
    );

    crate::fleet_trust::reconcile_trusted_keys(&state, None, &[])
        .expect("revoking trust reloads engine and unloads org intel live");
    assert!(
        !state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine,
        "org intel must unload from running engine when key is revoked"
    );

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn whole_set_refusal_unloads_active_engine_intel_and_resyncs_when_cleared() {
    use grdr_crypto::SigningKeypair;
    use grdr_intel::{OrgIntelPackDraft, OrgIntelSignerRole, sign_org_intel_pack};
    use grdr_model::{KeyPurpose, Mode, SigningKeypairExt as _};

    let (base, state) = test_state("org-intel-refusal-unload");
    let epoch = state.inner.lock().expect("state").epoch;
    let (engine, link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: epoch,
            applies_bundles: true,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );

    let key = SigningKeypair::generate().expect("key");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .expect("exp");
    let sample =
        include_str!("../../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    let active_pack = sign_org_intel_pack(
        &key,
        OrgIntelPackDraft {
            id: "org.active",
            version: 1,
            expires_at: exp,
            mode: Mode::Ask,
            signer_role: OrgIntelSignerRole::Deployment,
            pack: sample,
        },
    )
    .expect("sign active");
    let enrolled = crate::enrolment_record::EnrolledLink {
        server_url: "https://fleet.example.test".to_owned(),
        server_org_id: None,
        deployment_root_fingerprint: None,
        joined_at: None,
        trust: grdr_model::enrolment::FleetTrust {
            deployment_id: Some("dep-refusal-unload".to_owned()),
            pinned_keys: vec![key.public_info_for(&[KeyPurpose::OrgIntel])],
            ..Default::default()
        },
    };
    crate::fleet_trust::reconcile_trusted_keys(&state, Some(&enrolled), &[])
        .expect("reconcile trusts OrgIntel key");
    {
        let mut guard = state.inner.lock().expect("state");
        guard.org_intel_packs = vec![active_pack];
    }
    while engine.events.try_recv().is_ok() {}

    crate::intel_packs::sync_org_intel_packs(&link, &state);
    assert_eq!(state.health_summary().degraded_reason, "");
    assert!(
        state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine,
        "initial sync must activate org-intel packs on engine"
    );
    let mut activate_events = Vec::new();
    while let Ok(ev) = engine.events.try_recv() {
        activate_events.push(ev);
    }
    assert!(activate_events.contains(&"ctl:intel_packs_sync:ok".to_owned()));

    // Exceeding org_intel_max_files without a drop dir forces a whole-set refusal.
    let max_files = grdr_wire::limits::embedded_limits()
        .expect("limits")
        .org_intel_max_files;
    let mut oversized = Vec::with_capacity(max_files.saturating_add(1));
    for idx in 0..=max_files {
        let pack_id = format!("org.oversize.{idx}");
        let pack = sign_org_intel_pack(
            &key,
            OrgIntelPackDraft {
                id: &pack_id,
                version: 1,
                expires_at: exp,
                mode: Mode::Ask,
                signer_role: OrgIntelSignerRole::Deployment,
                pack: sample,
            },
        )
        .expect("sign oversize");
        oversized.push(pack);
    }
    {
        let mut guard = state.inner.lock().expect("state");
        guard.org_intel_packs = oversized;
    }

    // When the engine refuses the empty unload IPC, state keeps tracking active=true.
    engine.refuse_commands.store(true, Ordering::Release);
    crate::intel_packs::sync_org_intel_packs(&link, &state);
    assert_eq!(state.health_summary().degraded_reason, "org-intel-refused");
    assert!(
        state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine,
        "failed unload must keep org_intel_active_on_engine=true so future syncs retry"
    );
    let mut err_events = Vec::new();
    while let Ok(ev) = engine.events.try_recv() {
        err_events.push(ev);
    }
    assert!(err_events.contains(&"ctl:intel_packs_sync:err".to_owned()));

    // Once the engine accepts the unload IPC, whole-set refusal unloads stale indexes cleanly.
    engine.refuse_commands.store(false, Ordering::Release);
    crate::intel_packs::sync_org_intel_packs(&link, &state);
    assert_eq!(state.health_summary().degraded_reason, "org-intel-refused");
    assert!(
        !state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine,
        "successful empty unload must clear org_intel_active_on_engine"
    );
    let mut unload_events = Vec::new();
    while let Ok(ev) = engine.events.try_recv() {
        unload_events.push(ev);
    }
    assert!(unload_events.contains(&"ctl:intel_packs_sync:ok".to_owned()));

    // Clearing server packs (without drop dir and with active=false) still resyncs and heals.
    {
        let mut guard = state.inner.lock().expect("state");
        guard.org_intel_packs.clear();
    }
    crate::intel_packs::maybe_sync_org_intel_after_trust_update(&link, &state);
    assert_eq!(state.health_summary().degraded_reason, "");
    assert!(
        !state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine
    );
    let mut clear_events = Vec::new();
    while let Ok(ev) = engine.events.try_recv() {
        clear_events.push(ev);
    }
    assert!(clear_events.contains(&"ctl:intel_packs_sync:ok".to_owned()));

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn leaving_unloads_the_former_organisations_intel_from_the_running_engine() {
    use grdr_crypto::SigningKeypair;
    use grdr_intel::{OrgIntelPackDraft, OrgIntelSignerRole, sign_org_intel_pack};
    use grdr_model::{KeyPurpose, Mode, SigningKeypairExt as _};

    let (base, state) = test_state("org-intel-leave-unload");
    let epoch = state.inner.lock().expect("state").epoch;
    let (engine, link, _pid) = install_engine_at_epoch(
        &state,
        &base,
        EngineBehaviour::AtEpoch {
            initial: epoch,
            applies_bundles: true,
            hold_first: false,
        },
        budget(Duration::from_secs(5)),
    );
    let key = SigningKeypair::generate().expect("key");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .expect("exp");
    let pack = sign_org_intel_pack(
        &key,
        OrgIntelPackDraft {
            id: "org.former",
            version: 1,
            expires_at: exp,
            mode: Mode::Ask,
            signer_role: OrgIntelSignerRole::Deployment,
            pack: include_str!(
                "../../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json"
            ),
        },
    )
    .expect("sign");
    let enrolled = crate::enrolment_record::EnrolledLink {
        server_url: "https://fleet.example.test".to_owned(),
        server_org_id: None,
        deployment_root_fingerprint: None,
        joined_at: None,
        trust: grdr_model::enrolment::FleetTrust {
            deployment_id: Some("dep-leave-unload".to_owned()),
            pinned_keys: vec![key.public_info_for(&[KeyPurpose::OrgIntel])],
            ..Default::default()
        },
    };
    crate::fleet_trust::reconcile_trusted_keys(&state, Some(&enrolled), &[])
        .expect("reconcile trusts OrgIntel key");
    state.inner.lock().expect("state").org_intel_packs = vec![pack];
    crate::intel_packs::sync_org_intel_packs(&link, &state);
    assert!(
        state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine
    );
    assert!(crate::enrol_shed::has_non_local_policy_for_standalone(
        &state
    ));
    while engine.events.try_recv().is_ok() {}

    crate::enrol_shed::shed_org_policy_for_standalone(&state).expect("shed on leave");

    assert!(
        !state
            .inner
            .lock()
            .expect("state")
            .org_intel_active_on_engine,
        "the engine must not keep the former organisation's indicators"
    );
    let mut events = Vec::new();
    while let Ok(ev) = engine.events.try_recv() {
        events.push(ev);
    }
    assert!(
        events.contains(&"ctl:intel_packs_sync:ok".to_owned()),
        "{events:?}"
    );

    state.engine.lock().expect("slot").child = None;
    engine.thread.join().expect("engine thread");
    let _ = std::fs::remove_dir_all(&base);
}
