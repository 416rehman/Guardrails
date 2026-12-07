// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::RwLock;
use std::time::Instant;

use grdr_sensor_linux::cri::{
    CriLimits, CriRawContainerMeta, CriRuntimeKind, CriWorkloadIdentity, normalize_cri_metadata,
};
use grdr_sensor_linux::seccheck_wire::{
    ContainerStart, ContextData, ExecveInfo, Handshake, MESSAGE_CONTAINER_START,
    MESSAGE_SENTRY_EXEC, encode_frame,
};
use prost::Message;
use socket2::{Domain, SockAddr, Socket, Type};

use super::*;
use crate::node_workloads::WorkloadSnapshot;

const POD: &str = "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6";
const OTHER_POD: &str = "11111111-0b3c-4d5e-8f60-718293a4b5c6";
const OWN: &str = "abcdef123456";
const FOREIGN: &str = "fedcba654321";
const LATE: &str = "0a0a0a0a0a0a";

fn bounds(connections_max: usize) -> SeccheckBounds {
    SeccheckBounds {
        connections_max,
        frame_max_bytes: 65_536,
        container_id_max_bytes: 512,
        pending_max: 4,
        read_timeout: Duration::from_millis(50),
        accept_poll: Duration::from_millis(10),
        max_skew: Duration::from_secs(300),
    }
}

fn identity(container_id: &str, pod_uid: &str, agent: bool) -> CriWorkloadIdentity {
    let annotations = if agent {
        BTreeMap::from([("agents.x-k8s.io/agent-name".into(), "codex".into())])
    } else {
        BTreeMap::new()
    };
    normalize_cri_metadata(
        &CriRawContainerMeta {
            runtime: CriRuntimeKind::Containerd,
            cluster: "prod".into(),
            container_id: container_id.into(),
            image_digest: "sha256:abc".into(),
            runtime_class: "runsc".into(),
            cgroup_path: String::new(),
            cgroup_inode: 0,
            labels: BTreeMap::from([
                ("io.kubernetes.pod.namespace".into(), "agents".into()),
                ("io.kubernetes.pod.name".into(), "coder-0".into()),
            ]),
            annotations,
            pod_uid: pod_uid.into(),
            agent_labelled: false,
        },
        &CriLimits {
            max_field_bytes: 512,
            max_annotations: 128,
        },
    )
    .expect("identity")
}

fn workloads(identities: Vec<CriWorkloadIdentity>) -> ContainerWorkloads {
    Arc::new(RwLock::new(WorkloadSnapshot {
        generation: 1,
        by_container: identities
            .into_iter()
            .map(|identity| (identity.container_id.clone(), identity))
            .collect(),
    }))
}

fn context(
    workloads: ContainerWorkloads,
    feed: SeccheckFeed,
    connections_max: usize,
) -> StreamContext {
    stream_context(
        SeccheckNode {
            device_id: "dev_node".into(),
            device_name: "node-a".into(),
            cluster_uid: "cluster-uid-1".into(),
            node: "node-a".into(),
        },
        workloads,
        feed,
        bounds(connections_max),
    )
}

fn bound_to(pod_uid: &'static str) -> PeerResolver {
    Arc::new(move |_pid| {
        Ok(PeerSandbox {
            pod_uid: pod_uid.to_string(),
        })
    })
}

fn exec_packet(container_id: &str, dropped: u32) -> Vec<u8> {
    encode_frame(
        MESSAGE_SENTRY_EXEC,
        dropped,
        &ExecveInfo {
            context_data: Some(ContextData {
                time_ns: 1,
                thread_id: 3,
                thread_group_id: 3,
                container_id: container_id.into(),
                cwd: "/".into(),
                process_name: "claude".into(),
                is_exec_session: false,
            }),
            binary_path: "/bin/sh".into(),
            argv: Vec::new(),
        },
    )
}

fn start_packet(container_id: &str) -> Vec<u8> {
    encode_frame(
        MESSAGE_CONTAINER_START,
        0,
        &ContainerStart {
            context_data: Some(ContextData {
                time_ns: 1,
                thread_id: 3,
                thread_group_id: 3,
                container_id: container_id.into(),
                cwd: "/".into(),
                process_name: "sh".into(),
                is_exec_session: false,
            }),
            id: container_id.into(),
            cwd: "/".into(),
            args: vec!["sh".into()],
        },
    )
}

fn socket_path(name: &str) -> (PathBuf, PathBuf) {
    let base = std::fs::canonicalize(std::env::temp_dir()).expect("temp");
    let dir = base.join(format!(
        "grdr-seccheck-{name}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let path = dir.join("seccheck.sock");
    (dir, path)
}

fn connect(path: &Path) -> Socket {
    let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).expect("socket");
    socket
        .connect(&SockAddr::unix(path).expect("addr"))
        .expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    socket
}

fn handshake(sandbox: &Socket) -> usize {
    let _ = (&*sandbox).write_all(&Handshake { version: 1 }.encode_to_vec());
    let mut answer = [0u8; 16];
    (&*sandbox).read(&mut answer).unwrap_or(0)
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .expect("deadline");
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_sandbox_speaks_only_for_listed_agent_containers_of_its_own_pod() {
    let (dir, path) = socket_path("bind");
    let feed = SeccheckFeed::new(16);
    let workloads = workloads(vec![
        identity(OWN, POD, true),
        identity(FOREIGN, OTHER_POD, true),
        identity("b0b0b0b0b0b0", POD, false),
    ]);
    let front = start_seccheck_front(
        &path,
        context(Arc::clone(&workloads), feed.clone(), 1),
        bound_to(POD),
    )
    .expect("front starts");

    let sandbox = connect(&path);
    assert!(handshake(&sandbox) > 0, "the bound sandbox is answered");
    wait_until("the pod to count as connected", || {
        feed.connected_pods().contains(POD)
    });
    for packet in [
        start_packet(OWN),
        exec_packet(OWN, 3),
        exec_packet(FOREIGN, 3),
        exec_packet("b0b0b0b0b0b0", 3),
        exec_packet("", 3),
        exec_packet(LATE, 3),
    ] {
        (&sandbox).write_all(&packet).expect("point");
    }
    wait_until("two forwarded actions", || {
        feed.queue.lock().map(|q| q.len()).unwrap_or(0) >= 2
    });
    wait_until("the foreign and contextless points to be counted", || {
        feed.unattributed_count() >= 2
    });
    let got = feed.drain(16);
    assert_eq!(got.len(), 2, "only the own agent container is forwarded");
    assert_ne!(
        got[0].id, got[1].id,
        "same thread and time, different points"
    );
    assert!(got.iter().all(|a| a.device_id == "dev_node"));
    assert!(got.iter().all(|a| a.agent_name == "codex"));
    assert_eq!(
        got[0].workload.as_ref().map(|w| w.pod_uid.as_str()),
        Some(POD)
    );
    assert_eq!(feed.lost(), 3, "the sandbox's dropped count is loss");
    assert_eq!(feed.unattributed_count(), 2);

    if let Ok(mut snapshot) = workloads.write() {
        snapshot
            .by_container
            .insert(LATE.into(), identity(LATE, POD, true));
        snapshot.generation = 2;
    }
    wait_until("the held point to be released", || {
        feed.queue.lock().map(|q| q.len()).unwrap_or(0) == 1
    });
    assert_eq!(
        feed.drain(16)[0]
            .workload
            .as_ref()
            .map(|w| w.container_id.as_str()),
        Some(LATE)
    );

    let second = connect(&path);
    assert_eq!(
        handshake(&second),
        0,
        "a sandbox beyond the connection bound is closed unanswered"
    );
    drop(sandbox);
    wait_until("the closed stream to leave the connected set", || {
        feed.connected_pods().is_empty()
    });
    drop(front);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_point_whose_container_is_never_listed_is_unattributed_after_two_listings() {
    let (dir, path) = socket_path("late");
    let feed = SeccheckFeed::new(16);
    let workloads = workloads(Vec::new());
    let front = start_seccheck_front(
        &path,
        context(Arc::clone(&workloads), feed.clone(), 4),
        bound_to(POD),
    )
    .expect("front starts");
    let sandbox = connect(&path);
    assert!(handshake(&sandbox) > 0);
    (&sandbox).write_all(&exec_packet(LATE, 0)).expect("point");
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(feed.unattributed_count(), 0, "held, not dropped");
    for generation in [2, 3] {
        if let Ok(mut snapshot) = workloads.write() {
            snapshot.generation = generation;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    wait_until("the held point to be counted", || {
        feed.unattributed_count() == 1
    });
    assert!(feed.drain(16).is_empty());
    drop(front);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_peer_that_is_not_bound_to_a_pod_is_refused_unanswered() {
    let (dir, path) = socket_path("refuse");
    let feed = SeccheckFeed::new(16);
    let refuse: PeerResolver = Arc::new(|_pid| Err("not a gVisor sandbox".to_string()));
    let front = start_seccheck_front(
        &path,
        context(workloads(Vec::new()), feed.clone(), 4),
        refuse,
    )
    .expect("front starts");
    let peer = connect(&path);
    assert_eq!(handshake(&peer), 0, "a wrong peer gets no handshake answer");
    assert!(feed.connected_pods().is_empty());
    drop(front);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_silent_peer_gives_its_slot_back_when_the_handshake_times_out() {
    let (dir, path) = socket_path("silent");
    let feed = SeccheckFeed::new(16);
    let front = start_seccheck_front(
        &path,
        context(workloads(Vec::new()), feed.clone(), 1),
        bound_to(POD),
    )
    .expect("front starts");
    let silent = connect(&path);
    std::thread::sleep(Duration::from_millis(200));
    let sandbox = connect(&path);
    assert!(
        handshake(&sandbox) > 0,
        "the slot of a peer that never handshakes is free again after the read timeout"
    );
    drop(silent);
    drop(front);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stopping_the_front_ends_idle_sandboxes_at_once() {
    let (dir, path) = socket_path("stop");
    let feed = SeccheckFeed::new(16);
    let mut slow = context(workloads(Vec::new()), feed.clone(), 8);
    slow.bounds.read_timeout = Duration::from_secs(30);
    let front = start_seccheck_front(&path, slow, bound_to(POD)).expect("front starts");
    let sandboxes: Vec<Socket> = (0..4).map(|_| connect(&path)).collect();
    for sandbox in &sandboxes {
        assert!(handshake(sandbox) > 0);
    }
    wait_until("four streams", || {
        feed.connected.lock().map(|c| c.len()).unwrap_or(0) == 4
    });
    let started = Instant::now();
    drop(front);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown waited {:?} for idle sandboxes",
        started.elapsed()
    );
    drop(sandboxes);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_full_queue_counts_what_it_cannot_hold_and_drains_oldest_first() {
    let feed = SeccheckFeed::new(2);
    for id in ["a", "b", "c"] {
        feed.push(ActionAttempt {
            id: id.into(),
            ..ActionAttempt::default()
        });
    }
    assert_eq!(feed.lost(), 1);
    let drained: Vec<String> = feed.drain(8).into_iter().map(|a| a.id).collect();
    assert_eq!(drained, ["a", "b"]);
    assert!(feed.drain(8).is_empty());
}

#[test]
fn loss_and_unattributed_points_reduce_coverage_only_for_the_poll_they_happened_in() {
    use crate::sensor_health::{SensorCoverage, SensorReport};
    let mut last = 0;
    assert_eq!(
        seccheck_delta(&mut last, 0, SensorReasonCode::SeccheckDrops, "lost"),
        None
    );
    let reason = seccheck_delta(
        &mut last,
        5,
        SensorReasonCode::SeccheckUnattributed,
        "points",
    )
    .expect("reported");
    assert_eq!(reason.code, SensorReasonCode::SeccheckUnattributed);
    assert!(reason.detail.contains('5'));
    assert_eq!(
        seccheck_delta(&mut last, 5, SensorReasonCode::SeccheckDrops, "lost"),
        None
    );
    let report = SensorReport::new("linux-seccheck", SensorCoverage::Reduced(reason));
    assert_eq!(
        crate::sensor_health::degraded_reason(std::slice::from_ref(&report)).as_deref(),
        Some("sensor-reduced:linux-seccheck:seccheck_unattributed")
    );
    let finding = report
        .coverage_finding("dev-node", "node-1", jiff::Timestamp::UNIX_EPOCH)
        .expect("a coverage gap finding");
    assert!(finding.summary.starts_with("seccheck_unattributed:"));
}

#[test]
fn gvisor_pods_without_a_stream_are_reported_unconnected() {
    let expected = BTreeSet::from([POD.to_string(), OTHER_POD.to_string()]);
    let connected = BTreeSet::from([POD.to_string()]);
    let reason = unconnected_pods(&expected, &connected).expect("one pod streams nothing");
    assert_eq!(reason.code, SensorReasonCode::SeccheckUnconnected);
    assert!(reason.detail.starts_with('1'));
    assert_eq!(unconnected_pods(&connected, &expected), None);
}

#[test]
fn a_repeating_warning_is_logged_once_a_minute_with_the_count_held_back() {
    let mut gate = WarnGate::new();
    let now = Instant::now();
    assert_eq!(gate.open(now), Some(0));
    assert_eq!(gate.open(now), None);
    assert_eq!(gate.open(now), None);
    let later = now.checked_add(WARN_EVERY).expect("later");
    assert_eq!(gate.open(later), Some(2));
}
