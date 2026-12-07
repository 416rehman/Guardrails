// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use super::*;
use crate::cri::{CriLimits, CriRawContainerMeta, CriRuntimeKind, normalize_cri_metadata};
use crate::seccheck_wire::{Connect, ContainerStart, Execve, ExecveInfo, Open};

const CID: &str = "abcdef1234567890";
const CID_MAX: usize = 512;
const SANDBOX_NS: i64 = 1_700_000_000_000_000_000;

fn node() -> SeccheckNode {
    SeccheckNode {
        device_id: "dev_node_a".into(),
        device_name: "node-a".into(),
        cluster_uid: "cluster-uid-1".into(),
        node: "node-a".into(),
    }
}

fn stamp(sequence: u64) -> PointStamp<'static> {
    PointStamp {
        stream: "0190a1b2c3d4",
        sequence,
        received: Timestamp::from_nanosecond(i128::from(SANDBOX_NS)).expect("time"),
        max_skew: Duration::from_secs(300),
    }
}

fn context(is_exec_session: bool) -> Option<ContextData> {
    Some(ContextData {
        time_ns: SANDBOX_NS,
        thread_id: 9,
        thread_group_id: 9,
        container_id: CID.into(),
        cwd: "/work".into(),
        process_name: "claude".into(),
        is_exec_session,
    })
}

fn identity() -> CriWorkloadIdentity {
    let labels = BTreeMap::from([
        (
            "io.kubernetes.pod.namespace".to_string(),
            "agents".to_string(),
        ),
        ("io.kubernetes.pod.name".to_string(), "worker-0".to_string()),
        (
            "io.kubernetes.container.name".to_string(),
            "agent".to_string(),
        ),
    ]);
    let annotations = BTreeMap::from([
        (
            "agents.x-k8s.io/session-id".to_string(),
            "sess-pod-1".to_string(),
        ),
        (
            "agents.x-k8s.io/agent-name".to_string(),
            "runner".to_string(),
        ),
    ]);
    normalize_cri_metadata(
        &CriRawContainerMeta {
            runtime: CriRuntimeKind::Containerd,
            cluster: "prod".into(),
            container_id: CID.into(),
            image_digest: "sha256:abc".into(),
            runtime_class: "runsc".into(),
            cgroup_path: "/kubepods".into(),
            cgroup_inode: 55,
            labels,
            annotations,
            pod_uid: "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6".into(),
            agent_labelled: false,
        },
        &CriLimits {
            max_field_bytes: 512,
            max_annotations: 128,
        },
    )
    .unwrap()
}

fn exec(is_exec_session: bool) -> SeccheckPoint {
    SeccheckPoint::SentryExec(ExecveInfo {
        context_data: context(is_exec_session),
        binary_path: "/bin/sh".into(),
        argv: vec!["sh".into(), "-c".into(), "env".into()],
    })
}

fn attempt(point: &SeccheckPoint) -> ActionAttempt {
    let action = read_point(point, CID_MAX).expect("an action");
    point_attempt(&action, &identity(), &node(), &stamp(1))
}

#[test]
fn a_pod_action_keeps_the_node_as_device_and_carries_the_pod_as_its_workload() {
    let attempt = attempt(&exec(false));
    assert_eq!(attempt.device_id, "dev_node_a");
    assert_eq!(attempt.device_name, "node-a");
    let workload = attempt.workload.unwrap();
    assert_eq!(workload.node, "node-a");
    assert_eq!(workload.cluster_uid, "cluster-uid-1");
    assert_eq!(workload.namespace, "agents");
    assert_eq!(workload.pod, "worker-0");
    assert_eq!(workload.pod_uid, "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6");
    assert_eq!(workload.container_name, "agent");
    assert_eq!(workload.container_id, CID);
    assert_eq!(attempt.session_id, "sess-pod-1");
    assert_eq!(
        attempt.agent_name, "runner",
        "the agent is the pod's, never the guest's process name"
    );
    assert_eq!(attempt.action_class, ActionClass::Exec);
    assert_eq!(attempt.target, "sh -c env");
    assert_eq!(attempt.provenance, ProvenanceSource::Observed);
}

#[test]
fn a_kubectl_exec_session_is_kept_apart_from_the_workload_session() {
    let workload = attempt(&exec(false));
    let person = attempt(&exec(true));
    assert_eq!(person.session_id, "sess-pod-1:exec");
    assert_ne!(workload.session_id, person.session_id);
}

#[test]
fn two_points_with_the_same_thread_and_time_get_different_ids() {
    let start = SeccheckPoint::ContainerStart(ContainerStart {
        context_data: context(false),
        id: CID.into(),
        cwd: "/".into(),
        args: vec!["sh".into()],
    });
    let first = read_point(&start, CID_MAX).expect("start");
    let second = read_point(&exec(false), CID_MAX).expect("exec");
    let ids = [
        point_attempt(&first, &identity(), &node(), &stamp(1)).id,
        point_attempt(&second, &identity(), &node(), &stamp(2)).id,
        point_attempt(&second, &identity(), &node(), &stamp(3)).id,
    ];
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2], "the same point twice is two actions");
    let other_stream = PointStamp {
        stream: "0190ffffffff",
        ..stamp(2)
    };
    assert_ne!(
        point_attempt(&second, &identity(), &node(), &other_stream).id,
        ids[1],
        "another connection never reuses an id"
    );
}

#[test]
fn a_sandbox_clock_outside_the_skew_window_is_replaced_by_the_receive_time() {
    let at = |time_ns: i64| {
        let mut ctx = context(false);
        if let Some(ctx) = ctx.as_mut() {
            ctx.time_ns = time_ns;
        }
        let point = SeccheckPoint::SentryExec(ExecveInfo {
            context_data: ctx,
            binary_path: "/bin/true".into(),
            argv: Vec::new(),
        });
        attempt(&point)
    };
    let received = stamp(1).received;
    let close = at(SANDBOX_NS.saturating_add(1_000_000_000));
    assert_ne!(
        close.timestamp, received,
        "a clock within the window is kept"
    );
    assert!(!close.summary.contains("sandbox_time_ns"));
    for bad in [
        0,
        -5,
        SANDBOX_NS.saturating_add(3_600_000_000_000),
        i64::MAX,
    ] {
        let attempt = at(bad);
        assert_eq!(attempt.timestamp, received, "{bad}");
        assert!(attempt.summary.contains(&format!("sandbox_time_ns={bad}")));
    }
}

#[test]
fn opens_are_reads_or_writes_by_their_flags_and_resolve_relative_paths() {
    let open = |flags: u32, pathname: &str, fd_path: &str| {
        attempt(&SeccheckPoint::Open(Open {
            context_data: context(false),
            exit: None,
            fd_path: fd_path.into(),
            pathname: pathname.into(),
            flags,
        }))
    };
    let read = open(0, "notes.txt", "");
    assert_eq!(read.action_class, ActionClass::FileRead);
    assert_eq!(read.target, "/work/notes.txt");
    assert_eq!(
        open(0o1, "/etc/shadow", "").action_class,
        ActionClass::FileWrite
    );
    assert_eq!(open(0o2, "/tmp/x", "").action_class, ActionClass::FileWrite);
    assert_eq!(
        open(O_CREAT, "/tmp/y", "").action_class,
        ActionClass::FileWrite
    );
    assert_eq!(open(0, "conf", "/etc/app/").target, "/etc/app/conf");
}

#[test]
fn connects_render_ipv4_ipv6_and_unix_addresses_and_other_families_are_unattributed() {
    let connect = |address: Vec<u8>| {
        read_point(
            &SeccheckPoint::Connect(Connect {
                context_data: context(false),
                exit: Some(Exit {
                    result: -111,
                    errorno: 111,
                }),
                address,
            }),
            CID_MAX,
        )
    };
    let mut v4 = vec![2, 0, 0x01, 0xBB, 1, 2, 3, 4];
    v4.extend_from_slice(&[0; 8]);
    let action = connect(v4).unwrap();
    let attempt = point_attempt(&action, &identity(), &node(), &stamp(1));
    assert_eq!(attempt.action_class, ActionClass::NetConnect);
    assert_eq!(attempt.target, "1.2.3.4:443");
    assert!(attempt.summary.contains("failed errno=111"));
    let mut v6 = vec![10, 0, 0x00, 0x50, 0, 0, 0, 0];
    v6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    assert_eq!(connect(v6).unwrap().target, "[::1]:80");
    let mut unix = vec![1, 0];
    unix.extend_from_slice(b"/run/docker.sock\0junk");
    assert_eq!(connect(unix).unwrap().target, "unix:/run/docker.sock");
    assert_eq!(connect(vec![16, 0, 0, 0]), Err(PointRead::Unattributed));
    assert_eq!(connect(vec![2]), Err(PointRead::Unattributed));
}

#[test]
fn execve_and_container_start_points_are_execs() {
    let execve = SeccheckPoint::Execve(Execve {
        context_data: context(false),
        exit: None,
        fd_path: String::new(),
        pathname: "/usr/bin/curl".into(),
        argv: Vec::new(),
    });
    assert_eq!(attempt(&execve).target, "/usr/bin/curl");
    let start = SeccheckPoint::ContainerStart(ContainerStart {
        context_data: context(false),
        id: CID.into(),
        cwd: "/".into(),
        args: vec!["python3".into(), "main.py".into()],
    });
    let attempt = attempt(&start);
    assert_eq!(attempt.target, "python3 main.py");
    assert!(attempt.summary.contains("container start"));
}

#[test]
fn points_without_context_thread_or_a_good_container_id_are_unattributed() {
    let no_context = SeccheckPoint::SentryExec(ExecveInfo::default());
    assert_eq!(
        read_point(&no_context, CID_MAX),
        Err(PointRead::Unattributed)
    );
    for bad in ["", "abc/evil", "abc:x", "a\u{1b}[31m"] {
        let mut ctx = context(false);
        if let Some(ctx) = ctx.as_mut() {
            ctx.container_id = bad.into();
        }
        let point = SeccheckPoint::SentryExec(ExecveInfo {
            context_data: ctx,
            ..ExecveInfo::default()
        });
        assert_eq!(
            read_point(&point, CID_MAX),
            Err(PointRead::Unattributed),
            "{bad:?}"
        );
    }
    let mut threadless = context(false);
    if let Some(ctx) = threadless.as_mut() {
        ctx.thread_id = 0;
    }
    let point = SeccheckPoint::SentryExec(ExecveInfo {
        context_data: threadless,
        ..ExecveInfo::default()
    });
    assert_eq!(read_point(&point, CID_MAX), Err(PointRead::Unattributed));
    assert_eq!(read_point(&exec(false), 4), Err(PointRead::Unattributed));
    assert_eq!(
        read_point(&SeccheckPoint::Skipped(38), CID_MAX),
        Err(PointRead::Ignored)
    );
}

#[test]
fn untrusted_text_from_the_sandbox_is_sanitized_and_bounded() {
    let point = SeccheckPoint::SentryExec(ExecveInfo {
        context_data: context(false),
        binary_path: String::new(),
        argv: vec!["echo".into(), "\u{1b}[2Jhi\nthere".into(), "x".repeat(4096)],
    });
    let action = read_point(&point, CID_MAX).unwrap();
    assert!(!action.target.chars().any(char::is_control));
    assert!(
        action.target.ends_with("..."),
        "a cut target says it was cut"
    );
    assert!(action.target.len() <= TARGET_MAX_BYTES + "...".len());
}
