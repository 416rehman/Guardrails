// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use super::*;
use crate::cri::{CriLimits, CriRawContainerMeta, CriRuntimeKind, normalize_cri_metadata};
use crate::seccheck_wire::{Connect, ContainerStart, Execve, ExecveInfo, Open};

const CID: &str = "abcdef1234567890";
const CID_MAX: usize = 512;

fn node() -> SeccheckNode {
    SeccheckNode {
        device_id: "dev_node_a".into(),
        device_name: "node-a".into(),
        cluster: "prod".into(),
        node: "node-a".into(),
    }
}

fn context(is_exec_session: bool) -> Option<ContextData> {
    Some(ContextData {
        time_ns: 1_700_000_000_000_000_000,
        thread_id: 9,
        thread_group_id: 9,
        container_id: CID.into(),
        cwd: "/work".into(),
        process_name: "python3".into(),
        is_exec_session,
    })
}

fn workloads() -> BTreeMap<String, CriWorkloadIdentity> {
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
    let identity = normalize_cri_metadata(
        &CriRawContainerMeta {
            runtime: CriRuntimeKind::Containerd,
            cluster: "prod".into(),
            container_id: CID.into(),
            image_digest: "sha256:abc".into(),
            runtime_class: "gvisor".into(),
            cgroup_path: "/kubepods".into(),
            cgroup_inode: 55,
            labels,
            annotations,
        },
        &CriLimits {
            max_field_bytes: 512,
            max_annotations: 128,
        },
    )
    .unwrap();
    BTreeMap::from([(CID.to_string(), identity)])
}

fn exec(is_exec_session: bool) -> SeccheckPoint {
    SeccheckPoint::SentryExec(ExecveInfo {
        context_data: context(is_exec_session),
        binary_path: "/bin/sh".into(),
        argv: vec!["sh".into(), "-c".into(), "env".into()],
    })
}

#[test]
fn a_pod_action_keeps_the_node_as_device_and_carries_the_pod_as_its_workload() {
    let attempt = point_attempt(&exec(false), &workloads(), &node(), CID_MAX).unwrap();
    assert_eq!(attempt.device_id, "dev_node_a");
    assert_eq!(attempt.device_name, "node-a");
    let workload = attempt.workload.unwrap();
    assert_eq!(workload.node, "node-a");
    assert_eq!(workload.namespace, "agents");
    assert_eq!(workload.pod, "worker-0");
    assert_eq!(workload.container_name, "agent");
    assert_eq!(workload.container_id, CID);
    assert_eq!(attempt.session_id, "sess-pod-1");
    assert_eq!(attempt.agent_name, "runner");
    assert_eq!(attempt.action_class, ActionClass::Exec);
    assert_eq!(attempt.target, "sh -c env");
    assert_eq!(attempt.provenance, ProvenanceSource::Observed);
}

#[test]
fn a_kubectl_exec_session_is_kept_apart_from_the_workload_session() {
    let workload = point_attempt(&exec(false), &workloads(), &node(), CID_MAX).unwrap();
    let person = point_attempt(&exec(true), &workloads(), &node(), CID_MAX).unwrap();
    assert_eq!(person.session_id, "sess-pod-1:exec");
    assert_ne!(workload.session_id, person.session_id);
}

#[test]
fn a_container_the_cri_has_not_listed_still_names_its_container_and_node() {
    let attempt = point_attempt(&exec(false), &BTreeMap::new(), &node(), CID_MAX).unwrap();
    let workload = attempt.workload.unwrap();
    assert_eq!(workload.container_id, CID);
    assert_eq!(workload.node, "node-a");
    assert!(workload.pod.is_empty());
    assert_eq!(attempt.session_id, "gvisor-abcdef123456");
    assert_eq!(attempt.agent_name, "python3");
}

#[test]
fn opens_are_reads_or_writes_by_their_flags_and_resolve_relative_paths() {
    let open = |flags: u32, pathname: &str, fd_path: &str| {
        let point = SeccheckPoint::Open(Open {
            context_data: context(false),
            exit: None,
            fd_path: fd_path.into(),
            pathname: pathname.into(),
            flags,
        });
        point_attempt(&point, &workloads(), &node(), CID_MAX).unwrap()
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
fn connects_render_ipv4_ipv6_and_unix_addresses_and_skip_other_families() {
    let connect = |address: Vec<u8>| {
        let point = SeccheckPoint::Connect(Connect {
            context_data: context(false),
            exit: Some(Exit {
                result: -111,
                errorno: 111,
            }),
            address,
        });
        point_attempt(&point, &workloads(), &node(), CID_MAX)
    };
    let mut v4 = vec![2, 0, 0x01, 0xBB, 1, 2, 3, 4];
    v4.extend_from_slice(&[0; 8]);
    let attempt = connect(v4).unwrap();
    assert_eq!(attempt.action_class, ActionClass::NetConnect);
    assert_eq!(attempt.target, "1.2.3.4:443");
    assert!(attempt.summary.contains("failed errno=111"));
    let mut v6 = vec![10, 0, 0x00, 0x50, 0, 0, 0, 0];
    v6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    assert_eq!(connect(v6).unwrap().target, "[::1]:80");
    let mut unix = vec![1, 0];
    unix.extend_from_slice(b"/run/docker.sock\0junk");
    assert_eq!(connect(unix).unwrap().target, "unix:/run/docker.sock");
    assert!(
        connect(vec![16, 0, 0, 0]).is_none(),
        "netlink is not a network action"
    );
    assert!(
        connect(vec![2]).is_none(),
        "a truncated sockaddr is dropped"
    );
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
    assert_eq!(
        point_attempt(&execve, &workloads(), &node(), CID_MAX)
            .unwrap()
            .target,
        "/usr/bin/curl"
    );
    let start = SeccheckPoint::ContainerStart(ContainerStart {
        context_data: context(false),
        id: CID.into(),
        cwd: "/".into(),
        args: vec!["python3".into(), "main.py".into()],
    });
    let attempt = point_attempt(&start, &workloads(), &node(), CID_MAX).unwrap();
    assert_eq!(attempt.target, "python3 main.py");
    assert!(attempt.summary.contains("container start"));
}

#[test]
fn points_without_context_or_with_a_bad_container_id_yield_nothing() {
    let no_context = SeccheckPoint::SentryExec(ExecveInfo::default());
    assert!(point_attempt(&no_context, &workloads(), &node(), CID_MAX).is_none());
    for bad in ["", "abc/evil", "abc:x", "a\u{1b}[31m"] {
        let mut ctx = context(false);
        if let Some(ctx) = ctx.as_mut() {
            ctx.container_id = bad.into();
        }
        let point = SeccheckPoint::SentryExec(ExecveInfo {
            context_data: ctx,
            ..ExecveInfo::default()
        });
        assert!(
            point_attempt(&point, &workloads(), &node(), CID_MAX).is_none(),
            "{bad:?}"
        );
    }
    assert!(point_attempt(&exec(false), &workloads(), &node(), 4).is_none());
    assert!(point_attempt(&SeccheckPoint::Skipped(38), &workloads(), &node(), CID_MAX).is_none());
}

#[test]
fn untrusted_text_from_the_sandbox_is_sanitized() {
    let point = SeccheckPoint::SentryExec(ExecveInfo {
        context_data: context(false),
        binary_path: String::new(),
        argv: vec!["echo".into(), "\u{1b}[2Jhi\nthere".into()],
    });
    let attempt = point_attempt(&point, &workloads(), &node(), CID_MAX).unwrap();
    assert!(!attempt.target.chars().any(char::is_control));
}
