// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{macros::lsm, programs::LsmContext};
use grdr_sensor_linux_bpf::{
    BpfProgramFamily, BrokerSocketMapKey, IpcEdgeKind, RingEventKind, UringOpClass,
    abi::wire::IpcOpKind,
    frame_writer::IpcFixed,
    net_maps::{evaluate_escaped_suspect, evaluate_ipc_edge, evaluate_uring_guard},
};

use crate::emit::{self, IpcEvent};
use crate::kmem::layout;
use crate::maps::BROKER_SOCKETS;
use crate::policy::{MapPolicy, Subject, current_lineage, is_reportable, session_overflowed};

const BROKER_KIND_UNIX: u32 = IpcEdgeKind::UnixSocketBroker as u32;
const BROKER_KIND_SYSTEMD: u32 = IpcEdgeKind::SystemdRun as u32;
const BROKER_KIND_DOCKER: u32 = IpcEdgeKind::DockerSocket as u32;

#[lsm(hook = "uring_cmd")]
#[inline(always)]
pub fn lsm_uring_cmd(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(1) != 0 {
        return ctx.arg::<i32>(1);
    }
    uring_verdict()
}

#[lsm(hook = "uring_sqpoll")]
#[inline(always)]
pub fn lsm_uring_sqpoll(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(0) != 0 {
        return ctx.arg::<i32>(0);
    }
    uring_verdict()
}

#[lsm(hook = "unix_stream_connect")]
#[inline(always)]
pub fn lsm_unix_stream_connect(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(3) != 0 {
        return ctx.arg::<i32>(3);
    }
    let policy = MapPolicy::for_family(BpfProgramFamily::IpcEdge);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let peer: usize = ctx.arg(1);
    let Some((socket_inode, kind)) = broker_socket_of_peer(peer) else {
        let Some(outcome) = evaluate_escaped_suspect(policy.mode(), lineage.as_ref()) else {
            return 0;
        };
        emit::ipc(
            &subject,
            outcome.verdict,
            &IpcEvent {
                kind: RingEventKind::TaskPtrace,
                fixed: edge_fixed(0),
                detail_src: 0,
            },
        );
        return MapPolicy::lsm_return(&outcome);
    };
    let outcome = evaluate_ipc_edge(
        policy.mode(),
        lineage.as_ref(),
        kind,
        0,
        0,
        kind == IpcEdgeKind::UnixSocketBroker,
        session_overflowed(subject.cgroup_id),
    );
    if is_reportable(lineage.is_present(), &outcome) {
        emit::ipc(
            &subject,
            outcome.verdict,
            &IpcEvent {
                kind: RingEventKind::TaskPtrace,
                fixed: edge_fixed(socket_inode),
                detail_src: 0,
            },
        );
    }
    MapPolicy::lsm_return(&outcome)
}

#[inline(always)]
fn broker_socket_of_peer(peer: usize) -> Option<(u64, IpcEdgeKind)> {
    let layout = layout()?;
    let dentry = layout.unix_sock_dentry(peer)?;
    let inode = layout.dentry_inode(dentry)?;
    let id = layout.inode_id(inode)?;
    // SAFETY: the value is copied out immediately; a concurrent update only yields a stale kind.
    let broker_kind = unsafe {
        BROKER_SOCKETS.get(&BrokerSocketMapKey {
            dev: id.dev,
            ino: id.ino,
        })
    }
    .copied()?;
    let kind = match broker_kind {
        BROKER_KIND_SYSTEMD => IpcEdgeKind::SystemdRun,
        BROKER_KIND_DOCKER => IpcEdgeKind::DockerSocket,
        BROKER_KIND_UNIX => IpcEdgeKind::UnixSocketBroker,
        _ => return None,
    };
    Some((id.ino, kind))
}

#[inline(always)]
fn uring_verdict() -> i32 {
    let policy = MapPolicy::for_family(BpfProgramFamily::UringGuard);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let outcome = evaluate_uring_guard(
        policy.mode(),
        lineage.as_ref(),
        UringOpClass::Cmd,
        session_overflowed(subject.cgroup_id),
    );
    if is_reportable(lineage.is_present(), &outcome) {
        emit::ipc(
            &subject,
            outcome.verdict,
            &IpcEvent {
                kind: RingEventKind::TaskPtrace,
                fixed: IpcFixed {
                    op: IpcOpKind::UringCmd,
                    ..edge_fixed(0)
                },
                detail_src: 0,
            },
        );
    }
    MapPolicy::lsm_return(&outcome)
}

#[inline(always)]
fn edge_fixed(socket_inode: u64) -> IpcFixed {
    IpcFixed {
        op: IpcOpKind::UnixEdge,
        target_pid: 0,
        prev_uid: 0,
        next_uid: 0,
        cgroup_id: 0,
        capability_bits: socket_inode,
        detail_len: 0,
    }
}
