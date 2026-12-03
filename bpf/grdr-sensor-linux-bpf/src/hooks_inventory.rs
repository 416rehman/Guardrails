// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::abi::maps::BpfProgramFamily;
use crate::abi::wire::RingbufChannel;
pub use crate::limits::{
    BROKER_SOCKETS_MAX_ENTRIES, DNS_MAP_MAX_ENTRIES, EXPECTATION_MAP_MAX_ENTRIES,
    NET_SCOPE_POLICY_MAX_ENTRIES, PROC_LINEAGE_MAX_ENTRIES, PROTECTED_INODES_MAX_ENTRIES,
    RINGBUF_SIZE_PER_CPU_BYTES, SELF_PROTECT_MAX_ENTRIES, SESSION_CGROUPS_MAX_ENTRIES,
};

pub const HOOK_CONFIG_MAX_ENTRIES: u32 = BpfProgramFamily::ALL.len() as u32;
pub const RING_CHANNEL_COUNT: u32 = RingbufChannel::Health as u32 + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BpfAttachKind {
    Lsm = 0,
    RawTracepoint = 1,
    CgroupSockAddr = 2,
    CgroupSkb = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BpfMapKind {
    RingBuf = 0,
    LruHash = 1,
    Hash = 2,
    Array = 3,
    PerCpuArray = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfHookSpec {
    pub name: &'static str,
    pub section: &'static str,
    pub family: BpfProgramFamily,
    pub attach: BpfAttachKind,
    pub channel: RingbufChannel,
    pub enforcing: bool,
    pub min_kernel_major: u16,
    pub min_kernel_minor: u16,
    pub requires_bpf_lsm: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfMapSpec {
    pub name: &'static str,
    pub kind: BpfMapKind,
    pub max_entries: u32,
    pub ringbuf_bytes: u32,
}

const HOOKS: &[BpfHookSpec] = &[
    BpfHookSpec {
        name: "lsm_bprm_check_security",
        section: "lsm/bprm_check_security",
        family: BpfProgramFamily::LsmExec,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Exec,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_file_open",
        section: "lsm/file_open",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_inode_create",
        section: "lsm/inode_create",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_inode_unlink",
        section: "lsm/inode_unlink",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_inode_rename",
        section: "lsm/inode_rename",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_inode_rmdir",
        section: "lsm/inode_rmdir",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_path_truncate",
        section: "lsm/path_truncate",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_socket_connect",
        section: "lsm/socket_connect",
        family: BpfProgramFamily::LsmSocket,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Net,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_socket_bind",
        section: "lsm/socket_bind",
        family: BpfProgramFamily::LsmSocket,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Net,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_ptrace_access_check",
        section: "lsm/ptrace_access_check",
        family: BpfProgramFamily::LsmTask,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_task_kill",
        section: "lsm/task_kill",
        family: BpfProgramFamily::LsmTask,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_task_fix_setuid",
        section: "lsm/task_fix_setuid",
        family: BpfProgramFamily::LsmTask,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_bpf",
        section: "lsm/bpf",
        family: BpfProgramFamily::LsmTask,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_bpf_kernel_flag",
        section: "lsm/bpf",
        family: BpfProgramFamily::LsmTask,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_kernel_module_request",
        section: "lsm/kernel_module_request",
        family: BpfProgramFamily::LsmTask,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_uring_cmd",
        section: "lsm/uring_cmd",
        family: BpfProgramFamily::UringGuard,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 19,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_uring_sqpoll",
        section: "lsm/uring_sqpoll",
        family: BpfProgramFamily::UringGuard,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 6,
        min_kernel_minor: 1,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "lsm_unix_stream_connect",
        section: "lsm/unix_stream_connect",
        family: BpfProgramFamily::IpcEdge,
        attach: BpfAttachKind::Lsm,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: true,
    },
    BpfHookSpec {
        name: "tp_sched_process_fork",
        section: "raw_tp/sched_process_fork",
        family: BpfProgramFamily::ForkExitTrace,
        attach: BpfAttachKind::RawTracepoint,
        channel: RingbufChannel::Exec,
        enforcing: false,
        min_kernel_major: 5,
        min_kernel_minor: 8,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "tp_sched_process_exec",
        section: "raw_tp/sched_process_exec",
        family: BpfProgramFamily::ExecTrace,
        attach: BpfAttachKind::RawTracepoint,
        channel: RingbufChannel::Exec,
        enforcing: false,
        min_kernel_major: 5,
        min_kernel_minor: 8,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "tp_sched_process_exit",
        section: "raw_tp/sched_process_exit",
        family: BpfProgramFamily::ForkExitTrace,
        attach: BpfAttachKind::RawTracepoint,
        channel: RingbufChannel::Exec,
        enforcing: false,
        min_kernel_major: 5,
        min_kernel_minor: 8,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "cgroup_connect4",
        section: "cgroup/connect4",
        family: BpfProgramFamily::CgroupSock,
        attach: BpfAttachKind::CgroupSockAddr,
        channel: RingbufChannel::Net,
        enforcing: true,
        min_kernel_major: 4,
        min_kernel_minor: 17,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "cgroup_connect6",
        section: "cgroup/connect6",
        family: BpfProgramFamily::CgroupSock,
        attach: BpfAttachKind::CgroupSockAddr,
        channel: RingbufChannel::Net,
        enforcing: true,
        min_kernel_major: 4,
        min_kernel_minor: 17,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "cgroup_sendmsg4",
        section: "cgroup/sendmsg4",
        family: BpfProgramFamily::CgroupSock,
        attach: BpfAttachKind::CgroupSockAddr,
        channel: RingbufChannel::Net,
        enforcing: true,
        min_kernel_major: 4,
        min_kernel_minor: 17,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "cgroup_sendmsg6",
        section: "cgroup/sendmsg6",
        family: BpfProgramFamily::CgroupSock,
        attach: BpfAttachKind::CgroupSockAddr,
        channel: RingbufChannel::Net,
        enforcing: true,
        min_kernel_major: 4,
        min_kernel_minor: 17,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "cgroup_skb_egress",
        section: "cgroup_skb/egress",
        family: BpfProgramFamily::CgroupSock,
        attach: BpfAttachKind::CgroupSkb,
        channel: RingbufChannel::Net,
        enforcing: true,
        min_kernel_major: 4,
        min_kernel_minor: 10,
        requires_bpf_lsm: false,
    },
];

const MAPS: &[BpfMapSpec] = &[
    BpfMapSpec {
        name: "exec_events",
        kind: BpfMapKind::RingBuf,
        max_entries: RINGBUF_SIZE_PER_CPU_BYTES,
        ringbuf_bytes: RINGBUF_SIZE_PER_CPU_BYTES,
    },
    BpfMapSpec {
        name: "file_events",
        kind: BpfMapKind::RingBuf,
        max_entries: RINGBUF_SIZE_PER_CPU_BYTES,
        ringbuf_bytes: RINGBUF_SIZE_PER_CPU_BYTES,
    },
    BpfMapSpec {
        name: "net_events",
        kind: BpfMapKind::RingBuf,
        max_entries: RINGBUF_SIZE_PER_CPU_BYTES,
        ringbuf_bytes: RINGBUF_SIZE_PER_CPU_BYTES,
    },
    BpfMapSpec {
        name: "ipc_events",
        kind: BpfMapKind::RingBuf,
        max_entries: RINGBUF_SIZE_PER_CPU_BYTES,
        ringbuf_bytes: RINGBUF_SIZE_PER_CPU_BYTES,
    },
    BpfMapSpec {
        name: "health_events",
        kind: BpfMapKind::RingBuf,
        max_entries: RINGBUF_SIZE_PER_CPU_BYTES,
        ringbuf_bytes: RINGBUF_SIZE_PER_CPU_BYTES,
    },
    BpfMapSpec {
        name: "proc_lineage",
        kind: BpfMapKind::Hash,
        max_entries: PROC_LINEAGE_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "expectation_map",
        kind: BpfMapKind::LruHash,
        max_entries: EXPECTATION_MAP_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "protected_inodes",
        kind: BpfMapKind::Hash,
        max_entries: PROTECTED_INODES_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "dns_map",
        kind: BpfMapKind::LruHash,
        max_entries: DNS_MAP_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "net_scope_policy",
        kind: BpfMapKind::Hash,
        max_entries: NET_SCOPE_POLICY_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "domain_policy",
        kind: BpfMapKind::Hash,
        max_entries: NET_SCOPE_POLICY_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "session_overflow",
        kind: BpfMapKind::Hash,
        max_entries: SESSION_CGROUPS_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "session_cgroups",
        kind: BpfMapKind::Hash,
        max_entries: SESSION_CGROUPS_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "broker_sockets",
        kind: BpfMapKind::Hash,
        max_entries: BROKER_SOCKETS_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "self_protect",
        kind: BpfMapKind::Hash,
        max_entries: SELF_PROTECT_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "hook_config",
        kind: BpfMapKind::Array,
        max_entries: HOOK_CONFIG_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "kernel_layout",
        kind: BpfMapKind::Array,
        max_entries: 1,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "ring_seq",
        kind: BpfMapKind::PerCpuArray,
        max_entries: RING_CHANNEL_COUNT,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "ring_drops",
        kind: BpfMapKind::PerCpuArray,
        max_entries: RING_CHANNEL_COUNT,
        ringbuf_bytes: 0,
    },
];

pub const fn hook_inventory() -> &'static [BpfHookSpec] {
    HOOKS
}

pub const fn map_inventory() -> &'static [BpfMapSpec] {
    MAPS
}

pub fn find_map_index(name: &str) -> Option<usize> {
    let mut idx = 0usize;
    while idx < MAPS.len() {
        if let Some(spec) = MAPS.get(idx)
            && str_eq(spec.name, name)
        {
            return Some(idx);
        }
        idx = idx.saturating_add(1);
    }
    None
}

fn str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0usize;
    while i < ab.len() {
        if ab.get(i) != bb.get(i) {
            return false;
        }
        i = i.saturating_add(1);
    }
    true
}
