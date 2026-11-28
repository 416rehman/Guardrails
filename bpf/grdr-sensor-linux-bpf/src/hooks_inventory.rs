// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::wire::{RINGBUF_SIZE_PER_CPU_BYTES, RingbufChannel};

pub const DNS_MAP_MAX_ENTRIES: u32 = 16_384;
pub const EXPECTATION_MAP_MAX_ENTRIES: u32 = 16_384;
pub const PROTECTED_PATHS_MAX_ENTRIES: u32 = 1_024;
pub const NET_SCOPE_POLICY_MAX_ENTRIES: u32 = 4_096;
pub const BROKER_SOCKETS_MAX_ENTRIES: u32 = 1_024;
pub const SELF_PROTECT_MAX_ENTRIES: u32 = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BpfProgramFamily {
    ExecTrace = 0,
    ForkExitTrace = 1,
    CgroupSock = 2,
    LsmFile = 3,
    LsmExec = 4,
    LsmSocket = 5,
    LsmTask = 6,
    UringGuard = 7,
    IpcEdge = 8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BpfAttachKind {
    Lsm = 0,
    LsmSleepable = 1,
    Tracepoint = 2,
    RawTracepoint = 3,
    FmodRet = 4,
    CgroupSock = 5,
    CgroupSockAddr = 6,
    CgroupSkb = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BpfMapKind {
    RingBuf = 0,
    TaskStorage = 1,
    LruHash = 2,
    Hash = 3,
    Array = 4,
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
        name: "lsm_inode_setattr",
        section: "lsm/inode_setattr",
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
        section: "tracepoint/sched/sched_process_fork",
        family: BpfProgramFamily::ForkExitTrace,
        attach: BpfAttachKind::Tracepoint,
        channel: RingbufChannel::Exec,
        enforcing: false,
        min_kernel_major: 5,
        min_kernel_minor: 8,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "tp_sched_process_exec",
        section: "tracepoint/sched/sched_process_exec",
        family: BpfProgramFamily::ExecTrace,
        attach: BpfAttachKind::Tracepoint,
        channel: RingbufChannel::Exec,
        enforcing: false,
        min_kernel_major: 5,
        min_kernel_minor: 8,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "tp_sched_process_exit",
        section: "tracepoint/sched/sched_process_exit",
        family: BpfProgramFamily::ForkExitTrace,
        attach: BpfAttachKind::Tracepoint,
        channel: RingbufChannel::Exec,
        enforcing: false,
        min_kernel_major: 5,
        min_kernel_minor: 8,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "tp_io_uring_submit_req",
        section: "tracepoint/io_uring/io_uring_submit_req",
        family: BpfProgramFamily::UringGuard,
        attach: BpfAttachKind::Tracepoint,
        channel: RingbufChannel::Ipc,
        enforcing: false,
        min_kernel_major: 5,
        min_kernel_minor: 10,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "fmod_ret_ptrace_fallback",
        section: "fmod_ret/security_ptrace_access_check",
        family: BpfProgramFamily::LsmTask,
        attach: BpfAttachKind::FmodRet,
        channel: RingbufChannel::Ipc,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "fmod_ret_file_open_fallback",
        section: "fmod_ret/security_file_open",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::FmodRet,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
        requires_bpf_lsm: false,
    },
    BpfHookSpec {
        name: "fmod_ret_inode_unlink_fallback",
        section: "fmod_ret/security_inode_unlink",
        family: BpfProgramFamily::LsmFile,
        attach: BpfAttachKind::FmodRet,
        channel: RingbufChannel::File,
        enforcing: true,
        min_kernel_major: 5,
        min_kernel_minor: 7,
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
        kind: BpfMapKind::TaskStorage,
        max_entries: 0,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "expectation_map",
        kind: BpfMapKind::LruHash,
        max_entries: EXPECTATION_MAP_MAX_ENTRIES,
        ringbuf_bytes: 0,
    },
    BpfMapSpec {
        name: "protected_paths",
        kind: BpfMapKind::Hash,
        max_entries: PROTECTED_PATHS_MAX_ENTRIES,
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
        max_entries: 1,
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
