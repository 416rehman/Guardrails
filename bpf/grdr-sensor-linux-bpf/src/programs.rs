// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::hooks_inventory::{BpfProgramFamily, find_map_index};
use crate::net_maps::{
    DNS_FAMILY_V4, DnsMapKey, HookConfigKey, NET_POLICY_FLAG_ALLOW, NET_POLICY_FLAG_PROXY_ONLY,
    NetScopePolicyKey, ProtectedPathKey,
};

pub const BPF_DUAL_LICENSE: &[u8] = b"Dual BSD/GPL\0";

pub const BPF_MOV64_IMM: u8 = 0xb7;
pub const BPF_MOV64_REG: u8 = 0xbf;
pub const BPF_LD_IMM64: u8 = 0x18;
pub const BPF_LDX_MEM_W: u8 = 0x61;
pub const BPF_LDX_MEM_H: u8 = 0x69;
pub const BPF_LDX_MEM_B: u8 = 0x71;
pub const BPF_LDX_MEM_DW: u8 = 0x79;
pub const BPF_STX_MEM_W: u8 = 0x63;
pub const BPF_STX_MEM_H: u8 = 0x6b;
pub const BPF_STX_MEM_B: u8 = 0x73;
pub const BPF_STX_MEM_DW: u8 = 0x7b;
pub const BPF_ALU64_IMM_ADD: u8 = 0x07;
pub const BPF_JMP_JA: u8 = 0x05;
pub const BPF_JMP_JEQ_K: u8 = 0x15;
pub const BPF_JMP_JSET_K: u8 = 0x45;
pub const BPF_JMP_JNE_K: u8 = 0x55;
pub const BPF_JMP_CALL: u8 = 0x85;
pub const BPF_JMP_EXIT: u8 = 0x95;

const _: () = assert!(core::mem::size_of::<DnsMapKey>() == 24);
const _: () = assert!(core::mem::size_of::<NetScopePolicyKey>() == 32);
const _: () = assert!(core::mem::size_of::<HookConfigKey>() == 4);
const _: () = assert!(core::mem::size_of::<ProtectedPathKey>() == 8);
const _: () = assert!(core::mem::offset_of!(crate::hooks::ExpectationRule, allow) == 24);

pub const BPF_PSEUDO_MAP_FD: u8 = 1;
pub const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_FUNC_GET_CURRENT_PID_TGID: i32 = 14;
pub const BPF_FUNC_GET_CURRENT_CGROUP_ID: i32 = 80;
pub const BPF_FUNC_RINGBUF_OUTPUT: i32 = 130;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BpfTargetArch {
    X86_64 = 0,
    Aarch64 = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfInsn {
    pub code: u8,
    pub dst_src: u8,
    pub off: i16,
    pub imm: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapRelocEntry {
    pub insn_index: usize,
    pub map_index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelProgramSpec {
    pub family: BpfProgramFamily,
    pub section: &'static str,
    pub symbol: &'static str,
    pub attach_func: &'static str,
    pub prog_type: u32,
    pub expected_attach_type: u32,
    pub primary_map_name: &'static str,
    pub default_allow_rc: i32,
}

pub const KERNEL_PROGRAMS: &[KernelProgramSpec] = &[
    KernelProgramSpec {
        family: BpfProgramFamily::ExecTrace,
        section: "tracepoint/sched/sched_process_exec",
        symbol: "grdr_exec_trace",
        attach_func: "sched_process_exec",
        prog_type: 5,
        expected_attach_type: 0,
        primary_map_name: "exec_events",
        default_allow_rc: 0,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::ForkExitTrace,
        section: "tracepoint/sched/sched_process_fork",
        symbol: "grdr_fork_exit_trace",
        attach_func: "sched_process_fork",
        prog_type: 5,
        expected_attach_type: 0,
        primary_map_name: "exec_events",
        default_allow_rc: 0,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::CgroupSock,
        section: "cgroup/connect4",
        symbol: "grdr_cgroup_sock",
        attach_func: "connect4",
        prog_type: 18,
        expected_attach_type: 10,
        primary_map_name: "net_scope_policy",
        default_allow_rc: 1,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::LsmFile,
        section: "lsm/file_open",
        symbol: "grdr_lsm_file",
        attach_func: "file_open",
        prog_type: 29,
        expected_attach_type: 27,
        primary_map_name: "protected_paths",
        default_allow_rc: 0,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::LsmExec,
        section: "lsm/bprm_check_security",
        symbol: "grdr_lsm_exec",
        attach_func: "bprm_check_security",
        prog_type: 29,
        expected_attach_type: 27,
        primary_map_name: "expectation_map",
        default_allow_rc: 0,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::LsmSocket,
        section: "lsm/socket_connect",
        symbol: "grdr_lsm_socket",
        attach_func: "socket_connect",
        prog_type: 29,
        expected_attach_type: 27,
        primary_map_name: "dns_map",
        default_allow_rc: 0,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::LsmTask,
        section: "lsm/task_kill",
        symbol: "grdr_lsm_task",
        attach_func: "task_kill",
        prog_type: 29,
        expected_attach_type: 27,
        primary_map_name: "self_protect",
        default_allow_rc: 0,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::UringGuard,
        section: "lsm/uring_cmd",
        symbol: "grdr_uring_guard",
        attach_func: "uring_cmd",
        prog_type: 29,
        expected_attach_type: 27,
        primary_map_name: "hook_config",
        default_allow_rc: 0,
    },
    KernelProgramSpec {
        family: BpfProgramFamily::IpcEdge,
        section: "lsm/unix_stream_connect",
        symbol: "grdr_ipc_edge",
        attach_func: "unix_stream_connect",
        prog_type: 29,
        expected_attach_type: 27,
        primary_map_name: "broker_sockets",
        default_allow_rc: 0,
    },
];

const _: () = assert!(core::mem::size_of::<BpfInsn>() == 8);
const _: () = assert!(KERNEL_PROGRAMS.len() == 9);

impl BpfTargetArch {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

impl BpfInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            dst_src: ((src & 0x0f) << 4) | (dst & 0x0f),
            off,
            imm,
        }
    }

    pub const fn dst(self) -> u8 {
        self.dst_src & 0x0f
    }

    pub const fn src(self) -> u8 {
        (self.dst_src >> 4) & 0x0f
    }

    pub const fn to_le_bytes(self) -> [u8; 8] {
        let off = self.off.to_le_bytes();
        let imm = self.imm.to_le_bytes();
        [
            self.code,
            self.dst_src,
            off[0],
            off[1],
            imm[0],
            imm[1],
            imm[2],
            imm[3],
        ]
    }
}

pub const fn noop_probe_insns(allow_rc: i32) -> [BpfInsn; 2] {
    [
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, allow_rc),
        BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0),
    ]
}

pub fn assemble_map_lookup_program(
    spec: &KernelProgramSpec,
    map_fd_placeholder: i32,
    out: &mut [BpfInsn],
) -> Option<(usize, MapRelocEntry)> {
    let map_index = find_map_index(spec.primary_map_name)?;
    let allow_rc = spec.default_allow_rc;

    match spec.family {
        BpfProgramFamily::ExecTrace | BpfProgramFamily::ForkExitTrace => {
            assemble_ringbuf_trace(map_fd_placeholder, allow_rc, map_index, out)
        }
        BpfProgramFamily::CgroupSock => {
            assemble_cgroup_sock(map_fd_placeholder, allow_rc, map_index, out)
        }
        BpfProgramFamily::LsmSocket => assemble_lsm_dns(map_fd_placeholder, map_index, out),
        BpfProgramFamily::UringGuard => {
            assemble_lsm_uring_config(map_fd_placeholder, map_index, out)
        }
        BpfProgramFamily::LsmExec => assemble_lsm_expectation(map_fd_placeholder, map_index, out),
        BpfProgramFamily::LsmFile | BpfProgramFamily::LsmTask => {
            assemble_lsm_key8(map_fd_placeholder, map_index, false, out)
        }
        BpfProgramFamily::IpcEdge => assemble_lsm_key8(map_fd_placeholder, map_index, true, out),
    }
}

fn copy_insn_seq(seq: &[BpfInsn], out: &mut [BpfInsn]) -> Option<usize> {
    if out.len() < seq.len() {
        return None;
    }
    let mut idx = 0usize;
    while idx < seq.len() {
        if let (Some(dst), Some(src)) = (out.get_mut(idx), seq.get(idx)) {
            *dst = *src;
        }
        idx = idx.saturating_add(1);
    }
    Some(seq.len())
}

fn assemble_ringbuf_trace(
    map_fd_placeholder: i32,
    allow_rc: i32,
    map_index: usize,
    out: &mut [BpfInsn],
) -> Option<(usize, MapRelocEntry)> {
    let seq = [
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_GET_CURRENT_PID_TGID),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 0, -8, 0),
        BpfInsn::new(BPF_LD_IMM64, 1, BPF_PSEUDO_MAP_FD, 0, map_fd_placeholder),
        BpfInsn::new(0, 0, 0, 0, 0),
        BpfInsn::new(BPF_MOV64_REG, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64_IMM_ADD, 2, 0, 0, -8),
        BpfInsn::new(BPF_MOV64_IMM, 3, 0, 0, 8),
        BpfInsn::new(BPF_MOV64_IMM, 4, 0, 0, 0),
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_RINGBUF_OUTPUT),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, allow_rc),
        BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0),
    ];
    let len = copy_insn_seq(&seq, out)?;
    Some((
        len,
        MapRelocEntry {
            insn_index: 2,
            map_index,
        },
    ))
}

fn assemble_cgroup_sock(
    map_fd_placeholder: i32,
    allow_rc: i32,
    map_index: usize,
    out: &mut [BpfInsn],
) -> Option<(usize, MapRelocEntry)> {
    let seq = [
        BpfInsn::new(BPF_MOV64_REG, 6, 1, 0, 0),
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_GET_CURRENT_CGROUP_ID),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 0, -32, 0),
        BpfInsn::new(BPF_MOV64_IMM, 1, 0, 0, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -24, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -16, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -8, 0),
        BpfInsn::new(BPF_MOV64_IMM, 1, 0, 0, i32::from(DNS_FAMILY_V4)),
        BpfInsn::new(BPF_STX_MEM_B, 10, 1, -24, 0),
        BpfInsn::new(BPF_LDX_MEM_W, 1, 6, 24, 0),
        BpfInsn::new(BPF_STX_MEM_H, 10, 1, -22, 0),
        BpfInsn::new(BPF_MOV64_IMM, 1, 0, 0, 0xffff),
        BpfInsn::new(BPF_STX_MEM_H, 10, 1, -6, 0),
        BpfInsn::new(BPF_LDX_MEM_W, 1, 6, 4, 0),
        BpfInsn::new(BPF_STX_MEM_W, 10, 1, -4, 0),
        BpfInsn::new(BPF_LD_IMM64, 1, BPF_PSEUDO_MAP_FD, 0, map_fd_placeholder),
        BpfInsn::new(0, 0, 0, 0, 0),
        BpfInsn::new(BPF_MOV64_REG, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64_IMM_ADD, 2, 0, 0, -32),
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP_JEQ_K, 0, 0, 6, 0),
        BpfInsn::new(BPF_LDX_MEM_B, 2, 0, 1, 0),
        BpfInsn::new(BPF_JMP_JNE_K, 2, 0, 4, 0),
        BpfInsn::new(BPF_LDX_MEM_B, 1, 0, 0, 0),
        BpfInsn::new(
            BPF_JMP_JSET_K,
            1,
            0,
            4,
            i32::from(NET_POLICY_FLAG_PROXY_ONLY),
        ),
        BpfInsn::new(BPF_JMP_JSET_K, 1, 0, 1, i32::from(NET_POLICY_FLAG_ALLOW)),
        BpfInsn::new(BPF_JMP_JA, 0, 0, 2, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, allow_rc),
        BpfInsn::new(BPF_JMP_JA, 0, 0, 1, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0),
    ];
    let len = copy_insn_seq(&seq, out)?;
    Some((
        len,
        MapRelocEntry {
            insn_index: 15,
            map_index,
        },
    ))
}

fn assemble_lsm_dns(
    map_fd_placeholder: i32,
    map_index: usize,
    out: &mut [BpfInsn],
) -> Option<(usize, MapRelocEntry)> {
    let seq = [
        BpfInsn::new(BPF_MOV64_IMM, 1, 0, 0, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -24, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -16, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -8, 0),
        BpfInsn::new(BPF_MOV64_IMM, 1, 0, 0, i32::from(DNS_FAMILY_V4)),
        BpfInsn::new(BPF_STX_MEM_B, 10, 1, -8, 0),
        BpfInsn::new(BPF_LD_IMM64, 1, BPF_PSEUDO_MAP_FD, 0, map_fd_placeholder),
        BpfInsn::new(0, 0, 0, 0, 0),
        BpfInsn::new(BPF_MOV64_REG, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64_IMM_ADD, 2, 0, 0, -24),
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP_JEQ_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX_MEM_W, 1, 0, 24, 0),
        BpfInsn::new(
            BPF_JMP_JSET_K,
            1,
            0,
            2,
            i32::from(NET_POLICY_FLAG_PROXY_ONLY),
        ),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP_JA, 0, 0, 1, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, -1),
        BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0),
    ];
    let len = copy_insn_seq(&seq, out)?;
    Some((
        len,
        MapRelocEntry {
            insn_index: 6,
            map_index,
        },
    ))
}

fn assemble_lsm_uring_config(
    map_fd_placeholder: i32,
    map_index: usize,
    out: &mut [BpfInsn],
) -> Option<(usize, MapRelocEntry)> {
    let seq = [
        BpfInsn::new(BPF_MOV64_IMM, 1, 0, 0, 0),
        BpfInsn::new(BPF_STX_MEM_W, 10, 1, -4, 0),
        BpfInsn::new(BPF_LD_IMM64, 1, BPF_PSEUDO_MAP_FD, 0, map_fd_placeholder),
        BpfInsn::new(0, 0, 0, 0, 0),
        BpfInsn::new(BPF_MOV64_REG, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64_IMM_ADD, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP_JEQ_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX_MEM_W, 1, 0, 0, 0),
        BpfInsn::new(BPF_JMP_JEQ_K, 1, 0, 2, 1),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP_JA, 0, 0, 1, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, -1),
        BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0),
    ];
    let len = copy_insn_seq(&seq, out)?;
    Some((
        len,
        MapRelocEntry {
            insn_index: 2,
            map_index,
        },
    ))
}

fn assemble_lsm_expectation(
    map_fd_placeholder: i32,
    map_index: usize,
    out: &mut [BpfInsn],
) -> Option<(usize, MapRelocEntry)> {
    let seq = [
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_GET_CURRENT_CGROUP_ID),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 0, -24, 0),
        BpfInsn::new(BPF_MOV64_IMM, 1, 0, 0, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -16, 0),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 1, -8, 0),
        BpfInsn::new(BPF_LD_IMM64, 1, BPF_PSEUDO_MAP_FD, 0, map_fd_placeholder),
        BpfInsn::new(0, 0, 0, 0, 0),
        BpfInsn::new(BPF_MOV64_REG, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64_IMM_ADD, 2, 0, 0, -24),
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP_JEQ_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX_MEM_B, 1, 0, 24, 0),
        BpfInsn::new(BPF_JMP_JEQ_K, 1, 0, 2, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP_JA, 0, 0, 1, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, -1),
        BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0),
    ];
    let len = copy_insn_seq(&seq, out)?;
    Some((
        len,
        MapRelocEntry {
            insn_index: 5,
            map_index,
        },
    ))
}

fn assemble_lsm_key8(
    map_fd_placeholder: i32,
    map_index: usize,
    allow_if_nonzero: bool,
    out: &mut [BpfInsn],
) -> Option<(usize, MapRelocEntry)> {
    let deny_jmp_op = if allow_if_nonzero {
        BPF_JMP_JEQ_K
    } else {
        BPF_JMP_JNE_K
    };
    let seq = [
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_GET_CURRENT_CGROUP_ID),
        BpfInsn::new(BPF_STX_MEM_DW, 10, 0, -8, 0),
        BpfInsn::new(BPF_LD_IMM64, 1, BPF_PSEUDO_MAP_FD, 0, map_fd_placeholder),
        BpfInsn::new(0, 0, 0, 0, 0),
        BpfInsn::new(BPF_MOV64_REG, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64_IMM_ADD, 2, 0, 0, -8),
        BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP_JEQ_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX_MEM_W, 1, 0, 0, 0),
        BpfInsn::new(deny_jmp_op, 1, 0, 2, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP_JA, 0, 0, 1, 0),
        BpfInsn::new(BPF_MOV64_IMM, 0, 0, 0, -1),
        BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0),
    ];
    let len = copy_insn_seq(&seq, out)?;
    Some((
        len,
        MapRelocEntry {
            insn_index: 2,
            map_index,
        },
    ))
}

pub const fn kernel_programs() -> &'static [KernelProgramSpec] {
    KERNEL_PROGRAMS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    enum RegVal {
        Scalar(u64),
        StackPtr(usize),
        MapValPtr,
        CtxPtr,
    }

    fn eval_bpf(
        insns: &[BpfInsn],
        ctx: &[u8; 32],
        cgroup_id: u64,
        map_val: Option<&[u8]>,
        out_key_len: usize,
    ) -> (i32, [u8; 32], usize) {
        let mut regs = [RegVal::Scalar(0); 11];
        regs[1] = RegVal::CtxPtr;
        regs[10] = RegVal::StackPtr(64);
        let mut stack = [0xaau8; 64];
        let mut captured_key = [0u8; 32];
        let mut captured_len = 0usize;
        let mut pc = 0usize;

        while let Some(insn) = insns.get(pc).copied() {
            let dst = usize::from(insn.dst());
            let src = usize::from(insn.src());
            match insn.code {
                BPF_MOV64_REG => {
                    regs[dst] = regs[src];
                    pc = pc.saturating_add(1);
                }
                BPF_MOV64_IMM => {
                    regs[dst] = RegVal::Scalar(i64::from(insn.imm) as u64);
                    pc = pc.saturating_add(1);
                }
                BPF_LD_IMM64 => {
                    regs[dst] = RegVal::Scalar(0);
                    pc = pc.saturating_add(2);
                }
                BPF_ALU64_IMM_ADD => {
                    if let RegVal::StackPtr(sp) = regs[dst] {
                        let imm_off = isize::try_from(insn.imm).unwrap();
                        let next = sp.checked_add_signed(imm_off).unwrap();
                        regs[dst] = RegVal::StackPtr(next);
                    }
                    pc = pc.saturating_add(1);
                }
                BPF_STX_MEM_B | BPF_STX_MEM_H | BPF_STX_MEM_W | BPF_STX_MEM_DW => {
                    let RegVal::StackPtr(sp) = regs[dst] else {
                        panic!("expected stack pointer");
                    };
                    let RegVal::Scalar(val) = regs[src] else {
                        panic!("expected scalar");
                    };
                    let off = sp.checked_add_signed(isize::from(insn.off)).unwrap();
                    let bytes = val.to_le_bytes();
                    let w = match insn.code {
                        BPF_STX_MEM_B => 1,
                        BPF_STX_MEM_H => 2,
                        BPF_STX_MEM_W => 4,
                        _ => 8,
                    };
                    let end = off.saturating_add(w);
                    stack[off..end].copy_from_slice(&bytes[..w]);
                    pc = pc.saturating_add(1);
                }
                BPF_LDX_MEM_B | BPF_LDX_MEM_H | BPF_LDX_MEM_W => {
                    let w = match insn.code {
                        BPF_LDX_MEM_B => 1,
                        BPF_LDX_MEM_H => 2,
                        _ => 4,
                    };
                    let off = usize::try_from(insn.off).unwrap();
                    let end = off.saturating_add(w);
                    let slice = match regs[src] {
                        RegVal::CtxPtr => &ctx[off..end],
                        RegVal::MapValPtr => &map_val.unwrap()[off..end],
                        _ => panic!("unexpected load src"),
                    };
                    let mut tmp = [0u8; 8];
                    tmp[..w].copy_from_slice(slice);
                    regs[dst] = RegVal::Scalar(u64::from_le_bytes(tmp));
                    pc = pc.saturating_add(1);
                }
                BPF_JMP_CALL => {
                    match insn.imm {
                        BPF_FUNC_GET_CURRENT_CGROUP_ID => regs[0] = RegVal::Scalar(cgroup_id),
                        BPF_FUNC_GET_CURRENT_PID_TGID => regs[0] = RegVal::Scalar(99),
                        BPF_FUNC_MAP_LOOKUP_ELEM => {
                            if let RegVal::StackPtr(kp) = regs[2] {
                                captured_len = out_key_len.min(32);
                                let end = kp.saturating_add(captured_len);
                                captured_key[..captured_len].copy_from_slice(&stack[kp..end]);
                            }
                            regs[0] = if map_val.is_some() {
                                RegVal::MapValPtr
                            } else {
                                RegVal::Scalar(0)
                            };
                        }
                        _ => {}
                    }
                    pc = pc.saturating_add(1);
                }
                BPF_JMP_JA => {
                    pc = pc
                        .saturating_add(1)
                        .checked_add_signed(isize::from(insn.off))
                        .unwrap();
                }
                BPF_JMP_JEQ_K | BPF_JMP_JNE_K | BPF_JMP_JSET_K => {
                    let v = match regs[dst] {
                        RegVal::Scalar(n) => n,
                        RegVal::MapValPtr => 1,
                        _ => 1,
                    };
                    let k = i64::from(insn.imm) as u64;
                    let taken = match insn.code {
                        BPF_JMP_JEQ_K => v == k,
                        BPF_JMP_JNE_K => v != k,
                        _ => (v & k) != 0,
                    };
                    pc = if taken {
                        pc.saturating_add(1)
                            .checked_add_signed(isize::from(insn.off))
                            .unwrap()
                    } else {
                        pc.saturating_add(1)
                    };
                }
                BPF_JMP_EXIT => {
                    let RegVal::Scalar(rc) = regs[0] else {
                        panic!("non-scalar return");
                    };
                    return (rc as i32, captured_key, captured_len);
                }
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
        panic!("missing exit")
    }

    #[test]
    fn assembled_programs_return_exact_abi_codes_and_typed_key_layouts() {
        let mut insns = [BpfInsn::new(0, 0, 0, 0, 0); 32];
        let cgroup_spec = KERNEL_PROGRAMS
            .iter()
            .find(|p| matches!(p.family, BpfProgramFamily::CgroupSock))
            .unwrap();
        let (cnt, reloc) = assemble_map_lookup_program(cgroup_spec, 0, &mut insns).unwrap();
        assert_eq!(reloc.insn_index, 15);
        let mut ctx = [0u8; 32];
        ctx[4..8].copy_from_slice(&[10, 0, 0, 2]);
        ctx[24..28].copy_from_slice(&0x3500u32.to_le_bytes());

        let (miss_rc, key_bytes, key_len) = eval_bpf(&insns[..cnt], &ctx, 777, None, 32);
        assert_eq!(miss_rc, 1);
        assert_eq!(key_len, 32);
        assert_eq!(&key_bytes[0..8], &777u64.to_le_bytes());
        assert_eq!(key_bytes[8], DNS_FAMILY_V4);
        assert_eq!(&key_bytes[10..12], &0x3500u16.to_le_bytes());
        assert_eq!(&key_bytes[26..32], &[0xff, 0xff, 10, 0, 0, 2]);

        let mut proxy_raw = [0u8; 16];
        proxy_raw[0] = NET_POLICY_FLAG_PROXY_ONLY | NET_POLICY_FLAG_ALLOW;
        assert_eq!(
            eval_bpf(&insns[..cnt], &ctx, 777, Some(&proxy_raw), 32).0,
            0
        );

        let mut audit_raw = [0u8; 16];
        audit_raw[0] = NET_POLICY_FLAG_PROXY_ONLY;
        audit_raw[1] = 1;
        assert_eq!(
            eval_bpf(&insns[..cnt], &ctx, 777, Some(&audit_raw), 32).0,
            1
        );

        let dns_spec = KERNEL_PROGRAMS
            .iter()
            .find(|p| matches!(p.family, BpfProgramFamily::LsmSocket))
            .unwrap();
        let (dcnt, _) = assemble_map_lookup_program(dns_spec, 0, &mut insns).unwrap();
        let mut dns_allow_raw = [0u8; 32];
        dns_allow_raw[0..8].copy_from_slice(&0xdead_beef_cafe_0001u64.to_le_bytes());
        let (d_rc, d_key, d_len) = eval_bpf(&insns[..dcnt], &ctx, 777, Some(&dns_allow_raw), 24);
        assert_eq!(d_rc, 0);
        assert_eq!(d_len, 24);
        assert_eq!(d_key[16], DNS_FAMILY_V4);

        dns_allow_raw[24..28].copy_from_slice(&u32::from(NET_POLICY_FLAG_PROXY_ONLY).to_le_bytes());
        assert_eq!(
            eval_bpf(&insns[..dcnt], &ctx, 777, Some(&dns_allow_raw), 24).0,
            -1
        );

        let uring_spec = KERNEL_PROGRAMS
            .iter()
            .find(|p| matches!(p.family, BpfProgramFamily::UringGuard))
            .unwrap();
        let (ucnt, _) = assemble_map_lookup_program(uring_spec, 0, &mut insns).unwrap();
        let mut cfg_raw = [0u8; 16];
        cfg_raw[0..4].copy_from_slice(&1u32.to_le_bytes());
        let (u_rc, u_key, u_len) = eval_bpf(&insns[..ucnt], &ctx, 777, Some(&cfg_raw), 4);
        assert_eq!(u_rc, -1);
        assert_eq!(u_len, 4);
        assert_eq!(&u_key[..4], &[0, 0, 0, 0]);
        cfg_raw[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(eval_bpf(&insns[..ucnt], &ctx, 777, Some(&cfg_raw), 4).0, 0);

        let exec_spec = KERNEL_PROGRAMS
            .iter()
            .find(|p| matches!(p.family, BpfProgramFamily::LsmExec))
            .unwrap();
        let (ecnt, _) = assemble_map_lookup_program(exec_spec, 0, &mut insns).unwrap();
        let mut exp_raw = [0u8; 32];
        assert_eq!(
            eval_bpf(&insns[..ecnt], &ctx, 777, Some(&exp_raw), 24).0,
            -1
        );
        exp_raw[24] = 1;
        assert_eq!(eval_bpf(&insns[..ecnt], &ctx, 777, Some(&exp_raw), 24).0, 0);
    }
}
