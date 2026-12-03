// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! The few raw `bpf(2)` structures the capability probe needs: it issues trial loads with a
//! two-instruction program and must not depend on a loader. Everything else goes through `aya`.

use core::mem::offset_of;

pub const BPF_PROG_LOAD: i64 = 5;
pub const BPF_PROG_GET_NEXT_ID: i64 = 11;
#[cfg(target_os = "linux")]
pub(crate) const BPF_RAW_TRACEPOINT_OPEN: i64 = 17;
pub const BPF_TOKEN_CREATE: i64 = 36;

pub const BPF_PROG_TYPE_KPROBE: u32 = 2;
pub const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
pub const BPF_PROG_TYPE_TRACING: u32 = 26;
pub const BPF_PROG_TYPE_LSM: u32 = 29;

pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
pub const BPF_MODIFY_RETURN: u32 = 25;
pub const BPF_LSM_MAC: u32 = 27;
pub const BPF_FS_MAGIC: i64 = 0xCAFE_4A11;

const BPF_MOV64_IMM: u8 = 0xb7;
#[cfg(target_os = "linux")]
const BPF_LOAD_MEM_DW: u8 = 0x79;
const BPF_EXIT: u8 = 0x95;

#[cfg(target_os = "linux")]
#[repr(C)]
pub(crate) struct BpfRawTracepointAttr {
    pub name: u64,
    pub prog_fd: u32,
    pub pad: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfRawInsn {
    pub code: u8,
    pub dst_src: u8,
    pub off: i16,
    pub imm: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfProgLoadAttr {
    pub prog_type: u32,
    pub insn_cnt: u32,
    pub insns: u64,
    pub license: u64,
    pub log_level: u32,
    pub log_size: u32,
    pub log_buf: u64,
    pub kern_version: u32,
    pub prog_flags: u32,
    pub prog_name: [u8; 16],
    pub prog_ifindex: u32,
    pub expected_attach_type: u32,
    pub prog_btf_fd: u32,
    pub func_info_rec_size: u32,
    pub func_info: u64,
    pub func_info_cnt: u32,
    pub line_info_rec_size: u32,
    pub line_info: u64,
    pub line_info_cnt: u32,
    pub attach_btf_id: u32,
    pub attach_prog_fd: u32,
    pub core_relo_cnt: u32,
    pub fd_array: u64,
    pub core_relos: u64,
    pub core_relo_rec_size: u32,
    pub log_true_size: u32,
    pub prog_token_fd: i32,
    pub _pad: u32,
    pub tail_pad: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfGetIdAttr {
    pub start_id: u32,
    pub next_id: u32,
    pub open_flags: u32,
    pub tail_pad: [u8; 148],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfTokenCreateAttr {
    pub flags: u32,
    pub bpffs_fd: u32,
    pub tail_pad: [u8; 152],
}

const _: () = assert!(core::mem::size_of::<BpfRawInsn>() == 8);
const _: () = assert!(core::mem::size_of::<BpfProgLoadAttr>() == 168);
const _: () = assert!(core::mem::size_of::<BpfGetIdAttr>() == 160);
const _: () = assert!(core::mem::size_of::<BpfTokenCreateAttr>() == 160);
const _: () = assert!(offset_of!(BpfProgLoadAttr, expected_attach_type) == 68);
const _: () = assert!(offset_of!(BpfProgLoadAttr, attach_btf_id) == 108);

impl BpfRawInsn {
    const fn new(code: u8, imm: i32) -> Self {
        Self {
            code,
            dst_src: 0,
            off: 0,
            imm,
        }
    }

    pub const fn noop_exit(ret_val: i32) -> [Self; 2] {
        [Self::new(BPF_MOV64_IMM, ret_val), Self::new(BPF_EXIT, 0)]
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn bprm_verdict_passthrough() -> [Self; 2] {
        // The bprm pointer occupies the first slot and the previous verdict occupies the second.
        [
            Self {
                code: BPF_LOAD_MEM_DW,
                dst_src: 0x10,
                off: 8,
                imm: 0,
            },
            Self::new(BPF_EXIT, 0),
        ]
    }
}
