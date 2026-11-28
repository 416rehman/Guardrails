// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(dead_code)]
#![deny(clippy::arithmetic_side_effects)]

use core::mem::offset_of;

pub const BPF_MAP_CREATE: i64 = 0;
pub const BPF_MAP_LOOKUP_ELEM: i64 = 1;
pub const BPF_MAP_UPDATE_ELEM: i64 = 2;
pub const BPF_MAP_DELETE_ELEM: i64 = 3;
pub const BPF_PROG_LOAD: i64 = 5;
pub const BPF_OBJ_PIN: i64 = 6;
pub const BPF_OBJ_GET: i64 = 7;
pub const BPF_PROG_ATTACH: i64 = 8;
pub const BPF_PROG_DETACH: i64 = 9;
pub const BPF_PROG_GET_NEXT_ID: i64 = 11;
pub const BPF_OBJ_GET_INFO_BY_FD: i64 = 15;
pub const BPF_LINK_CREATE: i64 = 28;
pub const BPF_LINK_UPDATE: i64 = 29;
pub const BPF_TOKEN_CREATE: i64 = 36;

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;
pub const BPF_MAP_TYPE_TASK_STORAGE: u32 = 29;

pub const BPF_PROG_TYPE_KPROBE: u32 = 2;
pub const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;
pub const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
pub const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
pub const BPF_PROG_TYPE_TRACING: u32 = 26;
pub const BPF_PROG_TYPE_LSM: u32 = 29;

pub const BPF_CGROUP_INET_EGRESS: u32 = 1;
pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
pub const BPF_CGROUP_INET6_CONNECT: u32 = 11;
pub const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
pub const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
pub const BPF_MODIFY_RETURN: u32 = 25;
pub const BPF_LSM_MAC: u32 = 27;
pub const BPF_F_REPLACE: u32 = 1 << 2;
pub const BPF_FS_MAGIC: i64 = 0xCAFE_4A11;

pub const DNS_FAMILY_V4: u8 = 4;
pub const DNS_FAMILY_V6: u8 = 6;
pub const DNS_MAP_MAX_ENTRIES: usize = 16_384;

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
pub struct BpfMapCreateAttr {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub inner_map_fd: u32,
    pub numa_node: u32,
    pub map_name: [u8; 16],
    pub map_ifindex: u32,
    pub btf_fd: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub map_extra: u64,
    pub value_type_btf_obj_fd: i32,
    pub map_token_fd: i32,
    pub tail_pad: [u8; 80],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfMapElemAttr {
    pub map_fd: u32,
    pub _pad: u32,
    pub key: u64,
    pub value_or_next: u64,
    pub flags: u64,
    pub tail_pad: [u8; 128],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfObjAttr {
    pub pathname: u64,
    pub bpf_fd: u32,
    pub file_flags: u32,
    pub path_fd: i32,
    pub tail_pad: [u8; 140],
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
pub struct BpfProgAttachAttr {
    pub target_fd: u32,
    pub attach_bpf_fd: u32,
    pub attach_type: u32,
    pub attach_flags: u32,
    pub replace_bpf_fd: u32,
    pub tail_pad: [u8; 140],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfLinkCreateAttr {
    pub prog_fd: u32,
    pub target_fd: u32,
    pub attach_type: u32,
    pub flags: u32,
    pub target_btf_id: u32,
    pub tail_pad: [u8; 140],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfLinkUpdateAttr {
    pub link_fd: u32,
    pub new_prog_fd: u32,
    pub flags: u32,
    pub old_prog_fd: u32,
    pub tail_pad: [u8; 144],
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
pub struct BpfObjInfoAttr {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
    pub tail_pad: [u8; 144],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfMapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BpfTokenCreateAttr {
    pub flags: u32,
    pub bpffs_fd: u32,
    pub tail_pad: [u8; 152],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DnsMapKey {
    pub ip: [u8; 16],
    pub family: u8,
    pub _pad: [u8; 7],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DnsMapValue {
    pub domain_hash: u64,
    pub cgroup_id: u64,
    pub expires_ns: u64,
    pub flags: u32,
    pub _pad: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct NetScopePolicyKey {
    pub cgroup_id: u64,
    pub family: u8,
    pub proto: u8,
    pub port_be: u16,
    pub _pad: u32,
    pub ip: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct NetScopePolicyValue {
    pub verdict_flags: u8,
    pub audit_only: u8,
    pub _pad: [u8; 2],
    pub reserved: u32,
    pub expires_ns: u64,
}

const _: () = assert!(core::mem::size_of::<BpfRawInsn>() == 8);
const _: () = assert!(core::mem::size_of::<BpfMapCreateAttr>() == 160);
const _: () = assert!(core::mem::size_of::<BpfMapElemAttr>() == 160);
const _: () = assert!(core::mem::size_of::<BpfObjAttr>() == 160);
const _: () = assert!(core::mem::size_of::<BpfObjInfoAttr>() == 160);
const _: () = assert!(core::mem::size_of::<BpfMapInfo>() == 40);
const _: () = assert!(offset_of!(BpfMapInfo, key_size) == 8);
const _: () = assert!(offset_of!(BpfMapInfo, value_size) == 12);
const _: () = assert!(core::mem::size_of::<BpfProgLoadAttr>() == 168);
const _: () = assert!(core::mem::size_of::<BpfLinkCreateAttr>() == 160);
const _: () = assert!(core::mem::size_of::<BpfLinkUpdateAttr>() == 160);
const _: () = assert!(offset_of!(BpfProgLoadAttr, expected_attach_type) == 68);
const _: () = assert!(offset_of!(BpfProgLoadAttr, attach_btf_id) == 108);
const _: () = assert!(core::mem::size_of::<DnsMapKey>() == 24);
const _: () = assert!(core::mem::size_of::<DnsMapValue>() == 32);
const _: () = assert!(core::mem::size_of::<NetScopePolicyKey>() == 32);
const _: () = assert!(core::mem::size_of::<NetScopePolicyValue>() == 16);

impl BpfRawInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            dst_src: ((src & 0x0f) << 4) | (dst & 0x0f),
            off,
            imm,
        }
    }

    pub const fn noop_exit(ret_val: i32) -> [Self; 2] {
        [
            Self::new(0xb7, 0, 0, 0, ret_val),
            Self::new(0x95, 0, 0, 0, 0),
        ]
    }
}

pub fn encode_bpf_name(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (dst, &byte) in out.iter_mut().take(15).zip(name.as_bytes().iter()) {
        *dst = byte;
    }
    out
}

impl DnsMapKey {
    #[must_use]
    pub fn to_abi_bytes(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..16].copy_from_slice(&self.ip);
        out[16] = self.family;
        out[17..24].copy_from_slice(&self._pad);
        out
    }
}

impl DnsMapValue {
    #[must_use]
    pub fn to_abi_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.domain_hash.to_ne_bytes());
        out[8..16].copy_from_slice(&self.cgroup_id.to_ne_bytes());
        out[16..24].copy_from_slice(&self.expires_ns.to_ne_bytes());
        out[24..28].copy_from_slice(&self.flags.to_ne_bytes());
        out[28..32].copy_from_slice(&self._pad.to_ne_bytes());
        out
    }
}

impl NetScopePolicyKey {
    #[must_use]
    pub fn to_abi_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.cgroup_id.to_ne_bytes());
        out[8] = self.family;
        out[9] = self.proto;
        out[10..12].copy_from_slice(&self.port_be.to_ne_bytes());
        out[12..16].copy_from_slice(&self._pad.to_ne_bytes());
        out[16..32].copy_from_slice(&self.ip);
        out
    }
}

impl NetScopePolicyValue {
    #[must_use]
    pub fn to_abi_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = self.verdict_flags;
        out[1] = self.audit_only;
        out[2..4].copy_from_slice(&self._pad);
        out[4..8].copy_from_slice(&self.reserved.to_ne_bytes());
        out[8..16].copy_from_slice(&self.expires_ns.to_ne_bytes());
        out
    }
}

pub fn fnv1a_64_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}
