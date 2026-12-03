// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::wire::RingEventKind;

pub const DNS_FAMILY_V4: u8 = 4;
pub const DNS_FAMILY_V6: u8 = 6;
pub const NET_POLICY_FLAG_ALLOW: u8 = 1 << 0;
pub const NET_POLICY_FLAG_PROXY_ONLY: u8 = 1 << 1;
pub const PROTECTED_INODE_FLAG_WRITE_PROTECT: u32 = 1 << 0;
pub const PROTECTED_INODE_FLAG_WATCH_READ: u32 = 1 << 1;
pub const OPEN_ACCESS_MODE_MASK: u32 = 0o3;
pub const OPEN_FLAG_RDONLY: u32 = 0o0;
pub const OPEN_FLAG_WRONLY: u32 = 0o1;
pub const OPEN_FLAG_RDWR: u32 = 0o2;
pub const LAYOUT_FIELD_COUNT: usize = 37;
pub const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
pub const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
pub enum EnforcementMode {
    Observe = 0,
    Enforce = 1,
    DegradedTracepoint = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LineageState {
    Unmanaged = 0,
    TrackedAgent = 1,
    TrackedChild = 2,
    ContainedSandbox = 3,
    EscapedSuspect = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IsolationScope {
    Host = 0,
    Container = 1,
    UserNamespace = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct TaskNsIds {
    pub mnt_ns_inum: u32,
    pub pid_ns_inum: u32,
    pub net_ns_inum: u32,
    pub user_ns_inum: u32,
}

/// A kernel struct member the programs read through `bpf_probe_read_kernel`. The loader resolves
/// each offset from the running kernel BTF, so one object serves every kernel build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LayoutField {
    TaskTgid = 0,
    TaskRealParent = 1,
    FileInode = 2,
    FileMode = 3,
    FilePath = 4,
    InodeIno = 5,
    InodeSb = 6,
    SuperBlockDev = 7,
    DentryInode = 8,
    DentryName = 9,
    BinprmFile = 10,
    BinprmFilename = 11,
    UnixSockPath = 12,
    PathDentry = 13,
    QstrName = 14,
    CredUid = 15,
    TaskMm = 16,
    TaskNsproxy = 17,
    TaskCred = 18,
    MmArgStart = 19,
    MmArgEnd = 20,
    NsproxyMntNs = 21,
    NsproxyNetNs = 22,
    NsproxyPidNsForChildren = 23,
    MntNamespaceNs = 24,
    NetNs = 25,
    PidNamespaceNs = 26,
    UserNamespaceNs = 27,
    NsCommonInum = 28,
    CredUserNs = 29,
    TaskSignal = 30,
    SignalLive = 31,
    SocketType = 32,
    TaskCgroups = 33,
    CssSetDflCgrp = 34,
    CgroupKn = 35,
    KernfsNodeId = 36,
}

/// The struct and member names of each [`LayoutField`], in index order.
pub const LAYOUT_FIELD_SOURCES: [(&str, &str); LAYOUT_FIELD_COUNT] = [
    ("task_struct", "tgid"),
    ("task_struct", "real_parent"),
    ("file", "f_inode"),
    ("file", "f_mode"),
    ("file", "f_path"),
    ("inode", "i_ino"),
    ("inode", "i_sb"),
    ("super_block", "s_dev"),
    ("dentry", "d_inode"),
    ("dentry", "d_name"),
    ("linux_binprm", "file"),
    ("linux_binprm", "filename"),
    ("unix_sock", "path"),
    ("path", "dentry"),
    ("qstr", "name"),
    ("cred", "uid"),
    ("task_struct", "mm"),
    ("task_struct", "nsproxy"),
    ("task_struct", "cred"),
    ("mm_struct", "arg_start"),
    ("mm_struct", "arg_end"),
    ("nsproxy", "mnt_ns"),
    ("nsproxy", "net_ns"),
    ("nsproxy", "pid_ns_for_children"),
    ("mnt_namespace", "ns"),
    ("net", "ns"),
    ("pid_namespace", "ns"),
    ("user_namespace", "ns"),
    ("ns_common", "inum"),
    ("cred", "user_ns"),
    ("task_struct", "signal"),
    ("signal_struct", "live"),
    ("socket", "type"),
    ("task_struct", "cgroups"),
    ("css_set", "dfl_cgrp"),
    ("cgroup", "kn"),
    ("kernfs_node", "id"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct KernelLayout {
    pub ready: u32,
    pub offsets: [u32; LAYOUT_FIELD_COUNT],
}

/// `state` and `isolation` stay integers because the map holds any bit pattern; read them through
/// [`LineageState::from_u8`] and [`IsolationScope::from_u8`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct LineageSlot {
    pub tgid: u32,
    pub ppid: u32,
    pub root_agent_tgid: u32,
    pub generation: u16,
    pub state: u8,
    pub isolation: u8,
    pub verdict_cap: u8,
    pub _pad: [u8; 7],
    pub session_hash: u64,
    pub cgroup_id: u64,
    pub mnt_ns_inum: u32,
    pub pid_ns_inum: u32,
    pub net_ns_inum: u32,
    pub user_ns_inum: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ExpectationMapKey {
    pub session_hash: u64,
    pub target_hash: u64,
    pub kind: u16,
    pub _pad: [u8; 6],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ExpectationMapValue {
    pub allow: u8,
    pub _pad: [u8; 7],
    pub expires_ns: u64,
}

/// `dev` is the kernel `dev_t` encoding, `(major << 20) | minor`, not glibc `st_dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ProtectedInodeKey {
    pub dev: u64,
    pub ino: u64,
}

pub type BrokerSocketMapKey = ProtectedInodeKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DnsMapKey {
    pub cgroup_id: u64,
    pub ip: [u8; 16],
    pub family: u8,
    pub _pad: [u8; 7],
}

/// A domain a session may reach, by the FNV-1a hash of its lower-case name without a trailing dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DomainPolicyKey {
    pub cgroup_id: u64,
    pub domain_hash: u64,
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

/// `mode` stays an integer for the same reason as [`LineageSlot::state`]; read it through
/// [`EnforcementMode::from_u32`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct HookConfigMapValue {
    pub mode: u32,
    pub protected_tgid: u32,
    pub hold_timeout_ms: u32,
    pub _pad: u32,
}

const _: () = assert!(core::mem::size_of::<KernelLayout>() == 152);
const _: () = assert!(core::mem::size_of::<LineageSlot>() == 56);
const _: () = assert!(core::mem::size_of::<ExpectationMapKey>() == 24);
const _: () = assert!(core::mem::size_of::<ExpectationMapValue>() == 16);
const _: () = assert!(core::mem::size_of::<ProtectedInodeKey>() == 16);
const _: () = assert!(core::mem::size_of::<DnsMapKey>() == 32);
const _: () = assert!(core::mem::size_of::<DnsMapValue>() == 32);
const _: () = assert!(core::mem::size_of::<DomainPolicyKey>() == 16);
const _: () = assert!(core::mem::size_of::<NetScopePolicyKey>() == 32);
const _: () = assert!(core::mem::size_of::<NetScopePolicyValue>() == 16);
const _: () = assert!(core::mem::size_of::<HookConfigMapValue>() == 16);
const _: () = assert!(core::mem::offset_of!(DnsMapValue, flags) == 24);
const _: () = assert!(core::mem::offset_of!(NetScopePolicyValue, verdict_flags) == 0);
const _: () = assert!(core::mem::offset_of!(NetScopePolicyValue, audit_only) == 1);
const _: () = assert!(core::mem::offset_of!(HookConfigMapValue, mode) == 0);
const _: () = assert!(LayoutField::KernfsNodeId as usize + 1 == LAYOUT_FIELD_COUNT);

impl BpfProgramFamily {
    pub const ALL: [Self; 9] = [
        Self::ExecTrace,
        Self::ForkExitTrace,
        Self::CgroupSock,
        Self::LsmFile,
        Self::LsmExec,
        Self::LsmSocket,
        Self::LsmTask,
        Self::UringGuard,
        Self::IpcEdge,
    ];
}

impl EnforcementMode {
    pub const fn from_u32(raw: u32) -> Self {
        match raw {
            1 => Self::Enforce,
            2 => Self::DegradedTracepoint,
            _ => Self::Observe,
        }
    }
}

impl LineageState {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unmanaged),
            1 => Some(Self::TrackedAgent),
            2 => Some(Self::TrackedChild),
            3 => Some(Self::ContainedSandbox),
            4 => Some(Self::EscapedSuspect),
            _ => None,
        }
    }
}

impl IsolationScope {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Host),
            1 => Some(Self::Container),
            2 => Some(Self::UserNamespace),
            _ => None,
        }
    }
}

impl TaskNsIds {
    pub const fn new(
        mnt_ns_inum: u32,
        pid_ns_inum: u32,
        net_ns_inum: u32,
        user_ns_inum: u32,
    ) -> Self {
        Self {
            mnt_ns_inum,
            pid_ns_inum,
            net_ns_inum,
            user_ns_inum,
        }
    }
}

impl KernelLayout {
    pub const fn unresolved() -> Self {
        Self {
            ready: 0,
            offsets: [0; LAYOUT_FIELD_COUNT],
        }
    }

    pub const fn from_offsets(offsets: [u32; LAYOUT_FIELD_COUNT]) -> Self {
        Self { ready: 1, offsets }
    }

    pub const fn is_ready(&self) -> bool {
        self.ready == 1
    }

    pub fn offset(&self, field: LayoutField) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        self.offsets.get(field as usize).copied()
    }
}

impl DnsMapKey {
    pub const fn from_v4(cgroup_id: u64, addr: [u8; 4]) -> Self {
        let [a, b, c, d] = addr;
        Self {
            cgroup_id,
            ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d],
            family: DNS_FAMILY_V4,
            _pad: [0; 7],
        }
    }

    pub const fn from_v6(cgroup_id: u64, addr: [u8; 16]) -> Self {
        let (family, ip) = canonicalize_v6_ip(addr);
        Self {
            cgroup_id,
            ip,
            family,
            _pad: [0; 7],
        }
    }
}

impl NetScopePolicyKey {
    pub const fn new(cgroup_id: u64, family: u8, proto: u8, port_be: u16, ip: [u8; 16]) -> Self {
        let (family, ip) = if family == DNS_FAMILY_V6 {
            canonicalize_v6_ip(ip)
        } else {
            (family, ip)
        };
        Self {
            cgroup_id,
            family,
            proto,
            port_be,
            _pad: 0,
            ip,
        }
    }
}

impl ExpectationMapKey {
    pub const fn new(session_hash: u64, kind: RingEventKind, target_hash: u64) -> Self {
        Self {
            session_hash,
            target_hash,
            kind: kind as u16,
            _pad: [0; 6],
        }
    }
}

pub const fn is_ipv4_mapped_v6(ip: [u8; 16]) -> bool {
    matches!(ip, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, _, _, _, _])
}

/// Canonicalizes an IPv6 address into `(family, ip)` so dual-stack IPv4-mapped addresses
/// (`::ffff:a.b.c.d`) hit the same `DNS_FAMILY_V4` rules as IPv4 sockets.
pub const fn canonicalize_v6_ip(ip: [u8; 16]) -> (u8, [u8; 16]) {
    if is_ipv4_mapped_v6(ip) {
        (DNS_FAMILY_V4, ip)
    } else {
        (DNS_FAMILY_V6, ip)
    }
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

pub fn inode_expectation_hash(dev: u64, ino: u64) -> u64 {
    let [d0, d1, d2, d3, d4, d5, d6, d7] = dev.to_le_bytes();
    let [i0, i1, i2, i3, i4, i5, i6, i7] = ino.to_le_bytes();
    fnv1a_64(&[
        d0, d1, d2, d3, d4, d5, d6, d7, i0, i1, i2, i3, i4, i5, i6, i7,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discriminants_are_pinned_to_the_values_stored_in_maps() {
        let states = [
            (LineageState::Unmanaged, 0),
            (LineageState::TrackedAgent, 1),
            (LineageState::TrackedChild, 2),
            (LineageState::ContainedSandbox, 3),
            (LineageState::EscapedSuspect, 4),
        ];
        for (state, raw) in states {
            assert_eq!(state as u8, raw);
            assert_eq!(LineageState::from_u8(raw), Some(state));
        }
        assert_eq!(LineageState::from_u8(5), None);
        let scopes = [
            (IsolationScope::Host, 0),
            (IsolationScope::Container, 1),
            (IsolationScope::UserNamespace, 2),
        ];
        for (scope, raw) in scopes {
            assert_eq!(scope as u8, raw);
            assert_eq!(IsolationScope::from_u8(raw), Some(scope));
        }
        assert_eq!(IsolationScope::from_u8(3), None);
        for (index, family) in BpfProgramFamily::ALL.iter().enumerate() {
            assert_eq!(*family as usize, index);
        }
        assert_eq!(EnforcementMode::DegradedTracepoint as u8, 2);
    }

    #[test]
    fn layout_offsets_stay_hidden_until_the_loader_marks_it_ready() {
        let mut layout = KernelLayout::unresolved();
        layout.offsets[LayoutField::FileInode as usize] = 32;
        assert_eq!(layout.offset(LayoutField::FileInode), None);
        layout.ready = 1;
        assert_eq!(layout.offset(LayoutField::FileInode), Some(32));
        assert_eq!(
            LAYOUT_FIELD_SOURCES[LayoutField::DentryName as usize].1,
            "d_name"
        );
        assert_eq!(
            LAYOUT_FIELD_SOURCES[LayoutField::NsCommonInum as usize],
            ("ns_common", "inum")
        );
    }

    #[test]
    fn expectation_key_has_zeroed_padding_for_map_hashing() {
        let key = ExpectationMapKey::new(1, RingEventKind::FileOpen, 3);
        assert_eq!(key._pad, [0; 6]);
    }

    #[test]
    fn dns_v4_key_uses_the_mapped_address_form() {
        let key = DnsMapKey::from_v4(5, [10, 0, 0, 7]);
        assert_eq!(key.ip[10..], [0xff, 0xff, 10, 0, 0, 7]);
        assert_eq!(key.family, DNS_FAMILY_V4);
        let mapped = DnsMapKey::from_v6(5, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 7]);
        assert_eq!(mapped, key);
        let v6 = DnsMapKey::from_v6(
            5,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        assert_eq!(v6.family, DNS_FAMILY_V6);
        let scope_mapped = NetScopePolicyKey::new(5, DNS_FAMILY_V6, 6, 80u16.to_be(), mapped.ip);
        assert_eq!(scope_mapped.family, DNS_FAMILY_V4);
        assert_eq!(
            LAYOUT_FIELD_SOURCES[LayoutField::UnixSockPath as usize],
            ("unix_sock", "path")
        );
    }
}
