// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![no_std]
#![deny(clippy::arithmetic_side_effects)]

pub mod abi;
pub mod evaluate;
pub mod frame_writer;
pub mod hooks;
pub mod hooks_inventory;
pub mod limits;
pub mod lineage;
pub mod net_maps;

pub use abi::maps::{
    BpfProgramFamily, BrokerSocketMapKey, DNS_FAMILY_V4, DNS_FAMILY_V6, DnsMapKey, DnsMapValue,
    DomainPolicyKey, EnforcementMode, ExpectationMapKey, ExpectationMapValue, HookConfigMapValue,
    IsolationScope, KernelLayout, LAYOUT_FIELD_COUNT, LAYOUT_FIELD_SOURCES, LayoutField,
    LineageSlot, LineageState, NET_POLICY_FLAG_ALLOW, NET_POLICY_FLAG_PROXY_ONLY,
    NetScopePolicyKey, NetScopePolicyValue, ProtectedInodeKey, TaskNsIds, fnv1a_64,
    inode_expectation_hash,
};
pub use abi::wire::{
    ExecvePayload, FILE_FLAG_TRUNCATED, FileOpKind, FileOpPayload, HealthPayload, IpcOpKind,
    IpcSecurityPayload, MAX_ARGV_PREVIEW_LEN, MAX_COMM_LEN, MAX_DETAIL_LEN, MAX_PATH_LEN,
    MAX_RING_FRAME_LEN, NetOpKind, NetOpPayload, RING_EVENT_HEADER_LEN, RING_EVENT_MAGIC,
    RING_EVENT_VERSION, RingEventHeader, RingEventKind, RingEventRecord, RingEventVerdict,
    RingTaskIds, RingbufChannel, WireDecodeError,
};
pub use abi::wire_codec::{decode_event_frame, encode_event_frame};
pub use evaluate::{ExpectationVerdict, PolicyView};
pub use hooks::{
    ExpectationKey, ExpectationRule, HookAuditReason, HookDecision, HookEvalOutcome,
    HookPolicyState,
};
pub use hooks_inventory::{
    BROKER_SOCKETS_MAX_ENTRIES, BpfAttachKind, BpfHookSpec, BpfMapKind, BpfMapSpec,
    DNS_MAP_MAX_ENTRIES, EXPECTATION_MAP_MAX_ENTRIES, HOOK_CONFIG_MAX_ENTRIES,
    NET_SCOPE_POLICY_MAX_ENTRIES, PROC_LINEAGE_MAX_ENTRIES, PROTECTED_INODES_MAX_ENTRIES,
    RING_CHANNEL_COUNT, RINGBUF_SIZE_PER_CPU_BYTES, SELF_PROTECT_MAX_ENTRIES,
    SESSION_CGROUPS_MAX_ENTRIES, hook_inventory, map_inventory,
};
pub use lineage::{
    AgentRootSpec, DEFAULT_LINEAGE_CAPACITY, LineageError, LineageTable, MAX_LINEAGE_DEPTH,
    ProcLineageEntry,
};
pub use net_maps::{
    EgressLookup, IpcEdgeKind, UringOpClass, evaluate_cgroup_connect, evaluate_ipc_edge,
    evaluate_uring_guard,
};

pub const BPF_DUAL_LICENSE: &[u8] = b"Dual BSD/GPL\0";
