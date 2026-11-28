// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![no_std]
#![deny(clippy::arithmetic_side_effects)]

pub mod elf_emit;
mod elf_layout;
pub mod hooks;
pub mod hooks_inventory;
pub mod lineage;
pub mod net_maps;
pub mod programs;
pub mod wire;
pub mod wire_bytes;
pub mod wire_codec;

pub use elf_emit::{EM_BPF, Elf64Summary, ElfEmitError, emit_bpf_elf64};
pub use hooks::{
    EnforcementMode, ExpectationKey, ExpectationRule, HookAuditReason, HookDecision,
    HookEvalOutcome, HookPolicyState, fnv1a_64,
};
pub use hooks_inventory::{
    BROKER_SOCKETS_MAX_ENTRIES, BpfAttachKind, BpfHookSpec, BpfMapKind, BpfMapSpec,
    BpfProgramFamily, DNS_MAP_MAX_ENTRIES, EXPECTATION_MAP_MAX_ENTRIES,
    NET_SCOPE_POLICY_MAX_ENTRIES, PROTECTED_PATHS_MAX_ENTRIES, SELF_PROTECT_MAX_ENTRIES,
    hook_inventory, map_inventory,
};
pub use lineage::{
    AgentRootSpec, DEFAULT_LINEAGE_CAPACITY, IsolationScope, LineageError, LineageState,
    LineageTable, MAX_LINEAGE_DEPTH, ProcLineageEntry, TaskNsIds,
};
pub use net_maps::{
    DNS_FAMILY_V4, DNS_FAMILY_V6, DnsMapKey, DnsMapValue, HookConfigMapValue, IpcEdgeKind,
    NET_POLICY_FLAG_ALLOW, NET_POLICY_FLAG_PROXY_ONLY, NetScopePolicyKey, NetScopePolicyValue,
    UringOpClass, evaluate_cgroup_connect, evaluate_ipc_edge, evaluate_uring_guard,
};
pub use programs::{
    BPF_DUAL_LICENSE, BpfInsn, BpfTargetArch, KERNEL_PROGRAMS, KernelProgramSpec, MapRelocEntry,
    assemble_map_lookup_program, kernel_programs, noop_probe_insns,
};
pub use wire::{
    ExecvePayload, FILE_FLAG_TRUNCATED, FileOpKind, FileOpPayload, HealthPayload, IpcOpKind,
    IpcSecurityPayload, MAX_ARGV_PREVIEW_LEN, MAX_COMM_LEN, MAX_DETAIL_LEN, MAX_PATH_LEN,
    MAX_RING_FRAME_LEN, NetOpKind, NetOpPayload, RING_EVENT_HEADER_LEN, RING_EVENT_MAGIC,
    RING_EVENT_VERSION, RINGBUF_SIZE_PER_CPU_BYTES, RingEventHeader, RingEventKind,
    RingEventRecord, RingEventVerdict, RingTaskIds, RingbufChannel, WireDecodeError,
};
pub use wire_codec::{decode_event_frame, encode_event_frame};
