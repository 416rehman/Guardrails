// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
};
use grdr_sensor_linux_bpf::{
    BROKER_SOCKETS_MAX_ENTRIES, BrokerSocketMapKey, DNS_MAP_MAX_ENTRIES, DnsMapKey, DnsMapValue,
    DomainPolicyKey, EXPECTATION_MAP_MAX_ENTRIES, ExpectationMapKey, ExpectationMapValue,
    HOOK_CONFIG_MAX_ENTRIES, HookConfigMapValue, KernelLayout, LineageSlot,
    NET_SCOPE_POLICY_MAX_ENTRIES, NetScopePolicyKey, NetScopePolicyValue, PROC_LINEAGE_MAX_ENTRIES,
    PROTECTED_INODES_MAX_ENTRIES, ProtectedInodeKey, RING_CHANNEL_COUNT,
    RINGBUF_SIZE_PER_CPU_BYTES, SELF_PROTECT_MAX_ENTRIES, SESSION_CGROUPS_MAX_ENTRIES,
};

#[map(name = "exec_events")]
pub static EXEC_EVENTS: RingBuf = RingBuf::pinned(RINGBUF_SIZE_PER_CPU_BYTES, 0);
#[map(name = "file_events")]
pub static FILE_EVENTS: RingBuf = RingBuf::pinned(RINGBUF_SIZE_PER_CPU_BYTES, 0);
#[map(name = "net_events")]
pub static NET_EVENTS: RingBuf = RingBuf::pinned(RINGBUF_SIZE_PER_CPU_BYTES, 0);
#[map(name = "ipc_events")]
pub static IPC_EVENTS: RingBuf = RingBuf::pinned(RINGBUF_SIZE_PER_CPU_BYTES, 0);
#[map(name = "health_events")]
pub static HEALTH_EVENTS: RingBuf = RingBuf::pinned(RINGBUF_SIZE_PER_CPU_BYTES, 0);

#[map(name = "proc_lineage")]
pub static PROC_LINEAGE: HashMap<u32, LineageSlot> = HashMap::pinned(PROC_LINEAGE_MAX_ENTRIES, 0);
#[map(name = "expectation_map")]
pub static EXPECTATION_MAP: LruHashMap<ExpectationMapKey, ExpectationMapValue> =
    LruHashMap::pinned(EXPECTATION_MAP_MAX_ENTRIES, 0);
#[map(name = "protected_inodes")]
pub static PROTECTED_INODES: HashMap<ProtectedInodeKey, u32> =
    HashMap::pinned(PROTECTED_INODES_MAX_ENTRIES, 0);
#[map(name = "dns_map")]
pub static DNS_MAP: LruHashMap<DnsMapKey, DnsMapValue> = LruHashMap::pinned(DNS_MAP_MAX_ENTRIES, 0);
#[map(name = "net_scope_policy")]
pub static NET_SCOPE_POLICY: HashMap<NetScopePolicyKey, NetScopePolicyValue> =
    HashMap::pinned(NET_SCOPE_POLICY_MAX_ENTRIES, 0);
#[map(name = "domain_policy")]
pub static DOMAIN_POLICY: HashMap<DomainPolicyKey, NetScopePolicyValue> =
    HashMap::pinned(NET_SCOPE_POLICY_MAX_ENTRIES, 0);
#[map(name = "session_cgroups")]
pub static SESSION_CGROUPS: HashMap<u64, NetScopePolicyValue> =
    HashMap::pinned(SESSION_CGROUPS_MAX_ENTRIES, 0);
#[map(name = "session_overflow")]
pub static SESSION_OVERFLOW: HashMap<u64, u64> = HashMap::pinned(SESSION_CGROUPS_MAX_ENTRIES, 0);
#[map(name = "broker_sockets")]
pub static BROKER_SOCKETS: HashMap<BrokerSocketMapKey, u32> =
    HashMap::pinned(BROKER_SOCKETS_MAX_ENTRIES, 0);
#[map(name = "self_protect")]
pub static SELF_PROTECT: HashMap<u64, u32> = HashMap::pinned(SELF_PROTECT_MAX_ENTRIES, 0);
#[map(name = "hook_config")]
pub static HOOK_CONFIG: Array<HookConfigMapValue> = Array::pinned(HOOK_CONFIG_MAX_ENTRIES, 0);
#[map(name = "kernel_layout")]
pub static KERNEL_LAYOUT: Array<KernelLayout> = Array::pinned(1, 0);
#[map(name = "ring_seq")]
pub static RING_SEQ: PerCpuArray<u32> = PerCpuArray::pinned(RING_CHANNEL_COUNT, 0);
#[map(name = "ring_drops")]
pub static RING_DROPS: PerCpuArray<u32> = PerCpuArray::pinned(RING_CHANNEL_COUNT, 0);
