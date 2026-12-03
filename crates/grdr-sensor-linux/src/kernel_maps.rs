// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

use aya::{
    Pod,
    maps::{HashMap, MapData, MapError, PerCpuArray, RingBuf},
};

use crate::SensorError;
use crate::cgroup_dns::{DomainPolicySink, NetPolicySink};
use crate::cgroup_dns_map::DnsSink;
use crate::ebpf_decoder::LinuxEventSource;
use crate::kernel_abi::{
    DnsMapKey, DnsMapValue, DomainPolicyKey, ExpectationMapKey, ExpectationMapValue,
    HookConfigMapValue, KernelLayout, LineageSlot, NetScopePolicyKey, NetScopePolicyValue,
    PROTECTED_INODE_FLAG_WATCH_READ, ProtectedInodeKey, RING_CHANNEL_COUNT,
};
use crate::kernel_object::{KernelObject, RING_MAPS, kernel_error, kernel_failure};

const DROPS_MAP: &str = "ring_drops";

macro_rules! impl_pod {
    ($($ty:ty),+ $(,)?) => {
        $(
            #[allow(
                unsafe_code,
                reason = "aya::Pod is an unsafe marker for plain-old-data map entries"
            )]
            // SAFETY: the type is repr(C), made of integers and byte arrays, and has no padding bytes.
            unsafe impl Pod for $ty {}
        )+
    };
}

impl_pod!(
    HookConfigMapValue,
    KernelLayout,
    LineageSlot,
    ExpectationMapKey,
    ExpectationMapValue,
    ProtectedInodeKey,
    DnsMapKey,
    DnsMapValue,
    DomainPolicyKey,
    NetScopePolicyKey,
    NetScopePolicyValue,
);

pub struct PolicyMaps {
    lineage: HashMap<MapData, u32, LineageSlot>,
    protected_inodes: HashMap<MapData, ProtectedInodeKey, u32>,
    session_cgroups: HashMap<MapData, u64, NetScopePolicyValue>,
    net_rules: HashMap<MapData, NetScopePolicyKey, NetScopePolicyValue>,
    domain_rules: HashMap<MapData, DomainPolicyKey, NetScopePolicyValue>,
    session_overflow: HashMap<MapData, u64, u64>,
    dns: HashMap<MapData, DnsMapKey, DnsMapValue>,
    expectations: HashMap<MapData, ExpectationMapKey, ExpectationMapValue>,
    brokers: HashMap<MapData, ProtectedInodeKey, u32>,
    self_protect: HashMap<MapData, u64, u32>,
}

pub struct KernelRings {
    rings: Vec<RingBuf<MapData>>,
}

fn take_map<T>(
    object: &mut KernelObject,
    name: &str,
    convert: impl FnOnce(aya::maps::Map) -> Result<T, aya::maps::MapError>,
) -> Result<T, SensorError> {
    let map = object
        .ebpf
        .take_map(name)
        .ok_or_else(|| kernel_failure(name, "map missing from kernel object"))?;
    convert(map).map_err(|err| kernel_error(name, err))
}

impl KernelObject {
    pub fn policy_maps(&mut self) -> Result<PolicyMaps, SensorError> {
        Ok(PolicyMaps {
            lineage: take_map(self, "proc_lineage", HashMap::try_from)?,
            protected_inodes: take_map(self, "protected_inodes", HashMap::try_from)?,
            session_cgroups: take_map(self, "session_cgroups", HashMap::try_from)?,
            net_rules: take_map(self, "net_scope_policy", HashMap::try_from)?,
            domain_rules: take_map(self, "domain_policy", HashMap::try_from)?,
            session_overflow: take_map(self, "session_overflow", HashMap::try_from)?,
            dns: take_map(self, "dns_map", HashMap::try_from)?,
            expectations: take_map(self, "expectation_map", HashMap::try_from)?,
            brokers: take_map(self, "broker_sockets", HashMap::try_from)?,
            self_protect: take_map(self, "self_protect", HashMap::try_from)?,
        })
    }

    pub fn take_rings(&mut self) -> Result<KernelRings, SensorError> {
        let mut rings = Vec::with_capacity(RING_CHANNEL_COUNT);
        for name in RING_MAPS {
            rings.push(take_map(self, name, RingBuf::try_from)?);
        }
        Ok(KernelRings { rings })
    }

    /// Frames the kernel programs could not queue, per channel, summed over every CPU.
    pub fn ring_drop_counts(&self) -> Result<[u64; RING_CHANNEL_COUNT], SensorError> {
        let map = self
            .ebpf
            .map(DROPS_MAP)
            .ok_or_else(|| kernel_failure(DROPS_MAP, "map missing from kernel object"))?;
        let drops: PerCpuArray<&MapData, u32> =
            PerCpuArray::try_from(map).map_err(|err| kernel_error(DROPS_MAP, err))?;
        let mut totals = [0u64; RING_CHANNEL_COUNT];
        for (index, total) in (0u32..).zip(totals.iter_mut()) {
            let per_cpu = drops
                .get(&index, 0)
                .map_err(|err| kernel_error(DROPS_MAP, err))?;
            *total = per_cpu
                .iter()
                .fold(0u64, |sum, value| sum.saturating_add(u64::from(*value)));
        }
        Ok(totals)
    }
}

impl PolicyMaps {
    pub fn register_lineage(&mut self, slot: LineageSlot) -> Result<(), SensorError> {
        self.lineage
            .insert(&slot.tgid, &slot, 0)
            .map_err(|err| kernel_error("proc_lineage", err))
    }

    pub fn lineage(&self, tgid: u32) -> Result<Option<LineageSlot>, SensorError> {
        match self.lineage.get(&tgid, 0) {
            Ok(slot) => Ok(Some(slot)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(err) => Err(kernel_error("proc_lineage", err)),
        }
    }

    pub fn remove_lineage(&mut self, tgid: u32) -> Result<(), SensorError> {
        self.lineage
            .remove(&tgid)
            .map_err(|err| kernel_error("proc_lineage", err))
    }

    pub fn protect_inode(
        &mut self,
        key: ProtectedInodeKey,
        class_bits: u32,
    ) -> Result<(), SensorError> {
        let existing = match self.protected_inodes.get(&key, 0) {
            Ok(bits) => bits,
            Err(MapError::KeyNotFound) => 0,
            Err(err) => return Err(kernel_error("protected_inodes", err)),
        };
        let merged = existing | class_bits;
        self.protected_inodes
            .insert(&key, &merged, 0)
            .map_err(|err| kernel_error("protected_inodes", err))
    }

    pub fn watch_store_inode(&mut self, key: ProtectedInodeKey) -> Result<(), SensorError> {
        self.protect_inode(key, PROTECTED_INODE_FLAG_WATCH_READ)
    }

    /// Clears `PROTECTED_INODE_FLAG_WATCH_READ` on a stale watched inode, deleting the map entry
    /// when no other protection flags remain and preserving `PROTECTED_INODE_FLAG_WRITE_PROTECT`.
    pub fn unwatch_store_inode(&mut self, key: ProtectedInodeKey) -> Result<(), SensorError> {
        let existing = match self.protected_inodes.get(&key, 0) {
            Ok(bits) => bits,
            Err(MapError::KeyNotFound) => return Ok(()),
            Err(err) => return Err(kernel_error("protected_inodes", err)),
        };
        let remaining = existing & !PROTECTED_INODE_FLAG_WATCH_READ;
        if remaining == existing {
            return Ok(());
        }
        if remaining == 0 {
            match self.protected_inodes.remove(&key) {
                Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
                Err(err) => Err(kernel_error("protected_inodes", err)),
            }
        } else {
            self.protected_inodes
                .insert(&key, &remaining, 0)
                .map_err(|err| kernel_error("protected_inodes", err))
        }
    }

    pub fn mark_session_cgroup(
        &mut self,
        cgroup_id: u64,
        value: NetScopePolicyValue,
    ) -> Result<(), SensorError> {
        self.session_cgroups
            .insert(&cgroup_id, &value, 0)
            .map_err(|err| kernel_error("session_cgroups", err))
    }

    pub fn unmark_session_cgroup(&mut self, cgroup_id: u64) -> Result<(), SensorError> {
        match self.session_cgroups.remove(&cgroup_id) {
            Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
            Err(err) => Err(kernel_error("session_cgroups", err)),
        }
    }

    pub fn install_expectation(
        &mut self,
        key: ExpectationMapKey,
        value: ExpectationMapValue,
    ) -> Result<(), SensorError> {
        self.expectations
            .insert(&key, &value, 0)
            .map_err(|err| kernel_error("expectation_map", err))
    }

    pub fn register_broker_socket(
        &mut self,
        key: ProtectedInodeKey,
        kind: u32,
    ) -> Result<(), SensorError> {
        self.brokers
            .insert(&key, &kind, 0)
            .map_err(|err| kernel_error("broker_sockets", err))
    }

    /// True while the lineage table could not record a child of the session in this cgroup.
    pub fn session_lineage_overflowed(&self, cgroup_id: u64) -> Result<bool, SensorError> {
        match self.session_overflow.get(&cgroup_id, 0) {
            Ok(_) => Ok(true),
            Err(MapError::KeyNotFound) => Ok(false),
            Err(err) => Err(kernel_error("session_overflow", err)),
        }
    }

    /// Lifts the degraded mark once the daemon has rebuilt the session lineage.
    pub fn clear_session_lineage_overflow(&mut self, cgroup_id: u64) -> Result<(), SensorError> {
        match self.session_overflow.remove(&cgroup_id) {
            Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
            Err(err) => Err(kernel_error("session_overflow", err)),
        }
    }

    pub fn protect_tgid(&mut self, tgid: u32) -> Result<(), SensorError> {
        self.self_protect
            .insert(&u64::from(tgid), &1, 0)
            .map_err(|err| kernel_error("self_protect", err))
    }
}

impl NetPolicySink for PolicyMaps {
    fn set_net_rule(
        &mut self,
        key: NetScopePolicyKey,
        value: NetScopePolicyValue,
    ) -> Result<(), SensorError> {
        self.net_rules
            .insert(&key, &value, 0)
            .map_err(|err| kernel_error("net_scope_policy", err))
    }
}

impl DomainPolicySink for PolicyMaps {
    fn set_domain_rule(
        &mut self,
        key: DomainPolicyKey,
        value: NetScopePolicyValue,
    ) -> Result<(), SensorError> {
        self.domain_rules
            .insert(&key, &value, 0)
            .map_err(|err| kernel_error("domain_policy", err))
    }
}

impl DnsSink for PolicyMaps {
    fn record_dns(&mut self, key: DnsMapKey, value: DnsMapValue) -> Result<(), SensorError> {
        self.dns
            .insert(&key, &value, 0)
            .map_err(|err| kernel_error("dns_map", err))
    }

    fn remove_dns(&mut self, key: DnsMapKey) -> Result<(), SensorError> {
        match self.dns.remove(&key) {
            Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
            Err(err) => Err(kernel_error("dns_map", err)),
        }
    }
}

impl KernelRings {
    /// Waits until a ring has frames or the timeout passes; true means a ring is readable.
    #[allow(
        unsafe_code,
        reason = "poll(2) over the ring buffer descriptors, which stay owned by this struct"
    )]
    pub fn wait_readable(&self, timeout: Duration) -> Result<bool, SensorError> {
        let mut fds: Vec<libc::pollfd> = self
            .rings
            .iter()
            .map(|ring| libc::pollfd {
                fd: ring.as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let timeout_ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
        let nfds = libc::nfds_t::try_from(fds.len())
            .map_err(|_| kernel_failure("poll", "too many rings"))?;
        // SAFETY: `fds` is a live slice of `nfds` initialised pollfd structs for the whole call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), nfds, timeout_ms) };
        if ready < 0 {
            return Err(kernel_error("poll", std::io::Error::last_os_error()));
        }
        Ok(ready > 0)
    }
}

impl LinuxEventSource for KernelRings {
    fn poll_raw_frames(&mut self, max_frames: usize) -> Result<Vec<Vec<u8>>, SensorError> {
        let mut frames = Vec::new();
        for ring in &mut self.rings {
            while frames.len() < max_frames {
                let Some(item) = ring.next() else { break };
                frames.push(item.to_vec());
            }
        }
        Ok(frames)
    }
}
