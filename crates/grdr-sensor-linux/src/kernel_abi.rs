// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Map layouts and ring frame formats shared with the kernel object. The object crate and this
//! one compile the same `abi` source tree, so the two sides cannot drift; `aya` also checks each
//! size against the loaded map.

#[path = "../../../bpf/grdr-sensor-linux-bpf/src/abi/mod.rs"]
pub mod shared;

pub use shared::maps::{
    BpfProgramFamily, BrokerSocketMapKey, DNS_FAMILY_V4, DNS_FAMILY_V6, DnsMapKey, DnsMapValue,
    DomainPolicyKey, EnforcementMode, ExpectationMapKey, ExpectationMapValue, HookConfigMapValue,
    IsolationScope, KernelLayout, LAYOUT_FIELD_COUNT, LAYOUT_FIELD_SOURCES, LayoutField,
    LineageSlot, LineageState, NET_POLICY_FLAG_ALLOW, NET_POLICY_FLAG_PROXY_ONLY,
    NetScopePolicyKey, NetScopePolicyValue, ProtectedInodeKey, TaskNsIds, fnv1a_64,
    inode_expectation_hash,
};
pub use shared::wire::{RingEventKind, RingEventVerdict, RingbufChannel};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const RING_CHANNEL_COUNT: usize = RingbufChannel::Health as usize + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_channels_are_counted_from_the_shared_enum() {
        assert_eq!(RING_CHANNEL_COUNT, 5);
        assert_eq!(BpfProgramFamily::ALL.len(), 9);
    }
}
