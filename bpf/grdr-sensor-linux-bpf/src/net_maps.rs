// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::abi::maps::{
    DNS_FAMILY_V4, DnsMapKey, DnsMapValue, EnforcementMode, LineageState, NET_POLICY_FLAG_ALLOW,
    NET_POLICY_FLAG_PROXY_ONLY, NetScopePolicyValue, canonicalize_v6_ip,
};
use crate::abi::wire::RingEventVerdict;
use crate::hooks::{HookAuditReason, HookDecision, HookEvalOutcome};
use crate::lineage::ProcLineageEntry;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPV4_MIN_HEADER: usize = 20;
const IPV4_FRAG_MASK: u16 = 0x3fff;
const IPV6_HEADER: usize = 40;
const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_DEST_OPTS: u8 = 60;
const MAX_IPV6_EXT_HEADERS: usize = 4;
const MAX_IPV6_L4_OFFSET: usize = 1024;
const L4_DEST_PORT_OFFSET: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UringOpClass {
    ReadOnly = 0,
    OpenAt = 1,
    SocketConnect = 2,
    Cmd = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IpcEdgeKind {
    UnixSocketBroker = 0,
    SystemdRun = 1,
    DockerSocket = 2,
    Ptrace = 3,
    TaskKill = 4,
}

/// What the maps hold for one connection: the DNS entry for the destination in the task cgroup, the
/// rule for that entry domain in the same cgroup, and the rule for the destination address.
#[derive(Debug, Clone, Copy, Default)]
pub struct EgressLookup<'a> {
    pub dns: Option<&'a DnsMapValue>,
    pub domain_rule: Option<&'a NetScopePolicyValue>,
    pub scope_rule: Option<&'a NetScopePolicyValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacketDest {
    pub family: u8,
    pub protocol: u8,
    pub port_be: u16,
    pub ip: [u8; 16],
}

pub trait PacketBytes {
    fn load_u8(&self, offset: usize) -> Option<u8>;
    fn load_u16_be(&self, offset: usize) -> Option<u16>;
    fn load_port_be(&self, offset: usize) -> Option<u16>;
    fn load_v4(&self, offset: usize) -> Option<[u8; 4]>;
    fn load_v6(&self, offset: usize) -> Option<[u8; 16]>;
}

#[inline(always)]
pub fn parse_ip_destination<R: PacketBytes>(reader: &R) -> Option<ParsedPacketDest> {
    let first = reader.load_u8(0)?;
    match first >> 4 {
        4 => {
            let header_len = usize::from(first & 0x0f).checked_mul(4)?;
            if header_len < IPV4_MIN_HEADER {
                return None;
            }
            let frag_field = reader.load_u16_be(6)?;
            if (frag_field & IPV4_FRAG_MASK) != 0 {
                return None;
            }
            let protocol = reader.load_u8(9)?;
            let addr = reader.load_v4(16)?;
            let port_be = parse_l4_port_be(reader, protocol, header_len)?;
            Some(ParsedPacketDest {
                family: DNS_FAMILY_V4,
                protocol,
                port_be,
                ip: DnsMapKey::from_v4(0, addr).ip,
            })
        }
        6 => {
            let mut next_hdr = reader.load_u8(6)?;
            let raw_ip = reader.load_v6(24)?;
            let mut offset = IPV6_HEADER;
            for _ in 0..MAX_IPV6_EXT_HEADERS {
                match next_hdr {
                    IPPROTO_TCP | IPPROTO_UDP => break,
                    IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                        let ext_next = reader.load_u8(offset)?;
                        let ext_len_units = usize::from(reader.load_u8(offset.checked_add(1)?)?);
                        let ext_bytes = ext_len_units.checked_add(1)?.checked_mul(8)?;
                        offset = offset.checked_add(ext_bytes)?;
                        if offset > MAX_IPV6_L4_OFFSET {
                            return None;
                        }
                        next_hdr = ext_next;
                    }
                    _ => return None,
                }
            }
            let port_be = parse_l4_port_be(reader, next_hdr, offset)?;
            let (family, ip) = canonicalize_v6_ip(raw_ip);
            Some(ParsedPacketDest {
                family,
                protocol: next_hdr,
                port_be,
                ip,
            })
        }
        _ => None,
    }
}

#[inline(always)]
fn parse_l4_port_be<R: PacketBytes>(reader: &R, protocol: u8, l4_offset: usize) -> Option<u16> {
    if protocol != IPPROTO_TCP && protocol != IPPROTO_UDP {
        return None;
    }
    reader.load_port_be(l4_offset.checked_add(L4_DEST_PORT_OFFSET)?)
}

#[inline(always)]
pub fn evaluate_cgroup_egress(
    mode: EnforcementMode,
    session_marker: Option<&NetScopePolicyValue>,
    lookup: &EgressLookup<'_>,
    now_ns: u64,
) -> HookEvalOutcome {
    if session_marker.is_none() {
        return HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        };
    }
    egress_rule_outcome(mode, lookup, now_ns)
}

#[inline(always)]
pub fn evaluate_cgroup_egress_unparseable(mode: EnforcementMode) -> HookEvalOutcome {
    enforce_or_audit(mode, HookAuditReason::DefaultPolicy)
}

#[inline(always)]
pub fn evaluate_cgroup_connect(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
    lookup: &EgressLookup<'_>,
    is_loopback_proxy: bool,
    session_overflow: bool,
    now_ns: u64,
) -> HookEvalOutcome {
    let Some(entry) = lineage.filter(|entry| entry.is_managed()) else {
        if session_overflow {
            return enforce_or_audit(mode, HookAuditReason::LineageOverflow);
        }
        return HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        };
    };

    if entry.state == LineageState::EscapedSuspect {
        return enforce_or_audit(mode, HookAuditReason::SandboxEscapeBlocked);
    }

    if is_loopback_proxy {
        return HookEvalOutcome {
            decision: HookDecision::Allow,
            reason: HookAuditReason::ExplicitExpectationAllow,
            verdict: RingEventVerdict::Allowed,
        };
    }

    egress_rule_outcome(mode, lookup, now_ns)
}

#[inline(always)]
pub fn evaluate_uring_guard(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
    op: UringOpClass,
    session_overflow: bool,
) -> HookEvalOutcome {
    if session_overflow {
        return enforce_or_audit(mode, HookAuditReason::LineageOverflow);
    }
    let Some(entry) = lineage else {
        return HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        };
    };
    if entry.state == LineageState::EscapedSuspect {
        return enforce_or_audit(mode, HookAuditReason::SandboxEscapeBlocked);
    }
    match op {
        UringOpClass::Cmd | UringOpClass::OpenAt | UringOpClass::SocketConnect
            if entry.state == LineageState::ContainedSandbox =>
        {
            enforce_or_audit(mode, HookAuditReason::SandboxEscapeBlocked)
        }
        _ => HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        },
    }
}

#[inline(always)]
pub fn evaluate_escaped_suspect(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
) -> Option<HookEvalOutcome> {
    let entry = lineage?;
    if entry.state == LineageState::EscapedSuspect {
        Some(enforce_or_audit(
            mode,
            HookAuditReason::SandboxEscapeBlocked,
        ))
    } else {
        None
    }
}

#[inline(always)]
pub fn evaluate_ipc_edge(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
    kind: IpcEdgeKind,
    target_tgid: u32,
    protected_grdr_tgid: u32,
    is_allowed_broker_socket: bool,
    session_overflow: bool,
) -> HookEvalOutcome {
    if protected_grdr_tgid != 0 && target_tgid == protected_grdr_tgid {
        return match mode {
            EnforcementMode::Enforce => HookEvalOutcome {
                decision: HookDecision::TamperDeny,
                reason: HookAuditReason::SelfProtectGuardrailsPid,
                verdict: RingEventVerdict::Denied,
            },
            EnforcementMode::Observe | EnforcementMode::DegradedTracepoint => HookEvalOutcome {
                decision: HookDecision::Observe,
                reason: HookAuditReason::SelfProtectGuardrailsPid,
                verdict: RingEventVerdict::AuditOnly,
            },
        };
    }
    let Some(entry) = lineage.filter(|entry| entry.is_managed()) else {
        if session_overflow {
            return enforce_or_audit(mode, HookAuditReason::LineageOverflow);
        }
        return HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        };
    };
    if entry.state == LineageState::EscapedSuspect {
        return enforce_or_audit(mode, HookAuditReason::SandboxEscapeBlocked);
    }
    match kind {
        IpcEdgeKind::UnixSocketBroker if is_allowed_broker_socket => HookEvalOutcome {
            decision: HookDecision::Allow,
            reason: HookAuditReason::ExplicitExpectationAllow,
            verdict: RingEventVerdict::Allowed,
        },
        IpcEdgeKind::SystemdRun | IpcEdgeKind::DockerSocket => {
            enforce_or_audit(mode, HookAuditReason::SandboxEscapeBlocked)
        }
        IpcEdgeKind::Ptrace | IpcEdgeKind::TaskKill | IpcEdgeKind::UnixSocketBroker => {
            HookEvalOutcome {
                decision: HookDecision::Observe,
                reason: HookAuditReason::DefaultPolicy,
                verdict: RingEventVerdict::Observed,
            }
        }
    }
}

#[inline(always)]
fn egress_rule_outcome(
    mode: EnforcementMode,
    lookup: &EgressLookup<'_>,
    now_ns: u64,
) -> HookEvalOutcome {
    if let Some(rule) = lookup.scope_rule {
        return rule_outcome(mode, rule, now_ns);
    }
    let Some(dns) = lookup.dns else {
        return enforce_or_audit(mode, HookAuditReason::DefaultPolicy);
    };
    let Some(rule) = lookup.domain_rule else {
        return enforce_or_audit(mode, HookAuditReason::DefaultPolicy);
    };
    if dns.domain_hash == 0 || now_ns > dns.expires_ns {
        return enforce_or_audit(mode, HookAuditReason::DefaultPolicy);
    }
    rule_outcome(mode, rule, now_ns)
}

#[inline(always)]
fn rule_outcome(mode: EnforcementMode, rule: &NetScopePolicyValue, now_ns: u64) -> HookEvalOutcome {
    if rule.expires_ns > 0 && now_ns > rule.expires_ns {
        return enforce_or_audit(mode, HookAuditReason::ExpectationExpired);
    }
    if (rule.verdict_flags & NET_POLICY_FLAG_PROXY_ONLY) != 0 {
        return enforce_or_audit(mode, HookAuditReason::ExplicitExpectationDeny);
    }
    if (rule.verdict_flags & NET_POLICY_FLAG_ALLOW) != 0 {
        return HookEvalOutcome {
            decision: HookDecision::Allow,
            reason: HookAuditReason::ExplicitExpectationAllow,
            verdict: RingEventVerdict::Allowed,
        };
    }
    enforce_or_audit(mode, HookAuditReason::ExplicitExpectationDeny)
}

#[inline(always)]
fn enforce_or_audit(mode: EnforcementMode, reason: HookAuditReason) -> HookEvalOutcome {
    match mode {
        EnforcementMode::Enforce => HookEvalOutcome {
            decision: HookDecision::Deny,
            reason,
            verdict: RingEventVerdict::Denied,
        },
        EnforcementMode::Observe | EnforcementMode::DegradedTracepoint => HookEvalOutcome {
            decision: HookDecision::Observe,
            reason,
            verdict: RingEventVerdict::AuditOnly,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::maps::{IsolationScope, LineageState, TaskNsIds};

    fn contained_entry() -> ProcLineageEntry {
        ProcLineageEntry {
            tgid: 2200,
            ppid: 1000,
            root_agent_tgid: 1000,
            session_hash: 0xABCD,
            cgroup_id: 42,
            ns: TaskNsIds::new(1, 2, 3, 4),
            state: LineageState::ContainedSandbox,
            isolation: IsolationScope::Host,
            generation: 1,
            verdict_cap: RingEventVerdict::Denied,
        }
    }

    fn allow_rule() -> NetScopePolicyValue {
        NetScopePolicyValue {
            verdict_flags: NET_POLICY_FLAG_ALLOW,
            audit_only: 0,
            _pad: [0; 2],
            reserved: 0,
            expires_ns: 0,
        }
    }

    fn dns_entry(expires_ns: u64) -> DnsMapValue {
        DnsMapValue {
            domain_hash: 99,
            cgroup_id: 42,
            expires_ns,
            flags: 0,
            _pad: 0,
        }
    }

    fn connect(
        entry: &ProcLineageEntry,
        lookup: &EgressLookup<'_>,
        loopback: bool,
        now_ns: u64,
    ) -> HookEvalOutcome {
        evaluate_cgroup_connect(
            EnforcementMode::Enforce,
            Some(entry),
            lookup,
            loopback,
            false,
            now_ns,
        )
    }

    #[test]
    fn cgroup_connect_permits_proxy_loopback_and_denies_proxy_only_bypass() {
        let entry = contained_entry();
        let allow_proxy = connect(&entry, &EgressLookup::default(), true, 100);
        assert_eq!(allow_proxy.verdict, RingEventVerdict::Allowed);

        let deny_rule = NetScopePolicyValue {
            verdict_flags: NET_POLICY_FLAG_PROXY_ONLY,
            expires_ns: 500,
            ..allow_rule()
        };
        let blocked = connect(
            &entry,
            &EgressLookup {
                scope_rule: Some(&deny_rule),
                ..EgressLookup::default()
            },
            false,
            100,
        );
        assert_eq!(blocked.verdict, RingEventVerdict::Denied);
        assert_eq!(blocked.reason, HookAuditReason::ExplicitExpectationDeny);
    }

    #[test]
    fn a_dns_hit_alone_never_allows_a_connect() {
        let entry = contained_entry();
        let dns = dns_entry(200);
        let lookup = EgressLookup {
            dns: Some(&dns),
            ..EgressLookup::default()
        };
        assert_eq!(
            connect(&entry, &lookup, false, 150).verdict,
            RingEventVerdict::Denied
        );
    }

    #[test]
    fn a_dns_hit_allows_only_while_it_is_live_and_the_domain_has_an_allow_rule() {
        let entry = contained_entry();
        let dns = dns_entry(200);
        let rule = allow_rule();
        let lookup = EgressLookup {
            dns: Some(&dns),
            domain_rule: Some(&rule),
            scope_rule: None,
        };
        assert_eq!(
            connect(&entry, &lookup, false, 150).verdict,
            RingEventVerdict::Allowed
        );
        assert_eq!(
            connect(&entry, &lookup, false, 250).verdict,
            RingEventVerdict::Denied
        );

        let never_expires = dns_entry(0);
        let stale = EgressLookup {
            dns: Some(&never_expires),
            domain_rule: Some(&rule),
            scope_rule: None,
        };
        assert_eq!(
            connect(&entry, &stale, false, 1).verdict,
            RingEventVerdict::Denied
        );

        let unresolved = DnsMapValue {
            domain_hash: 0,
            ..dns_entry(200)
        };
        let lookup = EgressLookup {
            dns: Some(&unresolved),
            domain_rule: Some(&rule),
            scope_rule: None,
        };
        assert_eq!(
            connect(&entry, &lookup, false, 150).verdict,
            RingEventVerdict::Denied
        );
    }

    #[test]
    fn uring_guard_and_ipc_edge_enforce_escape_and_self_protection() {
        let entry = contained_entry();
        let blocked_uring = evaluate_uring_guard(
            EnforcementMode::Enforce,
            Some(&entry),
            UringOpClass::Cmd,
            false,
        );
        assert_eq!(blocked_uring.verdict, RingEventVerdict::Denied);

        let self_kill = evaluate_ipc_edge(
            EnforcementMode::Enforce,
            Some(&entry),
            IpcEdgeKind::TaskKill,
            777,
            777,
            false,
            false,
        );
        assert_eq!(self_kill.decision, HookDecision::TamperDeny);
        assert_eq!(self_kill.reason, HookAuditReason::SelfProtectGuardrailsPid);

        let docker_escape = evaluate_ipc_edge(
            EnforcementMode::Enforce,
            Some(&entry),
            IpcEdgeKind::DockerSocket,
            0,
            777,
            false,
            false,
        );
        assert_eq!(docker_escape.verdict, RingEventVerdict::Denied);

        let escaped = ProcLineageEntry {
            state: LineageState::EscapedSuspect,
            ..entry
        };
        let escaped_ipc = evaluate_ipc_edge(
            EnforcementMode::Enforce,
            Some(&escaped),
            IpcEdgeKind::UnixSocketBroker,
            0,
            777,
            true,
            false,
        );
        assert_eq!(escaped_ipc.verdict, RingEventVerdict::Denied);
        assert_eq!(escaped_ipc.reason, HookAuditReason::SandboxEscapeBlocked);

        let overflow_ipc = evaluate_ipc_edge(
            EnforcementMode::Enforce,
            None,
            IpcEdgeKind::UnixSocketBroker,
            0,
            777,
            true,
            true,
        );
        assert_eq!(overflow_ipc.verdict, RingEventVerdict::Denied);
        assert_eq!(overflow_ipc.reason, HookAuditReason::LineageOverflow);

        let overflow_connect = evaluate_cgroup_connect(
            EnforcementMode::Enforce,
            None,
            &EgressLookup::default(),
            false,
            true,
            100,
        );
        assert_eq!(overflow_connect.verdict, RingEventVerdict::Denied);
        assert_eq!(overflow_connect.reason, HookAuditReason::LineageOverflow);

        assert_eq!(
            evaluate_cgroup_egress_unparseable(EnforcementMode::Enforce).verdict,
            RingEventVerdict::Denied
        );
        assert_eq!(
            evaluate_cgroup_egress_unparseable(EnforcementMode::Observe).verdict,
            RingEventVerdict::AuditOnly
        );
    }

    struct SlicePacket<'a>(&'a [u8]);

    impl PacketBytes for SlicePacket<'_> {
        fn load_u8(&self, offset: usize) -> Option<u8> {
            self.0.get(offset).copied()
        }

        fn load_u16_be(&self, offset: usize) -> Option<u16> {
            let bytes: [u8; 2] = self
                .0
                .get(offset..offset.checked_add(2)?)?
                .try_into()
                .ok()?;
            Some(u16::from_be_bytes(bytes))
        }

        fn load_port_be(&self, offset: usize) -> Option<u16> {
            let bytes: [u8; 2] = self
                .0
                .get(offset..offset.checked_add(2)?)?
                .try_into()
                .ok()?;
            Some(u16::from_ne_bytes(bytes))
        }

        fn load_v4(&self, offset: usize) -> Option<[u8; 4]> {
            self.0.get(offset..offset.checked_add(4)?)?.try_into().ok()
        }

        fn load_v6(&self, offset: usize) -> Option<[u8; 16]> {
            self.0.get(offset..offset.checked_add(16)?)?.try_into().ok()
        }
    }

    #[test]
    fn packet_parser_rejects_fragments_and_unknown_ext_headers_and_maps_v4_in_v6() {
        let ipv4: [u8; 24] = [
            0x45,
            0,
            0,
            24,
            0,
            0,
            0x40,
            0x00,
            64,
            IPPROTO_TCP,
            0,
            0,
            10,
            0,
            0,
            1,
            169,
            254,
            169,
            254,
            0x12,
            0x34,
            0x00,
            0x50,
        ];
        let expected_v4 = ParsedPacketDest {
            family: DNS_FAMILY_V4,
            protocol: IPPROTO_TCP,
            port_be: 80u16.to_be(),
            ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254],
        };
        assert_eq!(parse_ip_destination(&SlicePacket(&ipv4)), Some(expected_v4));

        let mut frag_off = ipv4;
        if let Some(slot) = frag_off.get_mut(6..8) {
            slot.copy_from_slice(&0x0001u16.to_be_bytes());
        }
        assert_eq!(parse_ip_destination(&SlicePacket(&frag_off)), None);

        let mut frag_mf = ipv4;
        if let Some(slot) = frag_mf.get_mut(6..8) {
            slot.copy_from_slice(&0x2000u16.to_be_bytes());
        }
        assert_eq!(parse_ip_destination(&SlicePacket(&frag_mf)), None);

        let v6_mapped: [u8; 44] = [
            0x60,
            0,
            0,
            0,
            0,
            4,
            IPPROTO_TCP,
            64,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0xff,
            0xff,
            169,
            254,
            169,
            254,
            0x12,
            0x34,
            0x00,
            0x50,
        ];
        assert_eq!(
            parse_ip_destination(&SlicePacket(&v6_mapped)),
            Some(expected_v4)
        );

        let v6_dest_opts: [u8; 52] = [
            0x60,
            0,
            0,
            0,
            0,
            12,
            IPV6_EXT_DEST_OPTS,
            64,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            0x20,
            0x01,
            0x0d,
            0xb8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            IPPROTO_UDP,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0x12,
            0x34,
            0x00,
            0x35,
        ];
        assert_eq!(
            parse_ip_destination(&SlicePacket(&v6_dest_opts)),
            Some(ParsedPacketDest {
                family: crate::abi::maps::DNS_FAMILY_V6,
                protocol: IPPROTO_UDP,
                port_be: 53u16.to_be(),
                ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            })
        );

        let mut v6_frag = v6_dest_opts;
        if let Some(slot) = v6_frag.get_mut(6) {
            *slot = 44;
        }
        assert_eq!(parse_ip_destination(&SlicePacket(&v6_frag)), None);

        let mut v6_unknown = v6_dest_opts;
        if let Some(slot) = v6_unknown.get_mut(6) {
            *slot = 51;
        }
        assert_eq!(parse_ip_destination(&SlicePacket(&v6_unknown)), None);
    }

    #[test]
    fn evaluate_escaped_suspect_denies_only_escaped_tasks_in_enforce_mode() {
        let contained = contained_entry();
        assert_eq!(
            evaluate_escaped_suspect(EnforcementMode::Enforce, None),
            None
        );
        assert_eq!(
            evaluate_escaped_suspect(EnforcementMode::Enforce, Some(&contained)),
            None
        );

        let mut escaped = contained;
        escaped.state = LineageState::EscapedSuspect;
        let denied = evaluate_escaped_suspect(EnforcementMode::Enforce, Some(&escaped))
            .expect("escaped suspect must be denied in enforce mode");
        assert_eq!(denied.decision, HookDecision::Deny);
        assert_eq!(denied.reason, HookAuditReason::SandboxEscapeBlocked);
        assert_eq!(denied.verdict, RingEventVerdict::Denied);

        let audited = evaluate_escaped_suspect(EnforcementMode::Observe, Some(&escaped))
            .expect("escaped suspect must be audited in observe mode");
        assert_eq!(audited.decision, HookDecision::Observe);
        assert_eq!(audited.reason, HookAuditReason::SandboxEscapeBlocked);
        assert_eq!(audited.verdict, RingEventVerdict::AuditOnly);
    }
}
