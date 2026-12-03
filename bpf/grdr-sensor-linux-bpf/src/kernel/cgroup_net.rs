// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{
    EbpfContext,
    helpers::{bpf_ktime_get_ns, bpf_skb_cgroup_id},
    macros::{cgroup_skb, cgroup_sock_addr},
    programs::{SkBuffContext, SockAddrContext},
};
use grdr_sensor_linux_bpf::{
    BpfProgramFamily, DNS_FAMILY_V4, DnsMapKey, DnsMapValue, DomainPolicyKey, HookEvalOutcome,
    LineageState, NetScopePolicyKey, NetScopePolicyValue, PacketBytes, RingEventKind,
    RingEventVerdict,
    abi::wire::NetOpKind,
    canonicalize_v6_ip,
    net_maps::{
        EgressLookup, evaluate_cgroup_connect, evaluate_cgroup_egress,
        evaluate_cgroup_egress_unparseable, parse_ip_destination,
    },
};

use crate::emit::{self, NetEvent};
use crate::maps::{DNS_MAP, DOMAIN_POLICY, NET_SCOPE_POLICY, SESSION_CGROUPS};
use crate::policy::{
    LineageLookup, MapPolicy, Subject, current_cgroup_lineage, current_lineage, is_reportable,
    session_overflowed,
};

const EMPTY_NET_RULE: NetScopePolicyValue = NetScopePolicyValue {
    verdict_flags: 0,
    audit_only: 0,
    _pad: [0; 2],
    reserved: 0,
    expires_ns: 0,
};

const EMPTY_DNS_ENTRY: DnsMapValue = DnsMapValue {
    domain_hash: 0,
    cgroup_id: 0,
    expires_ns: 0,
    flags: 0,
    _pad: 0,
};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const VERDICT_ALLOW: i32 = 1;
const VERDICT_DENY: i32 = 0;

#[derive(Clone, Copy)]
pub struct Destination {
    pub family: u8,
    pub protocol: u8,
    pub port_be: u16,
    pub ip: [u8; 16],
}

pub struct ConnectDecision {
    subject: Subject,
    managed: bool,
    pub outcome: HookEvalOutcome,
}

/// The map entries one connection can match, copied out so the evaluation sees one snapshot. A DNS
/// entry counts only for the cgroup that resolved the name, and only through that cgroup domain rule.
/// Explicit presence flags keep every field initialized so LLVM emits no undefined-register spills.
#[derive(Clone, Copy)]
struct EgressRecords {
    has_scope_rule: bool,
    scope_rule: NetScopePolicyValue,
    has_dns: bool,
    dns: DnsMapValue,
    has_domain_rule: bool,
    domain_rule: NetScopePolicyValue,
}

struct SkbReader<'a>(&'a SkBuffContext);

impl EgressRecords {
    #[inline(always)]
    const fn empty() -> Self {
        Self {
            has_scope_rule: false,
            scope_rule: EMPTY_NET_RULE,
            has_dns: false,
            dns: EMPTY_DNS_ENTRY,
            has_domain_rule: false,
            domain_rule: EMPTY_NET_RULE,
        }
    }

    #[inline(always)]
    fn read(cgroup_id: u64, dest: &Destination) -> Self {
        let mut records = Self::empty();
        // SAFETY: the value is copied out immediately; a concurrent update only yields a stale rule.
        if let Some(rule) = unsafe { NET_SCOPE_POLICY.get(&scope_key(cgroup_id, dest)) } {
            records.has_scope_rule = true;
            records.scope_rule = *rule;
            return records;
        }
        // SAFETY: the entry is copied out immediately; a concurrent update only yields a stale entry.
        if let Some(entry) = unsafe { DNS_MAP.get(&dns_key(cgroup_id, dest)) } {
            let domain_hash = entry.domain_hash;
            records.has_dns = true;
            records.dns = *entry;
            let key = DomainPolicyKey {
                cgroup_id,
                domain_hash,
            };
            // SAFETY: the value is copied out immediately; a concurrent update only yields a stale rule.
            if let Some(rule) = unsafe { DOMAIN_POLICY.get(&key) } {
                records.has_domain_rule = true;
                records.domain_rule = *rule;
            }
        }
        records
    }

    #[inline(always)]
    fn lookup(&self) -> EgressLookup<'_> {
        EgressLookup {
            dns: if self.has_dns { Some(&self.dns) } else { None },
            domain_rule: if self.has_domain_rule {
                Some(&self.domain_rule)
            } else {
                None
            },
            scope_rule: if self.has_scope_rule {
                Some(&self.scope_rule)
            } else {
                None
            },
        }
    }
}

impl PacketBytes for SkbReader<'_> {
    #[inline(always)]
    fn load_u8(&self, offset: usize) -> Option<u8> {
        self.0.load(offset).ok()
    }

    #[inline(always)]
    fn load_u16_be(&self, offset: usize) -> Option<u16> {
        let raw: [u8; 2] = self.0.load(offset).ok()?;
        Some(u16::from_be_bytes(raw))
    }

    #[inline(always)]
    fn load_port_be(&self, offset: usize) -> Option<u16> {
        let raw: [u8; 2] = self.0.load(offset).ok()?;
        Some(u16::from_ne_bytes(raw))
    }

    #[inline(always)]
    fn load_v4(&self, offset: usize) -> Option<[u8; 4]> {
        self.0.load(offset).ok()
    }

    #[inline(always)]
    fn load_v6(&self, offset: usize) -> Option<[u8; 16]> {
        self.0.load(offset).ok()
    }
}

#[cgroup_sock_addr(connect4)]
#[inline(always)]
pub fn cgroup_connect4(ctx: SockAddrContext) -> i32 {
    sock_addr_v4(&ctx)
}

#[cgroup_sock_addr(sendmsg4)]
#[inline(always)]
pub fn cgroup_sendmsg4(ctx: SockAddrContext) -> i32 {
    sock_addr_v4(&ctx)
}

#[cgroup_sock_addr(connect6)]
#[inline(always)]
pub fn cgroup_connect6(ctx: SockAddrContext) -> i32 {
    sock_addr_v6(&ctx)
}

#[cgroup_sock_addr(sendmsg6)]
#[inline(always)]
pub fn cgroup_sendmsg6(ctx: SockAddrContext) -> i32 {
    sock_addr_v6(&ctx)
}

#[cgroup_skb(egress)]
#[inline(always)]
pub fn cgroup_skb_egress(ctx: SkBuffContext) -> i32 {
    egress_backstop(&ctx)
}

#[inline(always)]
fn sock_addr_v4(ctx: &SockAddrContext) -> i32 {
    // SAFETY: the kernel passes a valid bpf_sock_addr for the whole program run.
    let (ip, port, protocol) = unsafe {
        let sa = &*ctx.sock_addr;
        (sa.user_ip4.to_ne_bytes(), sa.user_port, sa.protocol)
    };
    let dest = Destination {
        family: DNS_FAMILY_V4,
        protocol: protocol_byte(protocol),
        port_be: port_be(port),
        ip: DnsMapKey::from_v4(0, ip).ip,
    };
    connect_verdict(&dest)
}

#[inline(always)]
fn sock_addr_v6(ctx: &SockAddrContext) -> i32 {
    // SAFETY: the kernel passes a valid bpf_sock_addr for the whole program run.
    let (words, port, protocol) = unsafe {
        let sa = &*ctx.sock_addr;
        (sa.user_ip6, sa.user_port, sa.protocol)
    };
    let (family, ip) = canonicalize_v6_ip(ipv6_bytes(words));
    let dest = Destination {
        family,
        protocol: protocol_byte(protocol),
        port_be: port_be(port),
        ip,
    };
    connect_verdict(&dest)
}

#[inline(always)]
fn ipv6_bytes(words: [u32; 4]) -> [u8; 16] {
    let [
        [a0, a1, a2, a3],
        [b0, b1, b2, b3],
        [c0, c1, c2, c3],
        [d0, d1, d2, d3],
    ] = words.map(u32::to_ne_bytes);
    [
        a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3,
    ]
}

#[inline(always)]
fn connect_verdict(dest: &Destination) -> i32 {
    let subject = Subject::current();
    let lineage = current_cgroup_lineage(&subject);
    let decision = evaluate_connect(BpfProgramFamily::CgroupSock, subject, lineage, dest);
    report_connect(
        &decision,
        dest,
        NetOpKind::Connect,
        RingEventKind::NetConnect,
    );
    verdict_code(&decision.outcome)
}

#[inline(always)]
fn protocol_byte(raw: u32) -> u8 {
    u8::try_from(raw).unwrap_or(0)
}

#[inline(always)]
fn port_be(user_port: u32) -> u16 {
    u16::try_from(user_port & 0xffff).unwrap_or(0)
}

#[inline(always)]
pub fn evaluate_connect(
    family: BpfProgramFamily,
    subject: Subject,
    lineage: LineageLookup,
    dest: &Destination,
) -> ConnectDecision {
    let policy = MapPolicy::for_family(family);
    let entry_ref = lineage.as_ref();
    let needs_records = matches!(
        entry_ref,
        Some(entry) if entry.is_managed() && entry.state != LineageState::EscapedSuspect
    );
    let records = if needs_records {
        EgressRecords::read(subject.cgroup_id, dest)
    } else {
        EgressRecords::empty()
    };
    let outcome = evaluate_cgroup_connect(
        policy.mode(),
        entry_ref,
        &records.lookup(),
        false,
        session_overflowed(subject.cgroup_id),
        subject.now_ns,
    );
    ConnectDecision {
        managed: lineage.is_present(),
        subject,
        outcome,
    }
}

#[inline(always)]
pub fn report_connect(
    decision: &ConnectDecision,
    dest: &Destination,
    op: NetOpKind,
    kind: RingEventKind,
) {
    if is_reportable(decision.managed, &decision.outcome) {
        emit_net(&decision.subject, decision.outcome.verdict, dest, op, kind);
    }
}

#[inline(always)]
pub fn observe_bind(dest: &Destination) {
    let subject = Subject::current();
    if current_lineage(&subject).is_present() {
        emit_net(
            &subject,
            RingEventVerdict::Observed,
            dest,
            NetOpKind::Bind,
            RingEventKind::NetBind,
        );
    }
}

#[inline(always)]
fn egress_backstop(ctx: &SkBuffContext) -> i32 {
    // SAFETY: the context pointer is the live sk_buff the kernel handed to this program.
    let cgroup_id = unsafe { bpf_skb_cgroup_id(ctx.as_ptr().cast()) };
    // SAFETY: the marker is copied out immediately; a concurrent update only yields a stale value.
    let Some(marker_ref) = (unsafe { SESSION_CGROUPS.get(&cgroup_id) }) else {
        return VERDICT_ALLOW;
    };
    let marker = *marker_ref;
    let policy = MapPolicy::for_family(BpfProgramFamily::CgroupSock);
    let Some(parsed) = parse_ip_destination(&SkbReader(ctx)) else {
        let outcome = evaluate_cgroup_egress_unparseable(policy.mode());
        return verdict_code(&outcome);
    };
    let dest = Destination {
        family: parsed.family,
        protocol: parsed.protocol,
        port_be: parsed.port_be,
        ip: parsed.ip,
    };
    let records = EgressRecords::read(cgroup_id, &dest);
    let outcome = evaluate_cgroup_egress(
        policy.mode(),
        Some(&marker),
        &records.lookup(),
        // SAFETY: the helper takes no arguments.
        unsafe { bpf_ktime_get_ns() },
    );
    verdict_code(&outcome)
}

#[inline(always)]
fn scope_key(cgroup_id: u64, dest: &Destination) -> NetScopePolicyKey {
    NetScopePolicyKey::new(cgroup_id, dest.family, dest.protocol, dest.port_be, dest.ip)
}

#[inline(always)]
fn dns_key(cgroup_id: u64, dest: &Destination) -> DnsMapKey {
    DnsMapKey {
        cgroup_id,
        ip: dest.ip,
        family: dest.family,
        _pad: [0; 7],
    }
}

#[inline(always)]
fn verdict_code(outcome: &HookEvalOutcome) -> i32 {
    if outcome.verdict == RingEventVerdict::Denied {
        VERDICT_DENY
    } else {
        VERDICT_ALLOW
    }
}

#[inline(always)]
fn emit_net(
    subject: &Subject,
    verdict: RingEventVerdict,
    dest: &Destination,
    op: NetOpKind,
    kind: RingEventKind,
) {
    let family = if dest.family == DNS_FAMILY_V4 {
        AF_INET
    } else {
        AF_INET6
    };
    emit::net(
        subject,
        verdict,
        &NetEvent {
            kind,
            op,
            family,
            protocol: u16::from(dest.protocol),
            port: u16::from_be(dest.port_be),
            addr: wire_addr(dest),
        },
    );
}

#[inline(always)]
/// The frame carries an IPv4 address in its first four bytes, not as an IPv4-mapped IPv6 address.
fn wire_addr(dest: &Destination) -> [u8; 16] {
    if dest.family != DNS_FAMILY_V4 {
        return dest.ip;
    }
    let [.., a, b, c, d] = dest.ip;
    [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}
