// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::abi::maps::{
    DnsMapValue, EnforcementMode, LineageState, NET_POLICY_FLAG_ALLOW, NET_POLICY_FLAG_PROXY_ONLY,
    NetScopePolicyValue,
};
use crate::abi::wire::RingEventVerdict;
use crate::hooks::{HookAuditReason, HookDecision, HookEvalOutcome};
use crate::lineage::ProcLineageEntry;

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
pub fn evaluate_cgroup_connect(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
    lookup: &EgressLookup<'_>,
    is_loopback_proxy: bool,
    now_ns: u64,
) -> HookEvalOutcome {
    if lineage.is_none() {
        return HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        };
    }

    if let Some(entry) = lineage
        && entry.state == LineageState::EscapedSuspect
    {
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
pub fn evaluate_ipc_edge(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
    kind: IpcEdgeKind,
    target_tgid: u32,
    protected_grdr_tgid: u32,
    is_allowed_broker_socket: bool,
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
    if lineage.is_none() {
        return HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        };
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
        );
        assert_eq!(docker_escape.verdict, RingEventVerdict::Denied);
    }
}
