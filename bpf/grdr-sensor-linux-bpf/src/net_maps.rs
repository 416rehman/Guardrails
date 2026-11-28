// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::hooks::{EnforcementMode, HookAuditReason, HookDecision, HookEvalOutcome};
use crate::lineage::ProcLineageEntry;
use crate::wire::RingEventVerdict;

pub const DNS_FAMILY_V4: u8 = 4;
pub const DNS_FAMILY_V6: u8 = 6;
pub const NET_POLICY_FLAG_ALLOW: u8 = 1 << 0;
pub const NET_POLICY_FLAG_PROXY_ONLY: u8 = 1 << 1;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct HookConfigMapValue {
    pub mode: u32,
    pub protected_tgid: u32,
    pub hold_timeout_ms: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct HookConfigKey {
    pub index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ProtectedPathKey {
    pub hash_or_ino: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SelfProtectKey {
    pub target_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BrokerSocketKey {
    pub socket_id: u64,
}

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

const _: () = assert!(core::mem::size_of::<DnsMapKey>() == 24);
const _: () = assert!(core::mem::size_of::<DnsMapValue>() == 32);
const _: () = assert!(core::mem::size_of::<NetScopePolicyKey>() == 32);
const _: () = assert!(core::mem::size_of::<NetScopePolicyValue>() == 16);
const _: () = assert!(core::mem::size_of::<HookConfigMapValue>() == 16);
const _: () = assert!(core::mem::size_of::<HookConfigKey>() == 4);
const _: () = assert!(core::mem::size_of::<ProtectedPathKey>() == 8);
const _: () = assert!(core::mem::size_of::<SelfProtectKey>() == 8);
const _: () = assert!(core::mem::size_of::<BrokerSocketKey>() == 8);
const _: () = assert!(core::mem::offset_of!(DnsMapValue, flags) == 24);
const _: () = assert!(core::mem::offset_of!(NetScopePolicyValue, verdict_flags) == 0);
const _: () = assert!(core::mem::offset_of!(NetScopePolicyValue, audit_only) == 1);
const _: () = assert!(core::mem::offset_of!(HookConfigMapValue, mode) == 0);

impl DnsMapKey {
    pub const fn from_v4(addr: [u8; 4]) -> Self {
        Self {
            ip: [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, addr[0], addr[1], addr[2], addr[3],
            ],
            family: DNS_FAMILY_V4,
            _pad: [0; 7],
        }
    }

    pub const fn from_v6(addr: [u8; 16]) -> Self {
        Self {
            ip: addr,
            family: DNS_FAMILY_V6,
            _pad: [0; 7],
        }
    }
}

pub fn evaluate_cgroup_connect(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
    dns_entry: Option<&DnsMapValue>,
    scope_rule: Option<&NetScopePolicyValue>,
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
        && entry.state == crate::lineage::LineageState::EscapedSuspect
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

    if let Some(rule) = scope_rule {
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
        return enforce_or_audit(mode, HookAuditReason::ExplicitExpectationDeny);
    }

    if let Some(dns) = dns_entry
        && (dns.expires_ns == 0 || now_ns <= dns.expires_ns)
        && dns.domain_hash != 0
    {
        return HookEvalOutcome {
            decision: HookDecision::Allow,
            reason: HookAuditReason::ExplicitExpectationAllow,
            verdict: RingEventVerdict::Allowed,
        };
    }

    enforce_or_audit(mode, HookAuditReason::DefaultPolicy)
}

pub fn evaluate_uring_guard(
    mode: EnforcementMode,
    lineage: Option<&ProcLineageEntry>,
    op: UringOpClass,
    lineage_overflow: bool,
) -> HookEvalOutcome {
    if lineage_overflow {
        return enforce_or_audit(mode, HookAuditReason::LineageOverflow);
    }
    let Some(entry) = lineage else {
        return HookEvalOutcome {
            decision: HookDecision::Observe,
            reason: HookAuditReason::DefaultPolicy,
            verdict: RingEventVerdict::Observed,
        };
    };
    if entry.state == crate::lineage::LineageState::EscapedSuspect {
        return enforce_or_audit(mode, HookAuditReason::SandboxEscapeBlocked);
    }
    match op {
        UringOpClass::Cmd | UringOpClass::OpenAt | UringOpClass::SocketConnect
            if entry.state == crate::lineage::LineageState::ContainedSandbox =>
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
    use crate::lineage::{IsolationScope, LineageState, TaskNsIds};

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

    #[test]
    fn cgroup_connect_permits_proxy_loopback_and_denies_proxy_only_bypass() {
        let entry = contained_entry();
        let allow_proxy = evaluate_cgroup_connect(
            EnforcementMode::Enforce,
            Some(&entry),
            None,
            None,
            true,
            100,
        );
        assert_eq!(allow_proxy.verdict, RingEventVerdict::Allowed);

        let deny_rule = NetScopePolicyValue {
            verdict_flags: NET_POLICY_FLAG_PROXY_ONLY,
            audit_only: 0,
            _pad: [0; 2],
            reserved: 0,
            expires_ns: 500,
        };
        let blocked = evaluate_cgroup_connect(
            EnforcementMode::Enforce,
            Some(&entry),
            None,
            Some(&deny_rule),
            false,
            100,
        );
        assert_eq!(blocked.verdict, RingEventVerdict::Denied);
        assert_eq!(blocked.reason, HookAuditReason::ExplicitExpectationDeny);

        let valid_dns = DnsMapValue {
            domain_hash: 99,
            cgroup_id: 42,
            expires_ns: 200,
            flags: 0,
            _pad: 0,
        };
        assert_eq!(
            evaluate_cgroup_connect(
                EnforcementMode::Enforce,
                Some(&entry),
                Some(&valid_dns),
                None,
                false,
                150
            )
            .verdict,
            RingEventVerdict::Allowed
        );
        assert_eq!(
            evaluate_cgroup_connect(
                EnforcementMode::Enforce,
                Some(&entry),
                Some(&valid_dns),
                None,
                false,
                250
            )
            .verdict,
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
