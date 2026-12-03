// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::abi::maps::{EnforcementMode, LineageState, inode_expectation_hash};
use crate::abi::wire::{RingEventKind, RingEventVerdict};
use crate::hooks::{HookAuditReason, HookDecision, HookEvalOutcome};
use crate::lineage::ProcLineageEntry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectationVerdict {
    pub allow: bool,
    pub expires_ns: u64,
}

/// Read access to the policy tables, implemented by the in-memory reference model and by the
/// kernel maps, so one set of decision functions serves both.
pub trait PolicyView {
    fn mode(&self) -> EnforcementMode;
    fn is_protected_tgid(&self, tgid: u32) -> bool;
    fn session_lineage_overflow(&self, cgroup_id: u64) -> bool;
    fn is_protected_target(&self, dev: u64, ino: u64, path_hash: u64) -> bool;
    fn expectation(
        &self,
        session_hash: u64,
        kind: RingEventKind,
        target_hash: u64,
    ) -> Option<ExpectationVerdict>;
}

#[inline(always)]
const fn is_escaped_suspect(lineage: Option<&ProcLineageEntry>) -> bool {
    matches!(
        lineage,
        Some(entry) if matches!(entry.state, LineageState::EscapedSuspect)
    )
}

#[inline(always)]
const fn allowed_by_default() -> HookEvalOutcome {
    HookEvalOutcome {
        decision: HookDecision::Allow,
        reason: HookAuditReason::DefaultPolicy,
        verdict: RingEventVerdict::Observed,
    }
}

#[inline(always)]
fn apply_mode(
    mode: EnforcementMode,
    decision: HookDecision,
    reason: HookAuditReason,
) -> HookEvalOutcome {
    match (mode, decision) {
        (EnforcementMode::Enforce, HookDecision::Deny | HookDecision::TamperDeny) => {
            HookEvalOutcome {
                decision,
                reason,
                verdict: RingEventVerdict::Denied,
            }
        }
        (EnforcementMode::Enforce, HookDecision::Allow) => HookEvalOutcome {
            decision,
            reason,
            verdict: RingEventVerdict::Allowed,
        },
        (EnforcementMode::Enforce, HookDecision::Observe) => HookEvalOutcome {
            decision: HookDecision::Observe,
            reason,
            verdict: RingEventVerdict::Observed,
        },
        (EnforcementMode::Observe | EnforcementMode::DegradedTracepoint, _) => HookEvalOutcome {
            decision: HookDecision::Observe,
            reason,
            verdict: RingEventVerdict::AuditOnly,
        },
    }
}

#[inline(always)]
fn unmanaged_outcome(view: &impl PolicyView, cgroup_id: u64) -> HookEvalOutcome {
    if view.session_lineage_overflow(cgroup_id) {
        return apply_mode(
            view.mode(),
            HookDecision::Deny,
            HookAuditReason::LineageOverflow,
        );
    }
    allowed_by_default()
}

#[inline(always)]
fn escape_outcome(view: &impl PolicyView) -> HookEvalOutcome {
    apply_mode(
        view.mode(),
        HookDecision::Deny,
        HookAuditReason::SandboxEscapeBlocked,
    )
}

#[inline(always)]
fn evaluate_expectation(
    view: &impl PolicyView,
    lineage: Option<&ProcLineageEntry>,
    cgroup_id: u64,
    kind: RingEventKind,
    target_hash: u64,
    now_ns: u64,
) -> HookEvalOutcome {
    let Some(entry) = lineage.filter(|entry| entry.is_managed()) else {
        return unmanaged_outcome(view, cgroup_id);
    };
    let mode = view.mode();
    let Some(rule) = view.expectation(entry.session_hash, kind, target_hash) else {
        return apply_mode(mode, HookDecision::Observe, HookAuditReason::DefaultPolicy);
    };
    if now_ns > rule.expires_ns {
        return apply_mode(
            mode,
            HookDecision::Deny,
            HookAuditReason::ExpectationExpired,
        );
    }
    if rule.allow {
        return HookEvalOutcome {
            decision: HookDecision::Allow,
            reason: HookAuditReason::ExplicitExpectationAllow,
            verdict: RingEventVerdict::Allowed,
        };
    }
    apply_mode(
        mode,
        HookDecision::Deny,
        HookAuditReason::ExplicitExpectationDeny,
    )
}

/// The file an open reaches: its device and inode, or the hash of its path when the inode is not
/// known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileTarget {
    pub dev: u64,
    pub ino: u64,
    pub path_hash: u64,
}

#[inline(always)]
pub fn evaluate_file_open(
    view: &impl PolicyView,
    lineage: Option<&ProcLineageEntry>,
    cgroup_id: u64,
    target: FileTarget,
    write_intent: bool,
    now_ns: u64,
) -> HookEvalOutcome {
    let FileTarget {
        dev,
        ino,
        path_hash,
    } = target;
    let managed_read = lineage.is_some_and(ProcLineageEntry::is_managed);
    if (write_intent || managed_read) && view.is_protected_target(dev, ino, path_hash) {
        return apply_mode(
            view.mode(),
            HookDecision::TamperDeny,
            HookAuditReason::SelfProtectControlPath,
        );
    }
    if is_escaped_suspect(lineage) {
        return escape_outcome(view);
    }
    let target_hash = if ino != 0 {
        inode_expectation_hash(dev, ino)
    } else {
        path_hash
    };
    evaluate_expectation(
        view,
        lineage,
        cgroup_id,
        RingEventKind::FileOpen,
        target_hash,
        now_ns,
    )
}

#[inline(always)]
pub fn evaluate_execve(
    view: &impl PolicyView,
    lineage: Option<&ProcLineageEntry>,
    cgroup_id: u64,
    executable_hash: u64,
    now_ns: u64,
) -> HookEvalOutcome {
    if is_escaped_suspect(lineage) {
        return escape_outcome(view);
    }
    evaluate_expectation(
        view,
        lineage,
        cgroup_id,
        RingEventKind::Execve,
        executable_hash,
        now_ns,
    )
}

#[inline(always)]
pub fn evaluate_net_connect(
    view: &impl PolicyView,
    lineage: Option<&ProcLineageEntry>,
    cgroup_id: u64,
    endpoint_hash: u64,
    now_ns: u64,
) -> HookEvalOutcome {
    if is_escaped_suspect(lineage) {
        return escape_outcome(view);
    }
    evaluate_expectation(
        view,
        lineage,
        cgroup_id,
        RingEventKind::NetConnect,
        endpoint_hash,
        now_ns,
    )
}

#[inline(always)]
pub fn evaluate_ptrace(
    view: &impl PolicyView,
    lineage: Option<&ProcLineageEntry>,
    cgroup_id: u64,
    target_tgid: u32,
    now_ns: u64,
) -> HookEvalOutcome {
    if view.is_protected_tgid(target_tgid) {
        return apply_mode(
            view.mode(),
            HookDecision::TamperDeny,
            HookAuditReason::SelfProtectGuardrailsPid,
        );
    }
    if is_escaped_suspect(lineage) {
        return escape_outcome(view);
    }
    evaluate_expectation(
        view,
        lineage,
        cgroup_id,
        RingEventKind::TaskPtrace,
        u64::from(target_tgid),
        now_ns,
    )
}

#[inline(always)]
pub fn evaluate_bpf_or_module_op(
    view: &impl PolicyView,
    lineage: Option<&ProcLineageEntry>,
    cgroup_id: u64,
    is_module_load: bool,
) -> HookEvalOutcome {
    if is_escaped_suspect(lineage) {
        return escape_outcome(view);
    }
    if lineage.is_none_or(|entry| !entry.is_managed()) {
        return unmanaged_outcome(view, cgroup_id);
    }
    let reason = if is_module_load {
        HookAuditReason::KernelModuleBlocked
    } else {
        HookAuditReason::BpfTamperBlocked
    };
    apply_mode(view.mode(), HookDecision::TamperDeny, reason)
}
