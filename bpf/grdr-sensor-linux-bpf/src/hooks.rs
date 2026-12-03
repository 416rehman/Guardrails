// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::abi::maps::{EnforcementMode, fnv1a_64};
use crate::abi::wire::{RingEventKind, RingEventVerdict};
use crate::evaluate::{self, ExpectationVerdict, FileTarget, PolicyView};
use crate::lineage::ProcLineageEntry;

pub const MAX_EXPECTATIONS: usize = 64;
pub const MAX_PROTECTED_PATHS: usize = 32;
pub const MAX_OVERFLOW_SESSIONS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HookDecision {
    Allow = 0,
    Observe = 1,
    Deny = 2,
    TamperDeny = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HookAuditReason {
    None = 0,
    DefaultPolicy = 1,
    ExplicitExpectationAllow = 2,
    ExplicitExpectationDeny = 3,
    ExpectationExpired = 4,
    SelfProtectGuardrailsPid = 5,
    SelfProtectControlPath = 6,
    BpfTamperBlocked = 7,
    KernelModuleBlocked = 8,
    SandboxEscapeBlocked = 9,
    LineageOverflow = 10,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ExpectationKey {
    pub session_hash: u64,
    pub kind: RingEventKind,
    pub target_hash: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ExpectationRule {
    pub key: ExpectationKey,
    pub allow: bool,
    pub expires_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookEvalOutcome {
    pub decision: HookDecision,
    pub reason: HookAuditReason,
    pub verdict: RingEventVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPolicyState<const E: usize = MAX_EXPECTATIONS, const P: usize = MAX_PROTECTED_PATHS>
{
    pub mode: EnforcementMode,
    pub protected_grdr_tgid: u32,
    overflow_cgroups: [u64; MAX_OVERFLOW_SESSIONS],
    expectations: [Option<ExpectationRule>; E],
    protected_path_hashes: [Option<u64>; P],
    protected_inodes: [Option<(u64, u64)>; P],
}

impl<const E: usize, const P: usize> HookPolicyState<E, P> {
    pub const fn new(mode: EnforcementMode, protected_grdr_tgid: u32) -> Self {
        Self {
            mode,
            protected_grdr_tgid,
            overflow_cgroups: [0; MAX_OVERFLOW_SESSIONS],
            expectations: [None; E],
            protected_path_hashes: [None; P],
            protected_inodes: [None; P],
        }
    }

    /// Marks or clears the session whose cgroup is `cgroup_id` as having an untracked child.
    /// Returns false when marking and every slot is taken.
    pub fn set_session_lineage_overflow(&mut self, cgroup_id: u64, overflow: bool) -> bool {
        if cgroup_id == 0 {
            return false;
        }
        if !overflow {
            for slot in &mut self.overflow_cgroups {
                if *slot == cgroup_id {
                    *slot = 0;
                }
            }
            return true;
        }
        if self.overflow_cgroups.contains(&cgroup_id) {
            return true;
        }
        match self.overflow_cgroups.iter_mut().find(|slot| **slot == 0) {
            Some(slot) => {
                *slot = cgroup_id;
                true
            }
            None => false,
        }
    }

    pub fn protect_inode(&mut self, dev: u64, ino: u64) -> bool {
        if ino == 0 {
            return false;
        }
        for slot in &mut self.protected_inodes {
            if let Some(existing) = slot
                && *existing == (dev, ino)
            {
                return true;
            }
        }
        for slot in &mut self.protected_inodes {
            if slot.is_none() {
                *slot = Some((dev, ino));
                return true;
            }
        }
        false
    }

    pub fn install_expectation(&mut self, rule: ExpectationRule) -> bool {
        for slot in &mut self.expectations {
            if let Some(existing) = slot
                && existing.key == rule.key
            {
                *existing = rule;
                return true;
            }
        }
        for slot in &mut self.expectations {
            if slot.is_none() {
                *slot = Some(rule);
                return true;
            }
        }
        false
    }

    pub fn protect_path(&mut self, path: &[u8]) -> bool {
        let hash = fnv1a_64(path);
        for slot in &mut self.protected_path_hashes {
            if let Some(existing) = slot
                && *existing == hash
            {
                return true;
            }
        }
        for slot in &mut self.protected_path_hashes {
            if slot.is_none() {
                *slot = Some(hash);
                return true;
            }
        }
        false
    }

    pub fn evaluate_file_open(
        &self,
        lineage: Option<&ProcLineageEntry>,
        cgroup_id: u64,
        path: &[u8],
        write_intent: bool,
        now_ns: u64,
    ) -> HookEvalOutcome {
        self.evaluate_file_open_with_inode(lineage, cgroup_id, (0, 0), path, write_intent, now_ns)
    }

    pub fn evaluate_file_open_with_inode(
        &self,
        lineage: Option<&ProcLineageEntry>,
        cgroup_id: u64,
        (dev, ino): (u64, u64),
        path: &[u8],
        write_intent: bool,
        now_ns: u64,
    ) -> HookEvalOutcome {
        let target = FileTarget {
            dev,
            ino,
            path_hash: fnv1a_64(path),
        };
        evaluate::evaluate_file_open(self, lineage, cgroup_id, target, write_intent, now_ns)
    }

    pub fn evaluate_execve(
        &self,
        lineage: Option<&ProcLineageEntry>,
        cgroup_id: u64,
        executable_path: &[u8],
        now_ns: u64,
    ) -> HookEvalOutcome {
        evaluate::evaluate_execve(self, lineage, cgroup_id, fnv1a_64(executable_path), now_ns)
    }

    pub fn evaluate_net_connect(
        &self,
        lineage: Option<&ProcLineageEntry>,
        cgroup_id: u64,
        endpoint_key: &[u8],
        now_ns: u64,
    ) -> HookEvalOutcome {
        evaluate::evaluate_net_connect(self, lineage, cgroup_id, fnv1a_64(endpoint_key), now_ns)
    }

    pub fn evaluate_ptrace(
        &self,
        lineage: Option<&ProcLineageEntry>,
        cgroup_id: u64,
        target_tgid: u32,
        now_ns: u64,
    ) -> HookEvalOutcome {
        evaluate::evaluate_ptrace(self, lineage, cgroup_id, target_tgid, now_ns)
    }

    pub fn evaluate_bpf_or_module_op(
        &self,
        lineage: Option<&ProcLineageEntry>,
        cgroup_id: u64,
        is_module_load: bool,
    ) -> HookEvalOutcome {
        evaluate::evaluate_bpf_or_module_op(self, lineage, cgroup_id, is_module_load)
    }
}

impl<const E: usize, const P: usize> PolicyView for HookPolicyState<E, P> {
    fn mode(&self) -> EnforcementMode {
        self.mode
    }

    fn is_protected_tgid(&self, tgid: u32) -> bool {
        self.protected_grdr_tgid != 0 && tgid == self.protected_grdr_tgid
    }

    fn session_lineage_overflow(&self, cgroup_id: u64) -> bool {
        cgroup_id != 0 && self.overflow_cgroups.contains(&cgroup_id)
    }

    fn is_protected_target(&self, dev: u64, ino: u64, path_hash: u64) -> bool {
        let inode_hit = ino != 0
            && self
                .protected_inodes
                .iter()
                .flatten()
                .any(|entry| *entry == (dev, ino));
        inode_hit
            || self
                .protected_path_hashes
                .iter()
                .flatten()
                .any(|hash| *hash == path_hash)
    }

    fn expectation(
        &self,
        session_hash: u64,
        kind: RingEventKind,
        target_hash: u64,
    ) -> Option<ExpectationVerdict> {
        self.expectations
            .iter()
            .flatten()
            .find(|rule| {
                rule.key.session_hash == session_hash
                    && rule.key.kind == kind
                    && rule.key.target_hash == target_hash
            })
            .map(|rule| ExpectationVerdict {
                allow: rule.allow,
                expires_ns: rule.expires_ns,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::maps::{IsolationScope, LineageState, TaskNsIds};
    use crate::hooks_inventory::{BpfAttachKind, BpfMapKind, hook_inventory, map_inventory};

    fn sample_lineage(state: LineageState) -> ProcLineageEntry {
        ProcLineageEntry {
            tgid: 1200,
            ppid: 1000,
            root_agent_tgid: 1000,
            session_hash: 0x55AA,
            cgroup_id: 90,
            ns: TaskNsIds::new(1, 2, 3, 4),
            state,
            isolation: IsolationScope::Host,
            generation: 1,
            verdict_cap: RingEventVerdict::Denied,
        }
    }

    #[test]
    fn inventory_covers_five_channels_lsm_raw_tracepoint_and_cgroup_hooks() {
        let hooks = hook_inventory();
        assert!(hooks.iter().any(|h| matches!(h.attach, BpfAttachKind::Lsm)));
        assert!(
            hooks
                .iter()
                .any(|h| matches!(h.attach, BpfAttachKind::RawTracepoint))
        );
        assert!(
            hooks
                .iter()
                .any(|h| matches!(h.attach, BpfAttachKind::CgroupSockAddr))
        );
        let maps = map_inventory();
        assert_eq!(
            maps.iter()
                .filter(|m| matches!(m.kind, BpfMapKind::RingBuf))
                .count(),
            5
        );
        assert!(maps.iter().any(|m| m.name == "proc_lineage"));
        assert!(maps.iter().any(|m| m.name == "expectation_map"));
    }

    #[test]
    fn enforces_self_protection_expiry_and_observe_degradation() {
        let mut policy: HookPolicyState<8, 4> = HookPolicyState::new(EnforcementMode::Enforce, 777);
        assert!(policy.protect_path(b"/etc/grdr/guardrails.toml"));
        assert!(policy.install_expectation(ExpectationRule {
            key: ExpectationKey {
                session_hash: 0x55AA,
                kind: RingEventKind::FileOpen,
                target_hash: fnv1a_64(b"/workspace/README.md"),
            },
            allow: true,
            expires_ns: 500,
        }));

        let managed = sample_lineage(LineageState::TrackedChild);
        let allowed =
            policy.evaluate_file_open(Some(&managed), 90, b"/workspace/README.md", true, 400);
        assert_eq!(allowed.verdict, RingEventVerdict::Allowed);

        let expired =
            policy.evaluate_file_open(Some(&managed), 90, b"/workspace/README.md", true, 501);
        assert_eq!(expired.reason, HookAuditReason::ExpectationExpired);
        assert_eq!(expired.verdict, RingEventVerdict::Denied);

        let tamper_file =
            policy.evaluate_file_open(Some(&managed), 90, b"/etc/grdr/guardrails.toml", true, 400);
        assert_eq!(tamper_file.reason, HookAuditReason::SelfProtectControlPath);
        assert_eq!(tamper_file.decision, HookDecision::TamperDeny);

        let tamper_ptrace = policy.evaluate_ptrace(Some(&managed), 90, 777, 400);
        assert_eq!(
            tamper_ptrace.reason,
            HookAuditReason::SelfProtectGuardrailsPid
        );
        assert_eq!(tamper_ptrace.verdict, RingEventVerdict::Denied);

        let escaped = sample_lineage(LineageState::EscapedSuspect);
        let exec_escape = policy.evaluate_execve(Some(&escaped), 90, b"/bin/sh", 400);
        assert_eq!(exec_escape.reason, HookAuditReason::SandboxEscapeBlocked);
        assert_eq!(exec_escape.verdict, RingEventVerdict::Denied);

        let observe = HookPolicyState::<4, 2>::new(EnforcementMode::DegradedTracepoint, 777);
        let degraded = observe.evaluate_bpf_or_module_op(Some(&managed), 90, false);
        assert_eq!(degraded.verdict, RingEventVerdict::AuditOnly);
        assert_eq!(degraded.reason, HookAuditReason::BpfTamperBlocked);
    }

    #[test]
    fn denies_escaped_suspect_across_all_hooks_protects_inode_and_fails_closed_on_overflow() {
        let mut policy: HookPolicyState<8, 4> = HookPolicyState::new(EnforcementMode::Enforce, 777);
        assert!(policy.protect_inode(8, 999_001));
        assert!(!policy.protect_inode(8, 0));

        let escaped = sample_lineage(LineageState::EscapedSuspect);
        for outcome in [
            policy.evaluate_file_open_with_inode(
                Some(&escaped),
                90,
                (8, 42),
                b"/workspace/ok.txt",
                false,
                10,
            ),
            policy.evaluate_ptrace(Some(&escaped), 90, 1234, 10),
            policy.evaluate_net_connect(Some(&escaped), 90, b"1.2.3.4:443", 10),
            policy.evaluate_bpf_or_module_op(Some(&escaped), 90, false),
        ] {
            assert_eq!(outcome.verdict, RingEventVerdict::Denied);
            assert_eq!(outcome.reason, HookAuditReason::SandboxEscapeBlocked);
        }

        let managed = sample_lineage(LineageState::ContainedSandbox);
        let inode_tamper = policy.evaluate_file_open_with_inode(
            Some(&managed),
            90,
            (8, 999_001),
            b"/tmp/hardlink_alias",
            true,
            10,
        );
        assert_eq!(inode_tamper.decision, HookDecision::TamperDeny);
        assert_eq!(inode_tamper.reason, HookAuditReason::SelfProtectControlPath);

        let protected_read = policy.evaluate_file_open_with_inode(
            Some(&managed),
            90,
            (8, 999_001),
            b"/tmp/hardlink_alias",
            false,
            10,
        );
        assert_eq!(protected_read.verdict, RingEventVerdict::Denied);
        assert_eq!(
            protected_read.reason,
            HookAuditReason::SelfProtectControlPath
        );

        assert_eq!(
            policy
                .evaluate_file_open(None, 90, b"/workspace/unmanaged.txt", false, 10)
                .verdict,
            RingEventVerdict::Observed
        );
        assert!(policy.set_session_lineage_overflow(90, true));
        let overflow_file =
            policy.evaluate_file_open(None, 90, b"/workspace/unmanaged.txt", false, 10);
        assert_eq!(overflow_file.verdict, RingEventVerdict::Denied);
        assert_eq!(overflow_file.reason, HookAuditReason::LineageOverflow);
        let overflow_bpf = policy.evaluate_bpf_or_module_op(None, 90, true);
        assert_eq!(overflow_bpf.verdict, RingEventVerdict::Denied);
        assert_eq!(overflow_bpf.reason, HookAuditReason::LineageOverflow);
    }

    #[test]
    fn a_full_lineage_table_degrades_only_the_session_it_happened_in() {
        let mut policy: HookPolicyState<8, 4> = HookPolicyState::new(EnforcementMode::Enforce, 777);
        assert!(policy.set_session_lineage_overflow(90, true));

        let in_session = policy.evaluate_file_open(None, 90, b"/workspace/a.txt", false, 10);
        assert_eq!(in_session.verdict, RingEventVerdict::Denied);
        let elsewhere = policy.evaluate_file_open(None, 91, b"/home/user/b.txt", false, 10);
        assert_eq!(elsewhere.verdict, RingEventVerdict::Observed);
        let host_process = policy.evaluate_execve(None, 0, b"/usr/bin/ls", 10);
        assert_eq!(host_process.verdict, RingEventVerdict::Observed);

        assert!(policy.set_session_lineage_overflow(90, false));
        let cleared = policy.evaluate_file_open(None, 90, b"/workspace/a.txt", false, 10);
        assert_eq!(cleared.verdict, RingEventVerdict::Observed);
    }

    #[test]
    fn the_overflow_marks_are_bounded_and_ignore_the_unset_cgroup() {
        let mut policy: HookPolicyState<8, 4> = HookPolicyState::new(EnforcementMode::Enforce, 777);
        assert!(!policy.set_session_lineage_overflow(0, true));
        for cgroup in 1..=u64::try_from(MAX_OVERFLOW_SESSIONS).unwrap_or(0) {
            assert!(policy.set_session_lineage_overflow(cgroup, true));
        }
        assert!(!policy.set_session_lineage_overflow(1_000, true));
        assert!(policy.set_session_lineage_overflow(1, false));
        assert!(policy.set_session_lineage_overflow(1_000, true));
    }
}
