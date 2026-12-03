// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_task,
    bpf_get_current_uid_gid, bpf_ktime_get_ns,
};
use grdr_sensor_linux_bpf::{
    BpfProgramFamily, EnforcementMode, ExpectationMapKey, ExpectationVerdict, HookEvalOutcome,
    IsolationScope, LineageSlot, LineageState, PROTECTED_INODE_FLAG_WATCH_READ,
    PROTECTED_INODE_FLAG_WRITE_PROTECT, PolicyView, ProcLineageEntry, ProtectedInodeKey,
    RingEventKind, RingEventVerdict, RingTaskIds, TaskNsIds,
    lineage::{detect_cgroup_escape, detect_namespace_escape},
};

use crate::kmem::layout;
use crate::maps::{
    EXPECTATION_MAP, HOOK_CONFIG, PROC_LINEAGE, PROTECTED_INODES, SELF_PROTECT, SESSION_OVERFLOW,
};

const EPERM: i32 = 1;

const ABSENT_ENTRY: ProcLineageEntry = ProcLineageEntry {
    tgid: 0,
    ppid: 0,
    root_agent_tgid: 0,
    session_hash: 0,
    cgroup_id: 0,
    ns: TaskNsIds::new(0, 0, 0, 0),
    state: LineageState::Unmanaged,
    isolation: IsolationScope::Host,
    generation: 0,
    verdict_cap: RingEventVerdict::Observed,
};

#[derive(Clone, Copy)]
pub struct LineageLookup {
    present: bool,
    pub entry: ProcLineageEntry,
}

impl LineageLookup {
    #[inline(always)]
    pub const fn absent() -> Self {
        Self {
            present: false,
            entry: ABSENT_ENTRY,
        }
    }

    #[inline(always)]
    pub const fn present(entry: ProcLineageEntry) -> Self {
        Self {
            present: true,
            entry,
        }
    }

    #[inline(always)]
    pub const fn is_present(&self) -> bool {
        self.present
    }

    #[inline(always)]
    pub const fn as_ref(&self) -> Option<&ProcLineageEntry> {
        if self.present {
            Some(&self.entry)
        } else {
            None
        }
    }
}

pub struct Subject {
    pub task: RingTaskIds,
    pub cgroup_id: u64,
    pub now_ns: u64,
}

pub struct MapPolicy {
    mode: EnforcementMode,
    protected_tgid: u32,
}

impl Subject {
    #[inline(always)]
    pub fn current() -> Self {
        let pid_tgid = bpf_get_current_pid_tgid();
        let uid_gid = bpf_get_current_uid_gid();
        Self {
            task: RingTaskIds {
                tgid: (pid_tgid >> 32) as u32,
                pid: pid_tgid as u32,
                uid: uid_gid as u32,
                gid: (uid_gid >> 32) as u32,
            },
            // SAFETY: both helpers take no arguments and are valid in every program type we load.
            cgroup_id: unsafe { bpf_get_current_cgroup_id() },
            now_ns: unsafe { bpf_ktime_get_ns() },
        }
    }
}

impl MapPolicy {
    #[inline(always)]
    pub fn for_family(family: BpfProgramFamily) -> Self {
        let config = HOOK_CONFIG.get(family as u32);
        Self {
            mode: config.map_or(EnforcementMode::Observe, |c| {
                EnforcementMode::from_u32(c.mode)
            }),
            protected_tgid: config.map_or(0, |c| c.protected_tgid),
        }
    }

    pub const fn mode(&self) -> EnforcementMode {
        self.mode
    }

    #[inline(always)]
    pub fn is_read_watched_inode(&self, dev: u64, ino: u64) -> bool {
        (self.protected_inode_flags(dev, ino) & PROTECTED_INODE_FLAG_WATCH_READ) != 0
    }

    #[inline(always)]
    fn protected_inode_flags(&self, dev: u64, ino: u64) -> u32 {
        if ino == 0 {
            return 0;
        }
        // SAFETY: the class bitmask is copied out immediately; a concurrent update only yields a stale mask.
        unsafe { PROTECTED_INODES.get(&ProtectedInodeKey { dev, ino }) }
            .copied()
            .unwrap_or(0)
    }

    #[inline(always)]
    pub fn lsm_return(outcome: &HookEvalOutcome) -> i32 {
        if outcome.verdict == RingEventVerdict::Denied {
            -EPERM
        } else {
            0
        }
    }
}

impl PolicyView for MapPolicy {
    #[inline(always)]
    fn mode(&self) -> EnforcementMode {
        self.mode
    }

    #[inline(always)]
    fn is_protected_tgid(&self, tgid: u32) -> bool {
        tgid != 0
            && (tgid == self.protected_tgid || SELF_PROTECT.get_ptr(&u64::from(tgid)).is_some())
    }

    #[inline(always)]
    fn session_lineage_overflow(&self, cgroup_id: u64) -> bool {
        session_overflowed(cgroup_id)
    }

    #[inline(always)]
    fn is_protected_target(&self, dev: u64, ino: u64, _path_hash: u64) -> bool {
        (self.protected_inode_flags(dev, ino) & PROTECTED_INODE_FLAG_WRITE_PROTECT) != 0
    }

    #[inline(always)]
    fn expectation(
        &self,
        session_hash: u64,
        kind: RingEventKind,
        target_hash: u64,
    ) -> Option<ExpectationVerdict> {
        let key = ExpectationMapKey::new(session_hash, kind, target_hash);
        // SAFETY: the value is copied out immediately; a concurrent update only yields a stale rule.
        let value = unsafe { EXPECTATION_MAP.get(&key) }?;
        Some(ExpectationVerdict {
            allow: value.allow != 0,
            expires_ns: value.expires_ns,
        })
    }
}

#[inline(always)]
/// A slot that no longer parses is treated as a sandbox escape, so corruption denies in enforce mode.
pub fn lineage_of(tgid: u32) -> LineageLookup {
    // SAFETY: the slot pointer is read immediately; a concurrent update only yields a stale entry.
    let Some(slot) = (unsafe { PROC_LINEAGE.get(&tgid) }) else {
        return LineageLookup::absent();
    };
    LineageLookup::present(slot.to_entry().unwrap_or(ProcLineageEntry {
        tgid,
        ppid: 0,
        root_agent_tgid: 0,
        session_hash: 0,
        cgroup_id: 0,
        ns: TaskNsIds::new(0, 0, 0, 0),
        state: LineageState::EscapedSuspect,
        isolation: IsolationScope::Host,
        generation: 0,
        verdict_cap: RingEventVerdict::Denied,
    }))
}

#[inline(always)]
pub fn session_overflowed(cgroup_id: u64) -> bool {
    cgroup_id != 0 && SESSION_OVERFLOW.get_ptr(&cgroup_id).is_some()
}

#[inline(always)]
/// The lineage table could not record a child of this session, so the session is degraded. Only
/// tasks in its cgroup are affected, and user space clears the mark with `session_overflow`.
pub fn flag_session_overflow(cgroup_id: u64, now_ns: u64) {
    if cgroup_id != 0 {
        let _ = SESSION_OVERFLOW.insert(&cgroup_id, &now_ns, 0);
    }
}

#[inline(always)]
/// The lineage of the running task. A sandboxed task that left its namespaces or cgroup since the
/// entry was recorded, or whose task/namespace structs cannot be read, is marked an escape here
/// so unshare, setns, and read failures never fail open.
pub fn current_lineage(subject: &Subject) -> LineageLookup {
    let mut lookup = lineage_of(subject.task.tgid);
    if !lookup.is_present() || lookup.entry.state != LineageState::ContainedSandbox {
        return lookup;
    }
    // SAFETY: the helper takes no arguments and returns the running task.
    let task = usize::try_from(unsafe { bpf_get_current_task() }).ok();
    let ns = layout()
        .zip(task)
        .and_then(|(layout, task)| layout.task_ns_ids(task));
    let escaped = match ns {
        Some(ns) => detect_namespace_escape(&lookup.entry, subject.cgroup_id, ns),
        None => true,
    };
    if escaped {
        lookup.entry.state = LineageState::EscapedSuspect;
        let _ = PROC_LINEAGE.insert(
            &lookup.entry.tgid,
            &LineageSlot::from_entry(&lookup.entry),
            0,
        );
    }
    lookup
}

#[inline(always)]
/// Lineage lookup with cgroup-escape detection for program types (such as `cgroup_sock_addr`)
/// that cannot call `bpf_probe_read_kernel` to read task namespace structs.
pub fn current_cgroup_lineage(subject: &Subject) -> LineageLookup {
    let mut lookup = lineage_of(subject.task.tgid);
    if !lookup.is_present() {
        return lookup;
    }
    if detect_cgroup_escape(&lookup.entry, subject.cgroup_id) {
        lookup.entry.state = LineageState::EscapedSuspect;
        let _ = PROC_LINEAGE.insert(
            &lookup.entry.tgid,
            &LineageSlot::from_entry(&lookup.entry),
            0,
        );
    }
    lookup
}

#[inline(always)]
pub fn is_reportable(managed: bool, outcome: &HookEvalOutcome) -> bool {
    managed || outcome.verdict != RingEventVerdict::Observed
}
