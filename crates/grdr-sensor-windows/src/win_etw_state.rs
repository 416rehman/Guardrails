// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use crate::win_etw_exits::{ExitRings, ExitTime, RetireClock};
use crate::win_etw_handles::{ExitEvidence, ProcessHandles};
use crate::win_etw_lineage::LineageMember;
use crate::win_etw_rebuild::{Ancestor, SnapshotProcess, closure_in_snapshot};
use crate::win_process::WindowsProcessKey;

pub(crate) type MemberMap = BTreeMap<WindowsProcessKey, LineageMember>;

/// `Saturated` holds the descendants the full table refused, so they and their children stay
/// included until each has exited. `Unaccounted` means even that set overflowed, or coverage
/// was lost some other way: refused entries are still kept and consulted, but some descendants
/// are unknown, so every process stays included until `rebuild_from_snapshot` finds them again,
/// which counts every process created since the first one that was lost.
#[derive(Debug)]
pub(crate) enum LineageMode {
    Tracking,
    Saturated {
        refused: MemberMap,
    },
    Unaccounted {
        refused: MemberMap,
        /// Creation time of the first descendant that could not be kept: every process created
        /// at or after it may be an unrecorded descendant.
        since_100ns: u64,
    },
}

#[derive(Debug)]
pub(crate) struct LineageState {
    pub(crate) members: MemberMap,
    pub(crate) exits: ExitRings,
    /// Explicit roots with their exit time once seen, so a rebuild can find children of a root
    /// that exited while the table was overflowing.
    pub(crate) roots: BTreeMap<WindowsProcessKey, Option<u64>>,
    pub(crate) mode: LineageMode,
    /// A handle for every live member and refused entry, so no lifetime comes from an event.
    pub(crate) handles: Box<dyn ProcessHandles>,
}

pub(crate) fn pid_bounds(pid: u32) -> RangeInclusive<WindowsProcessKey> {
    WindowsProcessKey {
        pid,
        creation_time_100ns: 0,
    }..=WindowsProcessKey {
        pid,
        creation_time_100ns: u64::MAX,
    }
}

fn live_member_at(map: &MemberMap, pid: u32, event_ts_100ns: u64) -> Option<&LineageMember> {
    map.range(pid_bounds(pid))
        .rev()
        .find(|(key, _)| event_ts_100ns == 0 || key.creation_time_100ns <= event_ts_100ns)
        .map(|(_, member)| member)
}

impl LineageState {
    pub(crate) fn new(handles: Box<dyn ProcessHandles>) -> Self {
        Self {
            members: MemberMap::new(),
            exits: ExitRings::default(),
            roots: BTreeMap::new(),
            mode: LineageMode::Tracking,
            handles,
        }
    }

    pub(crate) fn refused(&self) -> Option<&MemberMap> {
        match &self.mode {
            LineageMode::Saturated { refused } | LineageMode::Unaccounted { refused, .. } => {
                Some(refused)
            }
            LineageMode::Tracking => None,
        }
    }

    fn refused_mut(&mut self) -> Option<&mut MemberMap> {
        match &mut self.mode {
            LineageMode::Saturated { refused } | LineageMode::Unaccounted { refused, .. } => {
                Some(refused)
            }
            LineageMode::Tracking => None,
        }
    }

    pub(crate) fn is_unaccounted(&self) -> bool {
        matches!(self.mode, LineageMode::Unaccounted { .. })
    }

    pub(crate) fn live_keys_of(&self, pid: u32) -> Vec<WindowsProcessKey> {
        let refused = self
            .refused()
            .into_iter()
            .flat_map(|map| map.range(pid_bounds(pid)));
        self.members
            .range(pid_bounds(pid))
            .chain(refused)
            .map(|(key, _)| *key)
            .collect()
    }

    pub(crate) fn includes_every_process(&self) -> bool {
        !matches!(self.mode, LineageMode::Tracking)
    }

    pub(crate) fn member_at(&self, pid: u32, event_ts_100ns: u64) -> Option<&LineageMember> {
        live_member_at(&self.members, pid, event_ts_100ns)
            .or_else(|| {
                self.refused()
                    .and_then(|refused| live_member_at(refused, pid, event_ts_100ns))
            })
            .or_else(|| self.exits.member_at(pid, event_ts_100ns))
    }

    /// Removes a live member or refused entry and releases its handle.
    pub(crate) fn take_live(&mut self, key: &WindowsProcessKey) -> Option<LineageMember> {
        let taken = self
            .members
            .remove(key)
            .or_else(|| self.refused_mut().and_then(|refused| refused.remove(key)));
        self.handles.release(key);
        taken
    }

    /// A member that has gone, retired at the exit its process object recorded, or into the
    /// unobserved ring when only an event's stamp says when. Losing a ring entry overflows.
    pub(crate) fn retire_member(
        &mut self,
        key: WindowsProcessKey,
        member: LineageMember,
        evidence: ExitEvidence,
        clock: RetireClock,
    ) -> bool {
        let lost = match evidence {
            ExitEvidence::StillRunning => None,
            ExitEvidence::Observed(at) | ExitEvidence::Unverified(at) => {
                if let Some(exit) = self.roots.get_mut(&key) {
                    exit.get_or_insert(at);
                }
                if matches!(evidence, ExitEvidence::Observed(_)) {
                    self.exits.retire_confirmed(key, member, at, clock)
                } else {
                    self.exits
                        .retire_unobserved(key, member, ExitTime::At(at), clock.capacity)
                }
            }
        };
        if let Some(lost) = lost {
            self.lose_descendants_since(lost);
        }
        lost.is_some()
    }

    /// Whether a handle held on another creation of `pid` pins it, so a start naming the pid
    /// with `create_time_100ns` cannot be real.
    pub(crate) fn pid_pinned_against(&self, pid: u32, create_time_100ns: u64) -> bool {
        self.live_keys_of(pid)
            .iter()
            .any(|key| key.creation_time_100ns != create_time_100ns && self.handles.holds(key))
    }

    /// Retires every other creation of `pid` a new start replaces. Returns false, changing
    /// nothing further, if one of them is still running: the start is then not real.
    pub(crate) fn forget_other_creations(
        &mut self,
        pid: u32,
        create_time_100ns: u64,
        clock: RetireClock,
    ) -> bool {
        let stale: Vec<WindowsProcessKey> = self
            .live_keys_of(pid)
            .into_iter()
            .filter(|key| key.creation_time_100ns != create_time_100ns)
            .collect();
        for key in stale {
            let evidence = self.handles.evidence(&key, create_time_100ns);
            if evidence == ExitEvidence::StillRunning {
                return false;
            }
            if let Some(member) = self.take_live(&key) {
                self.retire_member(key, member, evidence, clock);
            }
        }
        true
    }

    /// Holds a handle on a key that is now tracked. Coverage is lost if none can be held, so
    /// the lineage fails closed into the overflow state instead of trusting event times.
    pub(crate) fn hold_or_lose(&mut self, key: WindowsProcessKey) {
        if !self.handles.hold(key) {
            self.lose_descendants_since(key.creation_time_100ns);
        }
    }

    pub(crate) fn refuse(
        &mut self,
        key: WindowsProcessKey,
        member: LineageMember,
        capacity: usize,
    ) {
        let kept = match &mut self.mode {
            LineageMode::Tracking => {
                self.mode = LineageMode::Saturated {
                    refused: MemberMap::from([(key, member)]),
                };
                true
            }
            LineageMode::Saturated { refused } if refused.len() < capacity => {
                refused.insert(key, member);
                true
            }
            LineageMode::Saturated { refused } => {
                let kept = std::mem::take(refused);
                self.mode = LineageMode::Unaccounted {
                    refused: kept,
                    since_100ns: key.creation_time_100ns,
                };
                false
            }
            LineageMode::Unaccounted { refused, .. } => {
                let room = refused.len() < capacity;
                if room {
                    refused.insert(key, member);
                }
                room
            }
        };
        if kept {
            self.hold_or_lose(key);
        }
    }

    fn ancestors(&self) -> Vec<Ancestor> {
        let live = self
            .members
            .keys()
            .chain(self.refused().into_iter().flat_map(|map| map.keys()))
            .map(|key| Ancestor {
                pid: key.pid,
                created_100ns: key.creation_time_100ns,
                exited_at_100ns: None,
            });
        let exited = self.exits.ancestors().map(|(key, exit)| Ancestor {
            pid: key.pid,
            created_100ns: key.creation_time_100ns,
            exited_at_100ns: exit,
        });
        let roots = self.roots.iter().map(|(key, exit)| Ancestor {
            pid: key.pid,
            created_100ns: key.creation_time_100ns,
            exited_at_100ns: *exit,
        });
        live.chain(exited).chain(roots).collect()
    }

    /// Replaces the live set with the closure of `snapshot` plus every current key whose
    /// handle shows it still running, so a member admitted after the snapshot was taken is kept;
    /// current keys that have exited are retired, not forgotten. Returns false, leaving the
    /// overflow state in place, if the result does not fit or a handle cannot be held for every
    /// member, releasing only the handles this attempt took.
    pub(crate) fn rebuild_from(
        &mut self,
        snapshot: &[SnapshotProcess],
        clock: RetireClock,
    ) -> bool {
        let lost_since = match &self.mode {
            LineageMode::Unaccounted { since_100ns, .. } => Some(*since_100ns),
            LineageMode::Tracking | LineageMode::Saturated { .. } => None,
        };
        let mut keep = closure_in_snapshot(
            snapshot,
            |key| {
                self.members
                    .get(key)
                    .or_else(|| self.refused().and_then(|refused| refused.get(key)))
                    .cloned()
            },
            self.ancestors(),
            lost_since,
        );
        let mut gone = Vec::new();
        // Without process objects the snapshot is the only authority on what is alive.
        for key in self.live_keys_of_all() {
            if !self.handles.authoritative() {
                continue;
            }
            let evidence = self.handles.evidence(&key, clock.now_100ns);
            let member = self
                .members
                .get(&key)
                .or_else(|| self.refused().and_then(|refused| refused.get(&key)))
                .cloned();
            let Some(member) = member else { continue };
            if evidence == ExitEvidence::StillRunning {
                keep.entry(key).or_insert(member);
            } else {
                keep.remove(&key);
                gone.push((key, member, evidence));
            }
        }
        if keep.len() > clock.capacity {
            return false;
        }
        let mut lost_any = false;
        for (key, member, evidence) in gone {
            self.members.remove(&key);
            if let Some(refused) = self.refused_mut() {
                refused.remove(&key);
            }
            self.handles.release(&key);
            lost_any |= self.retire_member(key, member, evidence, clock);
        }
        let newly: Vec<WindowsProcessKey> = keep
            .keys()
            .copied()
            .filter(|key| !self.handles.holds(key))
            .collect();
        let held_all = newly.iter().all(|key| self.handles.hold(*key));
        if !held_all || lost_any {
            for key in newly {
                self.handles.release(&key);
            }
            return false;
        }
        self.members = keep;
        self.mode = LineageMode::Tracking;
        true
    }

    fn live_keys_of_all(&self) -> Vec<WindowsProcessKey> {
        self.members
            .keys()
            .chain(self.refused().into_iter().flat_map(|map| map.keys()))
            .copied()
            .collect()
    }

    pub(crate) fn lose_descendants_since(&mut self, created_100ns: u64) {
        let refused = match &mut self.mode {
            LineageMode::Tracking => MemberMap::new(),
            LineageMode::Saturated { refused } => std::mem::take(refused),
            LineageMode::Unaccounted { since_100ns, .. } => {
                *since_100ns = (*since_100ns).min(created_100ns);
                return;
            }
        };
        self.mode = LineageMode::Unaccounted {
            refused,
            since_100ns: created_100ns,
        };
    }

    pub(crate) fn refresh_mode(&mut self, capacity: usize) {
        let accounted_for = match &self.mode {
            LineageMode::Tracking | LineageMode::Unaccounted { .. } => return,
            LineageMode::Saturated { refused } => {
                refused.is_empty() && self.members.len() < capacity
            }
        };
        if accounted_for {
            self.mode = LineageMode::Tracking;
        }
    }
}
