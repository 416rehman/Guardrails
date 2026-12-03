// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_schema::limits::EndpointWindowsSensorLimits;

use crate::WindowsSensorError;
use crate::win_etw_clock::SensorClocks;
use crate::win_etw_exits::{ExitTime, RetireClock};
use crate::win_etw_handles::{ExitEvidence, ProcessHandles, TrustedHints};
use crate::win_etw_rebuild::{LineageRebuild, SnapshotProcess};
use crate::win_etw_state::LineageState;
use crate::win_process::WindowsProcessKey;

const HUNDRED_NS_PER_SECOND: u64 = 10_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageMember {
    pub parent_pid: u32,
    pub image: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageAdmission {
    Admitted,
    AlreadyTracked,
    NotDescended,
    TableSaturated,
}

/// What a stop event did to the lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    /// This many members and refused entries were checked against their process objects and
    /// ended, at the exit time the process object recorded.
    Ended(usize),
    /// A process the lineage tracks is still running, so the event was only a claim.
    StillRunning,
}

/// One Kernel-Process start event. `parent_pid` is the payload value, which a creator can
/// choose with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`; `creator_pid` is the process id the
/// kernel stamped on the event header, which it cannot.
#[derive(Debug, Clone)]
pub struct ProcessStart {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub parent_pid: u32,
    pub creator_pid: u32,
    pub image: String,
}

/// Agent process lineage shared by the ETW session and the event-log collector.
///
/// Live members are keyed by `(pid, creation time)` and each is backed by a process handle, so
/// its pid cannot be reused and its exit time comes from the process object, never from a stop
/// event. A process that exits leaves the live set at once and stays attributable, for events
/// stamped up to its exit, in a bounded ring so late records from short-lived children are
/// not lost.
#[derive(Debug)]
pub struct ProcessLineage {
    capacity: usize,
    delivery_horizon_100ns: u64,
    state: Mutex<LineageState>,
    saturations: AtomicU64,
    clock: SensorClocks,
}

impl ProcessLineage {
    /// A lineage with no process handles that trusts the timestamps events carry. For tests
    /// and hosts that have no process handles to hold.
    pub fn new(capacity: usize) -> Self {
        Self::with_handles(capacity, 0, Box::new(TrustedHints))
    }

    /// The lineage a sensor runs: handle-backed on Windows, bounded by the configured budgets.
    pub fn from_limits(limits: &EndpointWindowsSensorLimits) -> Result<Self, WindowsSensorError> {
        let horizon = limits
            .etw_delivery_horizon_s
            .checked_mul(HUNDRED_NS_PER_SECOND)
            .ok_or_else(|| WindowsSensorError::Limits("etw_delivery_horizon_s overflows".into()))?;
        #[cfg(windows)]
        let handles: Box<dyn ProcessHandles> = Box::new(
            crate::win_etw_handles::WindowsProcessHandles::new(limits.etw_member_handles_max),
        );
        #[cfg(not(windows))]
        let handles: Box<dyn ProcessHandles> = Box::new(TrustedHints);
        Ok(Self::with_handles(
            limits.etw_agent_keys_max,
            horizon,
            handles,
        ))
    }

    pub(crate) fn with_handles(
        capacity: usize,
        delivery_horizon_100ns: u64,
        handles: Box<dyn ProcessHandles>,
    ) -> Self {
        Self {
            capacity,
            delivery_horizon_100ns,
            state: Mutex::new(LineageState::new(handles)),
            saturations: AtomicU64::new(0),
            clock: SensorClocks::system(),
        }
    }

    fn retire_clock(&self) -> RetireClock {
        RetireClock {
            capacity: self.capacity,
            horizon_100ns: self.delivery_horizon_100ns,
            elapsed_100ns: self.clock.elapsed_100ns(),
            now_100ns: self.clock.wall_100ns(),
        }
    }

    pub fn saturation_count(&self) -> u64 {
        self.saturations.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.state.lock().map(|s| s.members.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn track_root(&self, key: WindowsProcessKey, image: String) -> LineageAdmission {
        let Ok(mut state) = self.state.lock() else {
            return LineageAdmission::TableSaturated;
        };
        if state.roots.len() >= self.capacity {
            let exited_root = state
                .roots
                .iter()
                .find(|(_, exit)| exit.is_some())
                .map(|(key, _)| *key);
            if let Some(exited_root) = exited_root {
                state.roots.remove(&exited_root);
            }
        }
        if state.roots.len() < self.capacity {
            state.roots.insert(key, None);
        }
        self.admit(&mut state, key, 0, image)
    }

    pub fn untrack(&self, key: &WindowsProcessKey) {
        if let Ok(mut state) = self.state.lock() {
            state.take_live(key);
            state.roots.remove(key);
            state.refresh_mode(self.capacity);
        }
    }

    /// Whether a start naming this parent and creator would join the lineage, ignoring the
    /// fail-toward-inclusion mode, so a caller can check the child exists before it counts.
    pub fn would_admit(&self, parent_pid: u32, creator_pid: u32, create_time_100ns: u64) -> bool {
        self.state.lock().is_ok_and(|state| {
            [parent_pid, creator_pid]
                .into_iter()
                .any(|pid| state.member_at(pid, create_time_100ns).is_some())
        })
    }

    /// Whether a handle held on another creation of `pid` pins it, so a start that names the pid
    /// with `create_time_100ns` cannot be real.
    pub fn pins_pid_against(&self, pid: u32, create_time_100ns: u64) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.pid_pinned_against(pid, create_time_100ns))
    }

    /// Live keys the lineage holds for `pid`, so an event that names a member can be checked
    /// against the process itself.
    pub fn live_keys(&self, pid: u32) -> Vec<WindowsProcessKey> {
        self.state
            .lock()
            .map(|state| state.live_keys_of(pid))
            .unwrap_or_default()
    }

    pub fn needs_rebuild(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.is_unaccounted())
            .unwrap_or(false)
    }

    /// Leaves the overflow state only by finding the lineage again in `snapshot`: the live
    /// closure of the known members, refused entries, recent exits and roots by parent pid and
    /// creation time, plus every process created since the first loss. If it does not fit the
    /// table, or a handle cannot be held for every member, inclusion continues.
    pub fn rebuild_from_snapshot(&self, snapshot: &[SnapshotProcess]) -> LineageRebuild {
        let Ok(mut state) = self.state.lock() else {
            return LineageRebuild::StillUnaccounted;
        };
        if !state.is_unaccounted() {
            return LineageRebuild::NotNeeded;
        }
        if state.rebuild_from(snapshot, self.retire_clock()) {
            LineageRebuild::Rebuilt
        } else {
            LineageRebuild::StillUnaccounted
        }
    }

    pub fn lookup(&self, pid: u32, event_ts_100ns: u64) -> Option<LineageMember> {
        let state = self.state.lock().ok()?;
        state.member_at(pid, event_ts_100ns).cloned()
    }

    /// While the table is saturated every process is reported as a member, so a full
    /// table widens collection instead of silently dropping descendants.
    pub fn is_member(&self, pid: u32, event_ts_100ns: u64) -> bool {
        let Ok(state) = self.state.lock() else {
            return true;
        };
        state.includes_every_process() || state.member_at(pid, event_ts_100ns).is_some()
    }

    /// A start joins the lineage when the payload parent or the kernel-stamped creator is a
    /// member, so naming a different parent cannot hide a child from the agent.
    pub fn record_process_start(&self, start: ProcessStart) -> LineageAdmission {
        let Some((mut state, key)) = self.descendant_slot(&start) else {
            return LineageAdmission::NotDescended;
        };
        self.admit(&mut state, key, start.parent_pid, start.image)
    }

    /// A start whose process had already exited when its event was read. It cannot take a live
    /// slot, but its children must still link through it, so it enters the unobserved exit
    /// ring. Pushing any entry out of that ring puts the lineage into the overflow state.
    pub fn record_unobserved_start(&self, start: ProcessStart, exit: ExitTime) -> LineageAdmission {
        let Some((mut state, key)) = self.descendant_slot(&start) else {
            return LineageAdmission::NotDescended;
        };
        let member = LineageMember {
            parent_pid: start.parent_pid,
            image: start.image,
        };
        if let Some(lost) = state
            .exits
            .retire_unobserved(key, member, exit, self.capacity)
        {
            state.lose_descendants_since(lost);
        }
        LineageAdmission::Admitted
    }

    /// Creation times of the open exit-only entries held for `pid`.
    pub fn open_exit_creations(&self, pid: u32) -> Vec<u64> {
        self.state
            .lock()
            .map(|state| state.exits.open_creations(pid))
            .unwrap_or_default()
    }

    /// A confirmed start of `pid` at `new_creation_100ns` ends every older open entry for the
    /// pid: the pid was reused, so those processes are gone and must not stand for the new one.
    pub fn close_open_exits_for_reuse(&self, pid: u32, new_creation_100ns: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.exits.close_for_reuse(pid, new_creation_100ns);
        }
    }

    pub fn record_process_exit(&self, pid: u32, hinted_exit_100ns: u64) -> usize {
        match self.record_stop(pid, hinted_exit_100ns) {
            StopOutcome::Ended(ended) => ended,
            StopOutcome::StillRunning => 0,
        }
    }

    /// A stop event for `pid` is only a hint to check the process objects. Each tracked key is
    /// ended at the exit time its process object records; if any is still running the event is
    /// refused and nothing changes. A key with no handle can only use the event's own stamp, so
    /// that exit goes to the unobserved ring, where eviction is always reported.
    pub fn record_stop(&self, pid: u32, hinted_exit_100ns: u64) -> StopOutcome {
        let Ok(mut state) = self.state.lock() else {
            return StopOutcome::Ended(0);
        };
        let mut gone = Vec::new();
        for key in state.live_keys_of(pid) {
            match state.handles.evidence(&key, hinted_exit_100ns) {
                ExitEvidence::StillRunning => return StopOutcome::StillRunning,
                evidence => gone.push((key, evidence)),
            }
        }
        let clock = self.retire_clock();
        let ended = gone.len();
        for (key, evidence) in gone {
            if let Some(member) = state.take_live(&key) {
                state.retire_member(key, member, evidence, clock);
            }
        }
        state.refresh_mode(self.capacity);
        StopOutcome::Ended(ended)
    }

    /// The slot a start would take, after dropping entries for other creations of its pid, or
    /// `None` when neither the parent nor the creator is a member.
    fn descendant_slot(
        &self,
        start: &ProcessStart,
    ) -> Option<(std::sync::MutexGuard<'_, LineageState>, WindowsProcessKey)> {
        if start.pid == 0 || start.create_time_100ns == 0 {
            return None;
        }
        let mut state = self.state.lock().ok()?;
        if !state.forget_other_creations(start.pid, start.create_time_100ns, self.retire_clock()) {
            return None;
        }
        let descended = [start.parent_pid, start.creator_pid]
            .into_iter()
            .any(|pid| state.member_at(pid, start.create_time_100ns).is_some());
        descended.then_some((
            state,
            WindowsProcessKey {
                pid: start.pid,
                creation_time_100ns: start.create_time_100ns,
            },
        ))
    }

    fn admit(
        &self,
        state: &mut LineageState,
        key: WindowsProcessKey,
        parent_pid: u32,
        image: String,
    ) -> LineageAdmission {
        if state.members.contains_key(&key) {
            return LineageAdmission::AlreadyTracked;
        }
        let member = LineageMember { parent_pid, image };
        if state.members.len() >= self.capacity {
            self.saturations.fetch_add(1, Ordering::Relaxed);
            state.refuse(key, member, self.capacity);
            return LineageAdmission::TableSaturated;
        }
        state.members.insert(key, member);
        state.hold_or_lose(key);
        LineageAdmission::Admitted
    }
}

#[cfg(test)]
impl ProcessLineage {
    #[cfg(test)]
    pub(crate) fn with_clocks(mut self, clock: SensorClocks) -> Self {
        self.clock = clock;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win_etw_handles::{ExitEvidence, ProcessHandles};

    const ROOT: WindowsProcessKey = WindowsProcessKey {
        pid: 100,
        creation_time_100ns: 1_000,
    };

    fn table_with_root(capacity: usize) -> ProcessLineage {
        let table = ProcessLineage::new(capacity);
        assert_eq!(
            table.track_root(ROOT, "agent.exe".into()),
            LineageAdmission::Admitted
        );
        table
    }

    fn start(
        table: &ProcessLineage,
        pid: u32,
        create_time_100ns: u64,
        parent_pid: u32,
        image: &str,
    ) -> LineageAdmission {
        table.record_process_start(ProcessStart {
            pid,
            create_time_100ns,
            parent_pid,
            creator_pid: parent_pid,
            image: image.into(),
        })
    }

    #[test]
    fn child_started_after_tracked_parent_inherits_lineage() {
        let table = table_with_root(8);
        assert_eq!(
            start(&table, 200, 2_000, 100, "git.exe"),
            LineageAdmission::Admitted
        );
        assert!(table.is_member(200, 3_000));
        let member = table.lookup(200, 3_000).expect("child member");
        assert_eq!(member.parent_pid, 100);
        assert_eq!(
            start(&table, 300, 2_500, 999, "other.exe"),
            LineageAdmission::NotDescended
        );
        assert!(!table.is_member(300, 3_000));
    }

    #[test]
    fn parent_with_later_creation_time_does_not_confer_lineage() {
        let table = table_with_root(8);
        assert_eq!(
            start(&table, 200, 500, 100, "early.exe"),
            LineageAdmission::NotDescended
        );
        assert!(!table.is_member(200, 3_000));
    }

    #[test]
    fn child_naming_a_foreign_parent_is_admitted_through_its_real_creator() {
        let table = table_with_root(8);
        let admission = table.record_process_start(ProcessStart {
            pid: 200,
            create_time_100ns: 2_000,
            parent_pid: 4,
            creator_pid: 100,
            image: "payload.exe".into(),
        });
        assert_eq!(admission, LineageAdmission::Admitted);
        assert!(table.is_member(200, 3_000));
    }

    #[test]
    fn child_whose_real_creator_is_foreign_but_names_a_member_parent_is_admitted() {
        let table = table_with_root(8);
        let admission = table.record_process_start(ProcessStart {
            pid: 200,
            create_time_100ns: 2_000,
            parent_pid: 100,
            creator_pid: 4,
            image: "lure.exe".into(),
        });
        assert_eq!(admission, LineageAdmission::Admitted);
    }

    #[test]
    fn child_with_neither_parent_nor_creator_in_lineage_is_not_admitted() {
        let table = table_with_root(8);
        let admission = table.record_process_start(ProcessStart {
            pid: 200,
            create_time_100ns: 2_000,
            parent_pid: 4,
            creator_pid: 8,
            image: "stranger.exe".into(),
        });
        assert_eq!(admission, LineageAdmission::NotDescended);
        assert!(!table.is_member(200, 3_000));
    }

    #[test]
    fn exit_frees_the_live_slot_and_a_reused_pid_is_not_a_member() {
        let table = table_with_root(8);
        start(&table, 200, 2_000, 100, "git.exe");
        assert_eq!(table.record_process_exit(200, 2_500), 1);
        assert_eq!(table.len(), 1);
        assert!(!table.is_member(200, 3_000));
        assert_eq!(
            start(&table, 200, 4_000, 999, "unrelated.exe"),
            LineageAdmission::NotDescended
        );
        assert!(!table.is_member(200, 5_000));
    }

    #[test]
    fn late_event_stamped_before_exit_is_still_attributed() {
        let table = table_with_root(8);
        start(&table, 200, 2_000, 100, "pwsh.exe");
        table.record_process_exit(200, 2_500);
        assert!(table.is_member(200, 2_400));
        assert!(!table.is_member(200, 2_600));
        assert!(!table.is_member(200, 1_900));
    }

    #[test]
    fn exit_ring_is_bounded() {
        let table = table_with_root(2);
        start(&table, 200, 2_000, 100, "a.exe");
        table.record_process_exit(200, 2_100);
        start(&table, 300, 2_200, 100, "b.exe");
        table.record_process_exit(300, 2_300);
        start(&table, 400, 2_400, 100, "c.exe");
        table.record_process_exit(400, 2_500);
        assert!(!table.is_member(200, 2_050));
        assert!(table.is_member(300, 2_250));
        assert!(table.is_member(400, 2_450));
    }

    #[test]
    fn full_table_fails_toward_inclusion_and_counts_saturation() {
        let table = table_with_root(2);
        assert_eq!(
            start(&table, 200, 2_000, 100, "a.exe"),
            LineageAdmission::Admitted
        );
        assert_eq!(
            start(&table, 300, 2_100, 100, "b.exe"),
            LineageAdmission::TableSaturated
        );
        assert_eq!(table.saturation_count(), 1);
        assert!(table.is_member(300, 3_000));
        assert!(table.is_member(4_242, 3_000));
    }

    #[test]
    fn refused_payload_and_its_children_stay_included_after_a_member_exits() {
        let table = table_with_root(2);
        start(&table, 200, 2_000, 100, "a.exe");
        assert_eq!(
            start(&table, 300, 2_100, 100, "payload.exe"),
            LineageAdmission::TableSaturated
        );
        table.record_process_exit(200, 2_500);
        assert_eq!(table.len(), 1);

        assert!(
            table.is_member(4_242, 3_000),
            "still failing toward inclusion"
        );
        assert_eq!(
            start(&table, 400, 3_000, 300, "child.exe"),
            LineageAdmission::Admitted,
            "a child of the refused payload joins through the refused set"
        );
        assert!(table.is_member(400, 3_500));
        assert_eq!(
            table.lookup(300, 3_500).expect("payload").image,
            "payload.exe"
        );

        table.record_process_exit(300, 4_000);
        assert!(
            table.is_member(400, 5_000),
            "the child is tracked on its own"
        );
        assert!(table.is_member(4_242, 5_000), "the table is full again");

        table.record_process_exit(400, 6_000);
        assert!(!table.is_member(4_242, 7_000), "everything accounted for");
    }

    fn snapshot_entry(pid: u32, created: u64, parent_pid: u32, image: &str) -> SnapshotProcess {
        SnapshotProcess {
            key: WindowsProcessKey {
                pid,
                creation_time_100ns: created,
            },
            parent_pid,
            image: image.into(),
        }
    }

    #[test]
    fn overflow_keeps_inclusion_until_a_snapshot_finds_the_payload_again() {
        let capacity = 2;
        let table = table_with_root(capacity);
        for index in 0..(2 * capacity + 1) {
            let pid = 201 + u32::try_from(index).expect("small index");
            start(&table, pid, 2_000 + u64::from(pid), 100, "decoy.exe");
        }
        assert_eq!(
            start(&table, 300, 3_000, 100, "payload.exe"),
            LineageAdmission::TableSaturated
        );
        start(&table, 400, 4_000, 300, "payload-child.exe");
        assert!(table.needs_rebuild());

        for pid in 201..206 {
            table.record_process_exit(pid, 5_000);
        }
        table.record_process_exit(100, 5_000);
        assert!(table.len() <= capacity);
        assert!(table.is_member(300, 6_000), "still included, not dropped");
        assert!(table.is_member(400, 6_000));
        assert!(table.is_member(4_242, 6_000));
        assert!(table.needs_rebuild(), "emptying the table does not end it");

        let snapshot = [
            snapshot_entry(300, 3_000, 100, "payload.exe"),
            snapshot_entry(400, 4_000, 300, "payload-child.exe"),
            snapshot_entry(777, 100, 4, "unrelated.exe"),
        ];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt
        );
        assert!(!table.needs_rebuild());
        assert!(table.is_member(300, 6_000));
        assert!(table.is_member(400, 6_000));
        assert!(!table.is_member(777, 6_000));
        assert!(!table.is_member(4_242, 6_000));
        assert_eq!(table.lookup(400, 6_000).expect("child").parent_pid, 300);
    }

    #[test]
    fn a_rebuild_that_does_not_fit_the_table_keeps_inclusion() {
        let table = table_with_root(2);
        for pid in 201..206 {
            start(&table, pid, 2_000, 100, "decoy.exe");
        }
        assert!(table.needs_rebuild());
        let snapshot = [
            snapshot_entry(100, 1_000, 4, "agent.exe"),
            snapshot_entry(300, 3_000, 100, "a.exe"),
            snapshot_entry(301, 3_100, 100, "b.exe"),
        ];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::StillUnaccounted
        );
        assert!(table.is_member(4_242, 6_000));
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot[..2]),
            LineageRebuild::Rebuilt
        );
    }

    fn overflowed_table() -> ProcessLineage {
        let table = table_with_root(2);
        for pid in 201..206 {
            start(&table, pid, 4_000, 100, "decoy.exe");
        }
        assert!(table.needs_rebuild());
        table
    }

    #[test]
    fn a_rebuild_follows_an_ancestors_lifetime_and_the_overflow_watermark() {
        let table = overflowed_table();
        table.record_process_exit(100, 5_000);
        let snapshot = [
            snapshot_entry(500, 2_500, 100, "inside.exe"),
            snapshot_entry(502, 500, 100, "before-root.exe"),
            snapshot_entry(503, 3_500, 4, "unrelated-before.exe"),
            snapshot_entry(501, 9_000, 4, "created-after-the-loss.exe"),
        ];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt
        );
        assert!(table.is_member(500, 9_999), "inside the root's lifetime");
        assert!(table.is_member(501, 9_999), "created after the first loss");
        assert!(!table.is_member(502, 9_999), "created before the root");
        assert!(
            !table.is_member(503, 9_999),
            "unrelated and before the loss"
        );
    }

    #[test]
    fn a_grandchild_through_an_exited_unrecorded_parent_is_found_again() {
        let table = overflowed_table();
        assert_eq!(
            start(&table, 300, 4_500, 100, "payload.exe"),
            LineageAdmission::TableSaturated,
            "the payload was dropped"
        );
        assert_eq!(
            start(&table, 400, 4_800, 300, "double-fork.exe"),
            LineageAdmission::NotDescended,
            "its parent was never recorded"
        );
        table.record_process_exit(300, 4_900);
        table.record_process_exit(100, 5_000);
        let snapshot = [snapshot_entry(400, 4_800, 300, "double-fork.exe")];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt
        );
        assert!(table.is_member(400, 7_000));
    }

    #[test]
    fn a_child_naming_a_foreign_parent_during_overflow_is_found_again() {
        let table = overflowed_table();
        table.record_process_exit(100, 5_000);
        let snapshot = [snapshot_entry(410, 6_500, 4, "explorer-parented.exe")];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt
        );
        assert!(table.is_member(410, 7_000));
    }

    #[test]
    fn a_snapshot_with_too_many_processes_since_the_loss_keeps_inclusion() {
        let table = overflowed_table();
        let crowd: Vec<SnapshotProcess> = (600..604)
            .map(|pid| snapshot_entry(pid, 7_000, 4, "newcomer.exe"))
            .collect();
        assert_eq!(
            table.rebuild_from_snapshot(&crowd),
            LineageRebuild::StillUnaccounted
        );
        assert!(table.needs_rebuild());
        assert!(table.is_member(4_242, 7_500));
    }

    fn unobserved(table: &ProcessLineage, pid: u32, created: u64, parent: u32) {
        let admission = table.record_unobserved_start(
            ProcessStart {
                pid,
                create_time_100ns: created,
                parent_pid: parent,
                creator_pid: parent,
                image: "exited.exe".into(),
            },
            ExitTime::Open,
        );
        assert_eq!(admission, LineageAdmission::Admitted);
    }

    #[test]
    fn an_exit_only_entry_links_its_children_and_a_stop_event_does_not_end_it() {
        let table = table_with_root(8);
        unobserved(&table, 200, 2_000, 100);
        assert_eq!(table.len(), 1, "no live slot");
        assert!(table.is_member(200, 2_500));
        assert_eq!(
            start(&table, 300, 3_000, 200, "grandchild.exe"),
            LineageAdmission::Admitted
        );
        assert!(table.is_member(300, 3_500));

        table.record_process_exit(200, 4_000);
        assert!(
            table.is_member(200, 4_500),
            "no handle backs the entry, so a stop event cannot set its lifetime"
        );
        assert!(
            table.is_member(300, 4_500),
            "the grandchild is its own live member"
        );
    }

    #[test]
    fn a_ghost_flood_that_evicts_an_open_exit_entry_overflows_and_the_rebuild_recovers_it() {
        let table = table_with_root(2);
        unobserved(&table, 200, 2_000, 100);
        assert!(!table.needs_rebuild());
        unobserved(&table, 901, 5_000, 100);
        unobserved(&table, 902, 5_100, 100);
        assert!(
            table.needs_rebuild(),
            "the open entry for pid 200 was evicted"
        );
        assert_eq!(
            start(&table, 300, 6_000, 200, "grandchild.exe"),
            LineageAdmission::NotDescended,
            "its parent can no longer be linked"
        );
        assert!(table.is_member(300, 6_500), "inclusion while overflowed");

        let snapshot = [snapshot_entry(300, 6_000, 200, "grandchild.exe")];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt
        );
        assert!(table.is_member(300, 6_500));
        assert!(!table.is_member(4_242, 6_500));
    }

    #[test]
    fn a_ghost_flood_never_displaces_an_exit_a_stop_confirmed() {
        let table = table_with_root(2);
        start(&table, 200, 2_000, 100, "real-child.exe");
        table.record_process_exit(200, 2_500);
        for pid in 901..910 {
            unobserved(&table, pid, 3_000, 100);
        }
        assert!(
            table.is_member(200, 2_400),
            "a late record of the confirmed exit is still attributed"
        );
    }

    #[test]
    fn evicting_a_reuse_closed_entry_whose_stop_is_unread_enters_overflow() {
        let table = table_with_root(2);
        unobserved(&table, 200, 2_000, 100);
        table.close_open_exits_for_reuse(200, 5_000);
        assert!(table.open_exit_creations(200).is_empty());
        assert!(!table.needs_rebuild());

        unobserved(&table, 901, 6_000, 100);
        unobserved(&table, 902, 6_100, 100);
        assert!(
            table.needs_rebuild(),
            "the flood pushed out an exit whose stop was never read"
        );
        assert_eq!(
            start(&table, 300, 3_000, 200, "grandchild.exe"),
            LineageAdmission::NotDescended
        );
        assert!(table.is_member(300, 3_500), "inclusion while overflowed");

        let snapshot = [snapshot_entry(300, 3_000, 200, "grandchild.exe")];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt
        );
        assert!(table.is_member(300, 3_500));
    }

    #[test]
    fn evicting_an_unobserved_exit_overflows_even_after_a_stop_ended_it() {
        let table = table_with_root(2);
        unobserved(&table, 200, 2_000, 100);
        table.record_process_exit(200, 4_000);
        assert!(!table.needs_rebuild());
        unobserved(&table, 901, 6_000, 100);
        unobserved(&table, 902, 6_100, 100);
        assert!(
            table.needs_rebuild(),
            "a stop does not prove the children's starts were read"
        );
    }

    #[test]
    fn a_confirmed_start_of_a_reused_pid_closes_the_stale_open_entry() {
        let table = table_with_root(8);
        unobserved(&table, 200, 2_000, 100);
        assert!(
            table.is_member(200, 9_000),
            "open until something closes it"
        );
        assert_eq!(table.open_exit_creations(200), vec![2_000]);

        table.close_open_exits_for_reuse(200, 5_000);
        assert!(table.open_exit_creations(200).is_empty());
        assert!(table.is_member(200, 4_000), "it did exist until the reuse");
        assert!(
            !table.is_member(200, 6_000),
            "the unrelated process that took the pid is not attributed"
        );
    }

    #[derive(Debug, Clone, Default)]
    struct Script {
        exits: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<WindowsProcessKey, u64>>>,
        now: std::sync::Arc<AtomicU64>,
        wall: std::sync::Arc<AtomicU64>,
    }

    #[derive(Debug)]
    struct ScriptedHandles {
        cap: usize,
        held: std::collections::BTreeSet<WindowsProcessKey>,
        script: Script,
    }

    impl ProcessHandles for ScriptedHandles {
        fn holds(&self, key: &WindowsProcessKey) -> bool {
            self.held.contains(key)
        }

        fn hold(&mut self, key: WindowsProcessKey) -> bool {
            if self.held.len() >= self.cap && !self.held.contains(&key) {
                return false;
            }
            self.held.insert(key);
            true
        }

        fn evidence(&self, key: &WindowsProcessKey, hinted_exit_100ns: u64) -> ExitEvidence {
            let exits = self.script.exits.lock().expect("script lock");
            match (exits.get(key), self.held.contains(key)) {
                (Some(at), true) => ExitEvidence::Observed(*at),
                (None, true) => ExitEvidence::StillRunning,
                (_, false) => ExitEvidence::Unverified(hinted_exit_100ns),
            }
        }

        fn release(&mut self, key: &WindowsProcessKey) {
            self.held.remove(key);
        }
    }

    fn scripted(cap: usize, handles: usize, horizon: u64) -> (ProcessLineage, Script) {
        let script = Script::default();
        let now = std::sync::Arc::clone(&script.now);
        let wall = std::sync::Arc::clone(&script.wall);
        let table = ProcessLineage::with_handles(
            cap,
            horizon,
            Box::new(ScriptedHandles {
                cap: handles,
                held: std::collections::BTreeSet::new(),
                script: script.clone(),
            }),
        )
        .with_clocks(SensorClocks::scripted(
            Box::new(move || now.load(Ordering::Relaxed)),
            Box::new(move || wall.load(Ordering::Relaxed)),
        ));
        assert_eq!(
            table.track_root(ROOT, "agent.exe".into()),
            LineageAdmission::Admitted
        );
        (table, script)
    }

    fn key(pid: u32, created: u64) -> WindowsProcessKey {
        WindowsProcessKey {
            pid,
            creation_time_100ns: created,
        }
    }

    #[test]
    fn a_stop_event_is_only_a_hint_and_the_exit_time_comes_from_the_process_object() {
        let (table, script) = scripted(8, 8, 0);
        start(&table, 200, 2_000, 100, "intermediate.exe");

        assert_eq!(
            table.record_stop(200, 1_500),
            StopOutcome::StillRunning,
            "an early stop for a running process is only a claim"
        );
        assert!(table.live_keys(200).contains(&key(200, 2_000)));

        script
            .exits
            .lock()
            .expect("script")
            .insert(key(200, 2_000), 9_000);
        assert_eq!(table.record_stop(200, 1_500), StopOutcome::Ended(1));
        assert_eq!(
            start(&table, 300, 5_000, 200, "grandchild.exe"),
            LineageAdmission::Admitted,
            "the grandchild was created before the process object's exit time"
        );
        assert!(
            table.is_member(200, 8_000),
            "attributed until the real exit"
        );
        assert!(!table.is_member(200, 9_500));
    }

    #[test]
    fn evicting_a_confirmed_exit_inside_the_delivery_horizon_overflows() {
        let (table, script) = scripted(2, 8, 1_000);
        script.now.store(100, Ordering::Relaxed);
        for (pid, created) in [(200, 2_000), (201, 2_100), (202, 2_200)] {
            start(&table, pid, created, 100, "child.exe");
            script
                .exits
                .lock()
                .expect("script")
                .insert(key(pid, created), 2_500);
            assert_eq!(table.record_stop(pid, 2_500), StopOutcome::Ended(1));
        }
        assert!(
            table.needs_rebuild(),
            "a flood of exits pushed out one whose late child starts may be in flight"
        );
    }

    #[test]
    fn evicting_a_confirmed_exit_older_than_the_delivery_horizon_is_silent() {
        let (table, script) = scripted(2, 8, 1_000);
        script.now.store(100, Ordering::Relaxed);
        start(&table, 200, 2_000, 100, "child.exe");
        script
            .exits
            .lock()
            .expect("script")
            .insert(key(200, 2_000), 2_500);
        table.record_stop(200, 2_500);

        script.now.store(5_000, Ordering::Relaxed);
        for (pid, created) in [(201, 2_100), (202, 2_200)] {
            start(&table, pid, created, 100, "child.exe");
            script
                .exits
                .lock()
                .expect("script")
                .insert(key(pid, created), 2_500);
            table.record_stop(pid, 2_500);
        }
        assert!(!table.needs_rebuild());
    }

    fn overflowed_scripted(cap: usize, handles: usize) -> (ProcessLineage, Script) {
        let (table, script) = scripted(cap, handles, 0);
        table
            .state
            .lock()
            .expect("state")
            .lose_descendants_since(1_000);
        assert!(table.needs_rebuild());
        (table, script)
    }

    #[test]
    fn a_start_naming_a_held_pid_never_drops_the_held_member_unretired() {
        let (table, script) = scripted(8, 8, 0);
        start(&table, 200, 2_000, 100, "held.exe");
        assert!(table.pins_pid_against(200, 9_000));

        assert_eq!(
            start(&table, 200, 9_000, 100, "impostor.exe"),
            LineageAdmission::NotDescended,
            "the held process is still running, so the start is not real"
        );
        assert!(table.live_keys(200).contains(&key(200, 2_000)));

        script
            .exits
            .lock()
            .expect("script")
            .insert(key(200, 2_000), 4_000);
        assert_eq!(
            start(&table, 200, 9_000, 100, "reused.exe"),
            LineageAdmission::Admitted
        );
        assert!(
            table.is_member(200, 3_000),
            "the exited member was retired at its observed exit, not dropped"
        );
        assert!(!table.needs_rebuild());
    }

    #[test]
    fn a_member_admitted_between_the_snapshot_and_the_rebuild_survives() {
        let (table, script) = scripted(2, 16, 0);
        for pid in 201..206 {
            start(&table, pid, 4_000, 100, "decoy.exe");
        }
        assert!(table.needs_rebuild());
        script
            .exits
            .lock()
            .expect("script")
            .insert(key(201, 4_000), 4_500);
        assert_eq!(table.record_stop(201, 4_500), StopOutcome::Ended(1));

        let snapshot: [SnapshotProcess; 0] = [];
        assert_eq!(
            start(&table, 700, 6_000, 100, "after-the-snapshot.exe"),
            LineageAdmission::Admitted
        );
        assert_eq!(
            start(&table, 701, 6_100, 700, "its-child.exe"),
            LineageAdmission::TableSaturated,
            "the table is full again, so the child is refused"
        );
        for pid in [202, 203, 701] {
            script
                .exits
                .lock()
                .expect("script")
                .insert(key(pid, if pid == 701 { 6_100 } else { 4_000 }), 6_500);
        }
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt
        );
        assert!(
            table.is_member(700, 7_000),
            "admitted after the snapshot, still running"
        );
        assert!(table.is_member(100, 7_000));
        assert!(
            table.is_member(202, 5_000),
            "an exited stale key is retired, not forgotten"
        );
        assert!(!table.needs_rebuild());
        assert!(!table.is_member(4_242, 7_000));
    }

    #[test]
    fn a_failed_rebuild_keeps_the_handles_it_did_not_take() {
        let (table, _script) = overflowed_scripted(8, 4);
        for (pid, created) in [(201, 2_000), (202, 2_100), (203, 2_200)] {
            start(&table, pid, created, 100, "member.exe");
        }
        let snapshot = [snapshot_entry(900, 5_000, 4, "newcomer.exe")];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::StillUnaccounted,
            "no handle is left for the newcomer"
        );
        assert_eq!(
            table.record_stop(201, 9_999),
            StopOutcome::StillRunning,
            "the members' handles are still held"
        );
    }

    #[test]
    fn a_wall_clock_step_cannot_age_a_confirmed_exit_out_of_its_horizon() {
        let (table, script) = scripted(2, 8, 1_000);
        script.now.store(100, Ordering::Relaxed);
        start(&table, 200, 2_000, 100, "child.exe");
        script
            .exits
            .lock()
            .expect("script")
            .insert(key(200, 2_000), 2_500);
        table.record_stop(200, 2_500);

        script.wall.store(10_000_000_000, Ordering::Relaxed);
        for (pid, created) in [(201, 2_100), (202, 2_200)] {
            start(&table, pid, created, 100, "child.exe");
            script
                .exits
                .lock()
                .expect("script")
                .insert(key(pid, created), 2_600);
            table.record_stop(pid, 2_600);
        }
        assert!(
            table.needs_rebuild(),
            "monotonic time did not move, so the first exit is still inside the horizon"
        );
    }

    #[test]
    fn a_rebuild_releases_exited_members_before_taking_new_handles() {
        let (table, script) = scripted(8, 2, 0);
        start(&table, 200, 2_000, 100, "member.exe");
        table
            .state
            .lock()
            .expect("state")
            .lose_descendants_since(1_000);
        script
            .exits
            .lock()
            .expect("script")
            .insert(key(200, 2_000), 5_000);

        let snapshot = [snapshot_entry(900, 5_500, 4, "newcomer.exe")];
        assert_eq!(
            table.rebuild_from_snapshot(&snapshot),
            LineageRebuild::Rebuilt,
            "the handle the exited member held was released first, so the newcomer fits"
        );
        assert!(table.is_member(900, 6_000));
        assert!(table.is_member(200, 4_000), "the exited member was retired");
        assert!(!table.needs_rebuild());
    }

    #[test]
    fn running_out_of_process_handles_fails_closed_into_overflow() {
        let (table, _script) = scripted(8, 1, 0);
        assert!(!table.needs_rebuild());
        start(&table, 200, 2_000, 100, "child.exe");
        assert!(
            table.needs_rebuild(),
            "no handle could be held for the child, so its lifetime cannot be trusted"
        );
        assert!(table.is_member(300, 3_000), "inclusion while overflowed");
    }

    #[test]
    fn event_before_creation_time_is_not_attributed() {
        let table = table_with_root(8);
        assert!(table.is_member(100, 1_000));
        assert!(!table.is_member(100, 999));
        assert!(table.is_member(100, 0));
    }
}
