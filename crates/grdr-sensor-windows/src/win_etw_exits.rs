// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;

use crate::win_etw_lineage::LineageMember;
use crate::win_process::WindowsProcessKey;

/// When an exited process left. `Open` is a process whose start event was read after it had
/// already gone, so its exit time is unknown until a stop event ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitTime {
    Open,
    At(u64),
}

#[derive(Debug)]
struct ExitedMember {
    key: WindowsProcessKey,
    member: LineageMember,
    exit: ExitTime,
    /// The sensor's own clock when the entry was added, so eviction can tell an exit
    /// whose late events may still be in flight from one that is long settled.
    retired_at_100ns: u64,
}

/// Recently exited processes, kept so late events and late child starts still attribute.
///
/// Exits of live members that were handle-checked live in the `confirmed` ring. Exits nobody
/// observed, which anyone can forge, live in the `unobserved` ring, so a flood of them can never
/// displace a confirmed exit.
#[derive(Debug, Default)]
pub(crate) struct ExitRings {
    confirmed: VecDeque<ExitedMember>,
    unobserved: VecDeque<ExitedMember>,
}

impl ExitTime {
    const fn end(self) -> Option<u64> {
        match self {
            Self::Open => None,
            Self::At(at) => Some(at),
        }
    }
}

/// The ring size and delivery horizon a confirmed exit is retired against, with the sensor's own
/// clock readings: an event header's timestamp is never trusted for this, and a wall-clock step
/// cannot age an entry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetireClock {
    pub(crate) capacity: usize,
    pub(crate) horizon_100ns: u64,
    /// Monotonic sensor time, which ages ring entries.
    pub(crate) elapsed_100ns: u64,
    /// Wall-clock FILETIME, only for evidence hints compared with event timestamps.
    pub(crate) now_100ns: u64,
}

impl ExitRings {
    pub(crate) fn member_at(&self, pid: u32, event_ts_100ns: u64) -> Option<&LineageMember> {
        if event_ts_100ns == 0 {
            return None;
        }
        self.confirmed
            .iter()
            .chain(self.unobserved.iter())
            .rev()
            .find(|exited| {
                exited.key.pid == pid
                    && exited.key.creation_time_100ns <= event_ts_100ns
                    && exited.exit.end().is_none_or(|end| event_ts_100ns <= end)
            })
            .map(|exited| &exited.member)
    }

    /// Every ring entry as `(key, exit time if known)`, for rebuilding a lineage.
    pub(crate) fn ancestors(&self) -> impl Iterator<Item = (WindowsProcessKey, Option<u64>)> + '_ {
        self.confirmed
            .iter()
            .chain(self.unobserved.iter())
            .map(|exited| (exited.key, exited.exit.end()))
    }

    /// Adds an exit the process object itself recorded. Returns the creation time of the oldest
    /// entry pushed out of the full ring unless it was retired more than `horizon_100ns` before
    /// the sensor's own clock: late child starts for it may still be in flight in another CPU's
    /// buffer, so its descendants may no longer be linkable.
    pub(crate) fn retire_confirmed(
        &mut self,
        key: WindowsProcessKey,
        member: LineageMember,
        exited_at_100ns: u64,
        clock: RetireClock,
    ) -> Option<u64> {
        let lost = if self.confirmed.len() >= clock.capacity {
            self.confirmed
                .pop_front()
                .filter(|evicted| {
                    clock.elapsed_100ns.saturating_sub(evicted.retired_at_100ns)
                        < clock.horizon_100ns
                })
                .map(|evicted| evicted.key.creation_time_100ns)
        } else {
            None
        };
        self.confirmed.push_back(ExitedMember {
            key,
            member,
            exit: ExitTime::At(exited_at_100ns),
            retired_at_100ns: clock.elapsed_100ns,
        });
        lost
    }

    /// Adds an exit nobody observed. Returns the creation time of the entry pushed out of the
    /// full ring, whatever its state: a stop event is as forgeable as the start was and does
    /// not prove its children's starts were read, so its descendants may no longer be linkable.
    pub(crate) fn retire_unobserved(
        &mut self,
        key: WindowsProcessKey,
        member: LineageMember,
        exit: ExitTime,
        capacity: usize,
    ) -> Option<u64> {
        let lost = if self.unobserved.len() >= capacity {
            self.unobserved
                .pop_front()
                .map(|evicted| evicted.key.creation_time_100ns)
        } else {
            None
        };
        self.unobserved.push_back(ExitedMember {
            key,
            member,
            exit,
            retired_at_100ns: 0,
        });
        lost
    }

    /// A confirmed start of `pid` at `new_creation_100ns` shows the pid was reused, so older
    /// open exits for it ended before that time, though their stops are unread.
    pub(crate) fn close_for_reuse(&mut self, pid: u32, new_creation_100ns: u64) {
        for exited in &mut self.unobserved {
            if exited.key.pid == pid
                && exited.exit == ExitTime::Open
                && exited.key.creation_time_100ns < new_creation_100ns
            {
                exited.exit = ExitTime::At(new_creation_100ns);
            }
        }
    }

    pub(crate) fn open_creations(&self, pid: u32) -> Vec<u64> {
        self.unobserved
            .iter()
            .filter(|exited| exited.key.pid == pid && exited.exit == ExitTime::Open)
            .map(|exited| exited.key.creation_time_100ns)
            .collect()
    }
}
