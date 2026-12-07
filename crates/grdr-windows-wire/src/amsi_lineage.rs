// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The agent-lineage table the daemon shares with the AMSI provider.
//!
//! Each slot holds one process instance as two little-endian words: the creation time in
//! 100 ns FILETIME ticks, then the process id. A process id alone is not an identity:
//! Windows recycles ids, so a lookup matches only the exact `(pid, creation time)` pair.
//! The daemon is the only writer; providers in other processes read the same words.

use std::sync::atomic::{AtomicU64, Ordering};

/// Words per slot: creation time, then process id.
pub const AMSI_LINEAGE_SLOT_WORDS: usize = 2;
/// Bytes per slot in the shared section.
pub const AMSI_LINEAGE_SLOT_BYTES: usize = AMSI_LINEAGE_SLOT_WORDS * 8;

/// One running process: its id and its creation time, which together never repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessInstance {
    pub pid: u32,
    pub creation_time_100ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageTableError {
    /// Process id 0 or creation time 0 cannot name a real process.
    InvalidInstance,
    /// Every slot is taken; raise `amsi_lineage_max_processes`.
    Full { slots: usize },
}

/// A view over the shared slot words.
pub struct LineageTable<'a> {
    words: &'a [AtomicU64],
}

impl std::fmt::Display for LineageTableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInstance => {
                f.write_str("process instance needs a non-zero pid and creation time")
            }
            Self::Full { slots } => write!(f, "AMSI lineage table is full ({slots} processes)"),
        }
    }
}

impl std::error::Error for LineageTableError {}

impl ProcessInstance {
    const fn is_valid(self) -> bool {
        self.pid != 0 && self.creation_time_100ns != 0
    }
}

/// Bytes the shared section needs for `slots` processes.
pub fn lineage_table_bytes(slots: usize) -> Option<usize> {
    slots.checked_mul(AMSI_LINEAGE_SLOT_BYTES)
}

impl<'a> LineageTable<'a> {
    pub fn new(words: &'a [AtomicU64]) -> Self {
        Self { words }
    }

    pub fn slot_count(&self) -> usize {
        self.words.len() / AMSI_LINEAGE_SLOT_WORDS
    }

    /// True only when this exact process instance is marked.
    pub fn contains(&self, instance: ProcessInstance) -> bool {
        instance.is_valid() && self.find(instance).is_some()
    }

    /// Marks `instance`. Marking an instance twice is a no-op.
    pub fn insert(&self, instance: ProcessInstance) -> Result<(), LineageTableError> {
        if !instance.is_valid() {
            return Err(LineageTableError::InvalidInstance);
        }
        if self.find(instance).is_some() {
            return Ok(());
        }
        let [ctime, pid] = self
            .slots()
            .find(|[_, pid]| pid.load(Ordering::Acquire) == 0)
            .ok_or(LineageTableError::Full {
                slots: self.slot_count(),
            })?;
        ctime.store(instance.creation_time_100ns, Ordering::Relaxed);
        pid.store(u64::from(instance.pid), Ordering::Release);
        Ok(())
    }

    /// Clears `instance`; returns whether it was marked.
    pub fn remove(&self, instance: ProcessInstance) -> bool {
        let Some([ctime, pid]) = self.find(instance) else {
            return false;
        };
        pid.store(0, Ordering::Release);
        ctime.store(0, Ordering::Relaxed);
        true
    }

    fn slots(&self) -> impl Iterator<Item = &'a [AtomicU64; AMSI_LINEAGE_SLOT_WORDS]> {
        self.words.as_chunks::<AMSI_LINEAGE_SLOT_WORDS>().0.iter()
    }

    fn find(&self, instance: ProcessInstance) -> Option<&'a [AtomicU64; AMSI_LINEAGE_SLOT_WORDS]> {
        let pid = u64::from(instance.pid);
        self.slots().find(|[ctime, slot_pid]| {
            slot_pid.load(Ordering::Acquire) == pid
                && ctime.load(Ordering::Acquire) == instance.creation_time_100ns
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_words(slots: usize) -> Vec<AtomicU64> {
        (0..slots.saturating_mul(AMSI_LINEAGE_SLOT_WORDS))
            .map(|_| AtomicU64::new(0))
            .collect()
    }

    fn inst(pid: u32, creation_time_100ns: u64) -> ProcessInstance {
        ProcessInstance {
            pid,
            creation_time_100ns,
        }
    }

    #[test]
    fn pids_above_65536_do_not_alias_low_pids() {
        let words = table_words(4);
        let table = LineageTable::new(&words);
        table.insert(inst(65_540, 1_000)).expect("insert");
        assert!(table.contains(inst(65_540, 1_000)));
        assert!(!table.contains(inst(4, 1_000)));
        table.insert(inst(4, 2_000)).expect("insert");
        assert!(table.remove(inst(65_540, 1_000)));
        assert!(table.contains(inst(4, 2_000)));
        assert!(!table.contains(inst(65_540, 1_000)));
    }

    #[test]
    fn a_recycled_pid_with_a_newer_creation_time_is_a_different_process() {
        let words = table_words(2);
        let table = LineageTable::new(&words);
        table.insert(inst(4_321, 10)).expect("insert");
        assert!(table.contains(inst(4_321, 10)));
        assert!(!table.contains(inst(4_321, 11)));
        assert!(table.remove(inst(4_321, 10)));
        assert!(!table.remove(inst(4_321, 10)));
        table.insert(inst(4_321, 11)).expect("reinsert");
        assert!(!table.contains(inst(4_321, 10)));
    }

    #[test]
    fn invalid_instances_and_a_full_table_are_refused() {
        let words = table_words(1);
        let table = LineageTable::new(&words);
        assert_eq!(
            table.insert(inst(0, 5)),
            Err(LineageTableError::InvalidInstance)
        );
        assert_eq!(
            table.insert(inst(5, 0)),
            Err(LineageTableError::InvalidInstance)
        );
        assert!(!table.contains(inst(0, 0)), "empty slots never match");
        table.insert(inst(5, 5)).expect("insert");
        table.insert(inst(5, 5)).expect("idempotent");
        assert_eq!(
            table.insert(inst(6, 6)),
            Err(LineageTableError::Full { slots: 1 })
        );
        assert_eq!(lineage_table_bytes(4), Some(64));
    }
}
