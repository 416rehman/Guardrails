// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Per-session step counters with a fixed capacity: the least recently used counter is dropped.

use std::collections::BTreeMap;

#[derive(Debug)]
struct Counter {
    steps: u64,
    last_used: u64,
}

#[derive(Debug)]
pub(crate) struct StepCounters<K: Ord + Clone> {
    counters: BTreeMap<K, Counter>,
    clock: u64,
    capacity: usize,
}

impl<K: Ord + Clone> StepCounters<K> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            counters: BTreeMap::new(),
            clock: 0,
            capacity: capacity.max(1),
        }
    }

    /// Counts one more step for `key` and returns the new count.
    pub(crate) fn bump(&mut self, key: K) -> u64 {
        if !self.counters.contains_key(&key) && self.counters.len() >= self.capacity {
            self.drop_least_recently_used();
        }
        self.clock = self.clock.saturating_add(1);
        let counter = self.counters.entry(key).or_insert(Counter {
            steps: 0,
            last_used: 0,
        });
        counter.steps = counter.steps.saturating_add(1);
        counter.last_used = self.clock;
        counter.steps
    }

    fn drop_least_recently_used(&mut self) {
        let Some(oldest) = self
            .counters
            .iter()
            .min_by_key(|(_, counter)| counter.last_used)
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        self.counters.remove(&oldest);
    }
}

#[cfg(test)]
impl<K: Ord + Clone> StepCounters<K> {
    pub(crate) fn len(&self) -> usize {
        self.counters.len()
    }

    pub(crate) fn get(&self, key: &K) -> Option<&u64> {
        self.counters.get(key).map(|counter| &counter.steps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_table_drops_the_least_recently_used_key_not_the_smallest() {
        let mut counters = StepCounters::new(2);
        counters.bump("b");
        counters.bump("c");
        counters.bump("b");
        counters.bump("a");
        assert_eq!(counters.len(), 2);
        assert_eq!(counters.get(&"b"), Some(&2));
        assert_eq!(counters.get(&"a"), Some(&1));
        assert_eq!(counters.get(&"c"), None);
    }

    #[test]
    fn a_dropped_key_restarts_its_count() {
        let mut counters = StepCounters::new(1);
        assert_eq!(counters.bump("a"), 1);
        assert_eq!(counters.bump("a"), 2);
        counters.bump("z");
        assert_eq!(counters.bump("a"), 1);
    }

    #[test]
    fn zero_capacity_still_holds_one_counter() {
        let mut counters = StepCounters::new(0);
        assert_eq!(counters.bump("a"), 1);
        assert_eq!(counters.len(), 1);
    }
}
