// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded single-worker queue, RAII in-flight deduplication, and LRU cache for daemon
//! workspace artifact scans.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::mpsc::{SyncSender, sync_channel};

use grdr_model::ArtifactEntry;
use jiff::Timestamp;

use crate::state::DaemonState;
use crate::workspace_artifacts::{WsScanLimits, run_workspace_scan};

static WORKSPACE_WORKER: OnceLock<Option<SyncSender<WsScanJob>>> = OnceLock::new();

pub(crate) struct WsScanJob {
    pub(crate) state: DaemonState,
    pub(crate) raw_path: PathBuf,
    pub(crate) tentative_key: (PathBuf, String),
    pub(crate) digest: String,
    pub(crate) device_name: String,
    pub(crate) now: Timestamp,
    pub(crate) limits: WsScanLimits,
}

pub(crate) struct InFlightGuard<'a> {
    state: &'a DaemonState,
    key: Option<(PathBuf, String)>,
}

impl<'a> InFlightGuard<'a> {
    pub(crate) fn new(state: &'a DaemonState, key: (PathBuf, String)) -> Self {
        Self {
            state,
            key: Some(key),
        }
    }

    pub(crate) fn current_key(&self) -> Option<&(PathBuf, String)> {
        self.key.as_ref()
    }

    /// Atomically swaps the tentative in-flight slot to `canon_key`, holding at most one slot.
    pub(crate) fn swap_to_canonical(&mut self, canon_key: &(PathBuf, String)) -> bool {
        let Some(old_key) = self.key.take() else {
            return false;
        };
        if &old_key == canon_key {
            self.key = Some(old_key);
            return true;
        }
        let swapped = self.state.inner.lock().is_ok_and(|mut guard| {
            guard
                .workspace_artifacts
                .swap_in_flight(&old_key, canon_key)
        });
        if swapped {
            self.key = Some(canon_key.clone());
        }
        swapped
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take()
            && let Ok(mut guard) = self.state.inner.lock()
        {
            guard.workspace_artifacts.abandon(&key);
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct WorkspaceArtifactCache {
    pub(crate) entries: BTreeMap<(PathBuf, String), Vec<ArtifactEntry>>,
    lru_order: VecDeque<(PathBuf, String)>,
    pub(crate) in_flight: BTreeSet<(PathBuf, String)>,
    #[cfg(test)]
    pub(crate) scan_count: usize,
}

impl WorkspaceArtifactCache {
    /// Marks `key` most-recently used when cached; returns `true` if cached.
    pub(crate) fn touch(&mut self, key: &(PathBuf, String)) -> bool {
        if !self.entries.contains_key(key) {
            return false;
        }
        self.lru_order.retain(|existing| existing != key);
        self.lru_order.push_back(key.clone());
        true
    }

    pub(crate) fn try_begin(&mut self, key: &(PathBuf, String), max_in_flight: usize) -> bool {
        if self.touch(key)
            || self.in_flight.contains(key)
            || self.in_flight.len() >= max_in_flight.max(1)
        {
            return false;
        }
        self.in_flight.insert(key.clone());
        true
    }

    /// Replaces `old_key` with `new_key` in `in_flight` without freeing or adding a second slot.
    pub(crate) fn swap_in_flight(
        &mut self,
        old_key: &(PathBuf, String),
        new_key: &(PathBuf, String),
    ) -> bool {
        self.in_flight.remove(old_key);
        if self.touch(new_key) || self.in_flight.contains(new_key) {
            return false;
        }
        self.in_flight.insert(new_key.clone());
        true
    }

    pub(crate) fn finish(
        &mut self,
        key: (PathBuf, String),
        items: Vec<ArtifactEntry>,
        max_entries: usize,
    ) {
        self.in_flight.remove(&key);
        self.lru_order.retain(|existing| existing != &key);
        while self.entries.len() >= max_entries.max(1) {
            if let Some(evicted) = self.lru_order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.lru_order.push_back(key.clone());
        self.entries.insert(key, items);
        #[cfg(test)]
        {
            self.scan_count = self.scan_count.saturating_add(1);
        }
    }

    pub(crate) fn abandon(&mut self, key: &(PathBuf, String)) {
        self.in_flight.remove(key);
    }

    pub(crate) fn merge_into(&self, target: &mut Vec<ArtifactEntry>) {
        let mut seen: BTreeSet<String> = target.iter().map(|a| a.id.clone()).collect();
        for items in self.entries.values() {
            for item in items {
                if seen.insert(item.id.clone()) {
                    target.push(item.clone());
                }
            }
        }
    }
}

pub(crate) fn submit_scan_job(job: WsScanJob) {
    let queue_cap = job.limits.max_cache_entries.max(1);
    let state = job.state.clone();
    let tentative_key = job.tentative_key.clone();
    let tx = WORKSPACE_WORKER.get_or_init(|| spawn_worker(queue_cap));
    let queued = tx
        .as_ref()
        .is_some_and(|sender| sender.try_send(job).is_ok());
    if !queued && let Ok(mut guard) = state.inner.lock() {
        guard.workspace_artifacts.abandon(&tentative_key);
    }
}

fn spawn_worker(queue_cap: usize) -> Option<SyncSender<WsScanJob>> {
    let (tx, rx) = sync_channel::<WsScanJob>(queue_cap);
    std::thread::Builder::new()
        .name("grdr-ws-scan".into())
        .spawn(move || {
            for job in rx {
                run_workspace_scan(job);
            }
        })
        .ok()
        .map(|_| tx)
}
