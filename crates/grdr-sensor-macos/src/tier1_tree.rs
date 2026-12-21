// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Tracks Tier 1 discovered agent roots and their descendant process trees by
//! `(pid, pidversion)` so `MacOsTier1EventSource` emits fork, exec, and exit
//! events without Endpoint Security or cross-session PID-reuse hijacking.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use jiff::Timestamp;

use crate::MacOsRawEvent;
use crate::catalogue::HarnessCatalogue;
use crate::es_tree::{EsAuditToken, EsEventPayload, MAX_TRACKED_TREE_MEMBERS, ProcessTreeKey};
use crate::macos_probes::MacOsProcessIdentity;

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedAgentRoot {
    key: ProcessTreeKey,
    harness_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedDescendant {
    key: ProcessTreeKey,
    parent_key: ProcessTreeKey,
    harness_id: String,
    exec_reported: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Tier1ProcessTree {
    roots: BTreeMap<u32, TrackedAgentRoot>,
    descendants: BTreeMap<u32, TrackedDescendant>,
    dropped_members: u64,
}

impl Tier1ProcessTree {
    pub(crate) fn dropped_members(&self) -> u64 {
        self.dropped_members
    }

    pub(crate) fn take_dropped_members(&mut self) -> u64 {
        std::mem::take(&mut self.dropped_members)
    }

    pub(crate) fn observe(
        &mut self,
        catalogue: &HarnessCatalogue,
        live_procs: &[MacOsProcessIdentity],
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) {
        let mut live_by_pid: BTreeMap<u32, &MacOsProcessIdentity> = BTreeMap::new();
        let mut children_by_parent: BTreeMap<u32, Vec<&MacOsProcessIdentity>> = BTreeMap::new();
        for proc_id in live_procs {
            if proc_id.key.pid == 0 {
                continue;
            }
            live_by_pid.entry(proc_id.key.pid).or_insert(proc_id);
            if proc_id.parent_pid != 0 && proc_id.parent_pid != proc_id.key.pid {
                children_by_parent
                    .entry(proc_id.parent_pid)
                    .or_default()
                    .push(proc_id);
            }
        }

        // Retire exited or recycled roots and descendants before registering or
        // promoting replacements so an old ProcessTreeKey always receives NotifyExit.
        self.retire_roots(&live_by_pid, max_events, now, next_seq, events);
        self.update_or_retire_descendants(
            catalogue,
            &live_by_pid,
            max_events,
            now,
            next_seq,
            events,
        );
        self.register_roots(catalogue, live_procs, max_events, now, next_seq, events);
        self.discover_descendants_bfs(&children_by_parent, max_events, now, next_seq, events);
    }

    fn member_count(&self) -> usize {
        self.roots.len().saturating_add(self.descendants.len())
    }

    fn tracked_key_for_pid(&self, pid: u32) -> Option<ProcessTreeKey> {
        if let Some(root) = self.roots.get(&pid) {
            return Some(root.key);
        }
        self.descendants.get(&pid).map(|child| child.key)
    }

    fn retire_roots(
        &mut self,
        live_by_pid: &BTreeMap<u32, &MacOsProcessIdentity>,
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) {
        let stale: Vec<(u32, TrackedAgentRoot)> = self
            .roots
            .iter()
            .filter(|(pid, root)| live_by_pid.get(pid).is_none_or(|live| live.key != root.key))
            .map(|(pid, root)| (*pid, root.clone()))
            .collect();
        for (pid, root) in stale {
            if events.len() >= max_events {
                return;
            }
            self.roots.remove(&pid);
            events.push(exit_event(root.key, pid, root.harness_id, next_seq(), now));
        }
    }

    fn update_or_retire_descendants(
        &mut self,
        catalogue: &HarnessCatalogue,
        live_by_pid: &BTreeMap<u32, &MacOsProcessIdentity>,
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) {
        let current: Vec<(u32, TrackedDescendant)> = self
            .descendants
            .iter()
            .map(|(pid, child)| (*pid, child.clone()))
            .collect();
        for (pid, prev) in current {
            if events.len() >= max_events {
                return;
            }
            let Some(live) = live_by_pid.get(&pid).copied() else {
                self.descendants.remove(&pid);
                events.push(exit_event(prev.key, pid, prev.harness_id, next_seq(), now));
                continue;
            };
            if live.key == prev.key {
                if !prev.exec_reported {
                    events.push(notify_exec_event(
                        prev.key,
                        live,
                        &prev.harness_id,
                        next_seq(),
                        now,
                    ));
                    if let Some(entry) = self.descendants.get_mut(&pid) {
                        entry.exec_reported = true;
                    }
                }
                continue;
            }
            let promoted_to_root = catalogue
                .match_process(
                    &live.executable_path,
                    &live.argv,
                    live.signing_id.as_deref(),
                    live.team_id.as_deref(),
                )
                .is_some();
            // Treat a changed pidversion as exec only when both parent_pid and
            // parent_key still match the original tracked parent and it is not
            // being promoted to a root agent entry.
            let same_parent_instance = live.parent_pid == prev.parent_key.pid
                && self.tracked_key_for_pid(prev.parent_key.pid) == Some(prev.parent_key);
            if same_parent_instance && !promoted_to_root {
                events.push(notify_exec_event(
                    prev.key,
                    live,
                    &prev.harness_id,
                    next_seq(),
                    now,
                ));
                self.descendants.insert(
                    pid,
                    TrackedDescendant {
                        key: live.key,
                        parent_key: prev.parent_key,
                        harness_id: prev.harness_id,
                        exec_reported: true,
                    },
                );
            } else {
                self.descendants.remove(&pid);
                events.push(exit_event(prev.key, pid, prev.harness_id, next_seq(), now));
            }
        }
    }

    fn register_roots(
        &mut self,
        catalogue: &HarnessCatalogue,
        live_procs: &[MacOsProcessIdentity],
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) {
        for proc_id in live_procs {
            if events.len() >= max_events {
                return;
            }
            let pid = proc_id.key.pid;
            if pid == 0 {
                continue;
            }
            let Some(matched) = catalogue.match_process(
                &proc_id.executable_path,
                &proc_id.argv,
                proc_id.signing_id.as_deref(),
                proc_id.team_id.as_deref(),
            ) else {
                continue;
            };
            if self.roots.contains_key(&pid) {
                continue;
            }
            // Wait for a prior descendant with a different pidversion to emit
            // NotifyExit before promoting this PID.
            if self
                .descendants
                .get(&pid)
                .is_some_and(|prev| prev.key != proc_id.key)
            {
                continue;
            }
            let promoting_same_key = self
                .descendants
                .get(&pid)
                .is_some_and(|prev| prev.key == proc_id.key);
            if !promoting_same_key && self.member_count() >= MAX_TRACKED_TREE_MEMBERS {
                self.dropped_members = self.dropped_members.saturating_add(1);
                continue;
            }
            let matched_id = matched.id.clone();
            self.descendants.remove(&pid);
            let session_id = format!("tier1-{matched_id}-{pid}");
            self.roots.insert(
                pid,
                TrackedAgentRoot {
                    key: proc_id.key,
                    harness_id: matched_id.clone(),
                },
            );
            events.push(MacOsRawEvent::EsEvent {
                payload: EsEventPayload::RegisterAgentRoot {
                    root: audit_token_for(proc_id),
                    session_id,
                },
                seq_num: next_seq(),
                agent_name: matched_id,
                target: proc_id.executable_path.clone(),
                timestamp: now,
            });
        }
    }

    fn discover_descendants_bfs(
        &mut self,
        children_by_parent: &BTreeMap<u32, Vec<&MacOsProcessIdentity>>,
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) {
        let mut queue: VecDeque<(ProcessTreeKey, String)> = VecDeque::new();
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        for root in self.roots.values() {
            if visited.insert(root.key.pid) {
                queue.push_back((root.key, root.harness_id.clone()));
            }
        }
        for child in self.descendants.values() {
            if visited.insert(child.key.pid) {
                queue.push_back((child.key, child.harness_id.clone()));
            }
        }

        while let Some((parent_key, harness_id)) = queue.pop_front() {
            let Some(children) = children_by_parent.get(&parent_key.pid) else {
                continue;
            };
            for child in children {
                if events.len() >= max_events {
                    return;
                }
                let child_pid = child.key.pid;
                if self.roots.contains_key(&child_pid) || self.descendants.contains_key(&child_pid)
                {
                    continue;
                }
                if self.member_count() >= MAX_TRACKED_TREE_MEMBERS {
                    self.dropped_members = self.dropped_members.saturating_add(1);
                    return;
                }
                events.push(MacOsRawEvent::EsEvent {
                    payload: EsEventPayload::NotifyFork {
                        parent: parent_key,
                        child: audit_token_for(child),
                    },
                    seq_num: next_seq(),
                    agent_name: harness_id.clone(),
                    target: child.executable_path.clone(),
                    timestamp: now,
                });
                let exec_reported = if events.len() < max_events {
                    events.push(notify_exec_event(
                        child.key,
                        child,
                        &harness_id,
                        next_seq(),
                        now,
                    ));
                    true
                } else {
                    false
                };
                self.descendants.insert(
                    child_pid,
                    TrackedDescendant {
                        key: child.key,
                        parent_key,
                        harness_id: harness_id.clone(),
                        exec_reported,
                    },
                );
                if visited.insert(child_pid) {
                    queue.push_back((child.key, harness_id.clone()));
                }
            }
        }
    }
}

fn audit_token_for(proc_id: &MacOsProcessIdentity) -> EsAuditToken {
    EsAuditToken {
        key: proc_id.key,
        uid: proc_id.uid,
        team_id: proc_id.team_id.clone(),
    }
}

fn notify_exec_event(
    old_key: ProcessTreeKey,
    proc_id: &MacOsProcessIdentity,
    harness_id: &str,
    seq_num: u64,
    timestamp: Timestamp,
) -> MacOsRawEvent {
    MacOsRawEvent::EsEvent {
        payload: EsEventPayload::NotifyExec {
            old_key,
            new_token: audit_token_for(proc_id),
            executable_path: proc_id.executable_path.clone(),
        },
        seq_num,
        agent_name: harness_id.to_string(),
        target: proc_id.executable_path.clone(),
        timestamp,
    }
}

fn exit_event(
    key: ProcessTreeKey,
    pid: u32,
    harness_id: String,
    seq_num: u64,
    timestamp: Timestamp,
) -> MacOsRawEvent {
    MacOsRawEvent::EsEvent {
        payload: EsEventPayload::NotifyExit { key },
        seq_num,
        agent_name: harness_id,
        target: format!("pid:{pid}"),
        timestamp,
    }
}
