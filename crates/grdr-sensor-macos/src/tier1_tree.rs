// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Tracks Tier 1 discovered agent roots and their descendant process trees so
//! `MacOsTier1EventSource` emits fork, exec, and exit events without Endpoint Security.

use std::collections::{BTreeMap, BTreeSet};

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
    parent_pid: u32,
    harness_id: String,
    exec_reported: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Tier1ProcessTree {
    roots: BTreeMap<u32, TrackedAgentRoot>,
    descendants: BTreeMap<u32, TrackedDescendant>,
}

impl Tier1ProcessTree {
    pub(crate) fn observe(
        &mut self,
        catalogue: &HarnessCatalogue,
        live_procs: &[MacOsProcessIdentity],
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) -> BTreeSet<u32> {
        let mut live_pids = BTreeSet::new();
        for proc_id in live_procs {
            live_pids.insert(proc_id.key.pid);
            if events.len() >= max_events {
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
            let matched_id = matched.id.clone();
            if self
                .roots
                .get(&proc_id.key.pid)
                .is_some_and(|e| e.key == proc_id.key)
            {
                continue;
            }
            self.descendants.remove(&proc_id.key.pid);
            let seq = next_seq();
            let session_id = format!("tier1-{matched_id}-{}", proc_id.key.pid);
            self.roots.insert(
                proc_id.key.pid,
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
                seq_num: seq,
                agent_name: matched_id,
                target: proc_id.executable_path.clone(),
                timestamp: now,
            });
        }

        // Fixed-point loop links grandchildren even when listed before their parent.
        loop {
            let mut progress = false;
            for proc_id in live_procs {
                if events.len() >= max_events {
                    return live_pids;
                }
                if self.observe_descendant(proc_id, max_events, now, next_seq, events) {
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
        live_pids
    }

    pub(crate) fn emit_exits(
        &mut self,
        live_pids: &BTreeSet<u32>,
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) {
        let exited_roots: Vec<(u32, TrackedAgentRoot)> = self
            .roots
            .iter()
            .filter(|(pid, _)| !live_pids.contains(pid))
            .map(|(pid, root)| (*pid, root.clone()))
            .collect();
        for (pid, root) in exited_roots {
            if events.len() >= max_events {
                return;
            }
            self.roots.remove(&pid);
            events.push(exit_event(root.key, pid, root.harness_id, next_seq(), now));
        }

        let exited_children: Vec<(u32, TrackedDescendant)> = self
            .descendants
            .iter()
            .filter(|(pid, _)| !live_pids.contains(pid))
            .map(|(pid, child)| (*pid, child.clone()))
            .collect();
        for (pid, child) in exited_children {
            if events.len() >= max_events {
                return;
            }
            self.descendants.remove(&pid);
            events.push(exit_event(
                child.key,
                pid,
                child.harness_id,
                next_seq(),
                now,
            ));
        }
    }

    fn tracked_parent_for(&self, parent_pid: u32) -> Option<(ProcessTreeKey, String)> {
        if parent_pid == 0 {
            return None;
        }
        if let Some(root) = self.roots.get(&parent_pid) {
            return Some((root.key, root.harness_id.clone()));
        }
        self.descendants
            .get(&parent_pid)
            .map(|child| (child.key, child.harness_id.clone()))
    }

    fn observe_descendant(
        &mut self,
        proc_id: &MacOsProcessIdentity,
        max_events: usize,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) -> bool {
        let pid = proc_id.key.pid;
        if self.roots.contains_key(&pid) {
            return false;
        }
        if let Some(prev) = self.descendants.get(&pid).cloned() {
            return self.update_descendant(prev, proc_id, now, next_seq, events);
        }
        if proc_id.parent_pid == pid {
            return false;
        }
        let Some((parent_key, harness_id)) = self.tracked_parent_for(proc_id.parent_pid) else {
            return false;
        };
        if self.roots.len().saturating_add(self.descendants.len()) >= MAX_TRACKED_TREE_MEMBERS {
            return false;
        }
        events.push(MacOsRawEvent::EsEvent {
            payload: EsEventPayload::NotifyFork {
                parent: parent_key,
                child: audit_token_for(proc_id),
            },
            seq_num: next_seq(),
            agent_name: harness_id.clone(),
            target: proc_id.executable_path.clone(),
            timestamp: now,
        });
        let exec_reported = if events.len() < max_events {
            events.push(notify_exec_event(
                proc_id.key,
                proc_id,
                &harness_id,
                next_seq(),
                now,
            ));
            true
        } else {
            false
        };
        self.descendants.insert(
            pid,
            TrackedDescendant {
                key: proc_id.key,
                parent_pid: proc_id.parent_pid,
                harness_id,
                exec_reported,
            },
        );
        true
    }

    fn update_descendant(
        &mut self,
        prev: TrackedDescendant,
        proc_id: &MacOsProcessIdentity,
        now: Timestamp,
        next_seq: &mut impl FnMut() -> u64,
        events: &mut Vec<MacOsRawEvent>,
    ) -> bool {
        let pid = proc_id.key.pid;
        if prev.key == proc_id.key {
            if prev.exec_reported {
                return false;
            }
            events.push(notify_exec_event(
                prev.key,
                proc_id,
                &prev.harness_id,
                next_seq(),
                now,
            ));
            if let Some(entry) = self.descendants.get_mut(&pid) {
                entry.exec_reported = true;
            }
            return true;
        }
        // A changed pidversion under the same or a tracked parent indicates exec;
        // otherwise treat the PID as recycled and close the prior member cleanly.
        if proc_id.parent_pid == prev.parent_pid
            || self.tracked_parent_for(proc_id.parent_pid).is_some()
        {
            events.push(notify_exec_event(
                prev.key,
                proc_id,
                &prev.harness_id,
                next_seq(),
                now,
            ));
            self.descendants.insert(
                pid,
                TrackedDescendant {
                    key: proc_id.key,
                    parent_pid: proc_id.parent_pid,
                    harness_id: prev.harness_id,
                    exec_reported: true,
                },
            );
        } else {
            self.descendants.remove(&pid);
            events.push(exit_event(prev.key, pid, prev.harness_id, next_seq(), now));
        }
        true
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
