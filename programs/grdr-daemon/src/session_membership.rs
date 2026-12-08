// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Session membership registry mapping hook-registered agent sessions (`session_id`,
//! `CallerPrincipal`) to OS containment and lineage boundaries (Linux cgroup v2, Windows Job
//! Objects, macOS Endpoint Security process trees, and verified `(pid, start_time)` entries).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use grdr_peer_os::{MAX_PARENT_CHAIN_DEPTH, OsPeerReader, PeerReader};
use grdr_ports::SensorProcessMetadata;
use grdr_sensor_macos::ProcessTreeKey;
use grdr_sensor_windows::WinJobObjectHandle;

use crate::types::CallerPrincipal;

pub(crate) const DEFAULT_MAX_SESSION_MEMBERSHIPS: usize = 256;
pub(crate) const DEFAULT_MAX_PID_BINDINGS: usize = 4_096;

#[derive(Debug, Clone)]
pub(crate) struct SessionMembershipRecord {
    pub(crate) session_id: String,
    pub(crate) owner: CallerPrincipal,
    pub(crate) cgroup_id: Option<u64>,
    pub(crate) cgroup_dir: Option<PathBuf>,
    pub(crate) win_job_name: Option<String>,
    pub(crate) win_job_handle: Option<Arc<WinJobObjectHandle>>,
    pub(crate) es_members: BTreeSet<ProcessTreeKey>,
    pub(crate) last_seen_s: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct MembershipMatch {
    pub(crate) session_id: String,
    pub(crate) owner: CallerPrincipal,
    pub(crate) cgroup_dir: Option<PathBuf>,
    pub(crate) win_job_name: Option<String>,
    pub(crate) win_job_handle: Option<Arc<WinJobObjectHandle>>,
    pub(crate) es_members: Vec<ProcessTreeKey>,
}

#[derive(Debug, Default)]
pub(crate) struct SessionMemberships {
    sessions: BTreeMap<String, SessionMembershipRecord>,
    by_cgroup: BTreeMap<u64, String>,
    by_win_job: BTreeMap<String, String>,
    by_es_member: BTreeMap<ProcessTreeKey, String>,
    by_pid: BTreeMap<(u32, u64), String>,
    by_pid_fallback: BTreeMap<u32, String>,
    max_sessions: usize,
    max_pid_bindings: usize,
}

impl SessionMemberships {
    pub(crate) fn new(max_sessions: usize, max_pid_bindings: usize) -> Self {
        Self {
            sessions: BTreeMap::new(),
            by_cgroup: BTreeMap::new(),
            by_win_job: BTreeMap::new(),
            by_es_member: BTreeMap::new(),
            by_pid: BTreeMap::new(),
            by_pid_fallback: BTreeMap::new(),
            max_sessions: max_sessions.max(16),
            max_pid_bindings: max_pid_bindings.max(64),
        }
    }

    pub(crate) fn is_ignorable_system_pid(pid: u32) -> bool {
        pid == 0
            || pid == std::process::id()
            || (cfg!(unix) && pid <= 2)
            || (cfg!(windows) && pid <= 4)
    }

    pub(crate) fn register_hook_session(
        &mut self,
        session_id: &str,
        owner: &CallerPrincipal,
        peer_pid: Option<u32>,
        now_s: i64,
    ) -> bool {
        if !self.upsert_session(session_id, owner, now_s) {
            return false;
        }
        if let Some(pid) = peer_pid
            && !Self::is_ignorable_system_pid(pid)
        {
            let start_time = live_pid_start_time(pid);
            self.bind_pid_internal(pid, start_time, session_id);
        }
        true
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn register_linux_cgroup(
        &mut self,
        session_id: &str,
        owner: &CallerPrincipal,
        cgroup_id: u64,
        cgroup_dir: Option<PathBuf>,
        now_s: i64,
    ) -> bool {
        if cgroup_id == 0 || !self.upsert_session(session_id, owner, now_s) {
            return false;
        }
        if let Some(prev_sid) = self.by_cgroup.get(&cgroup_id)
            && prev_sid != session_id
            && self
                .sessions
                .get(prev_sid)
                .is_some_and(|rec| !rec.owner.same_account(owner))
        {
            return false;
        }
        if let Some(record) = self.sessions.get_mut(session_id) {
            if let Some(old_cg) = record.cgroup_id.filter(|id| *id != cgroup_id) {
                self.by_cgroup.remove(&old_cg);
            }
            record.cgroup_id = Some(cgroup_id);
            record.cgroup_dir = cgroup_dir;
        }
        self.by_cgroup.insert(cgroup_id, session_id.to_owned());
        true
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn register_windows_job(
        &mut self,
        session_id: &str,
        owner: &CallerPrincipal,
        job_name: String,
        job_handle: Arc<WinJobObjectHandle>,
        now_s: i64,
    ) -> bool {
        if job_name.trim().is_empty() || !self.upsert_session(session_id, owner, now_s) {
            return false;
        }
        if let Some(prev_sid) = self.by_win_job.get(&job_name)
            && prev_sid != session_id
            && self
                .sessions
                .get(prev_sid)
                .is_some_and(|rec| !rec.owner.same_account(owner))
        {
            return false;
        }
        if let Some(record) = self.sessions.get_mut(session_id) {
            if let Some(old_job) = record.win_job_name.take().filter(|j| *j != job_name) {
                self.by_win_job.remove(&old_job);
            }
            record.win_job_name = Some(job_name.clone());
            record.win_job_handle = Some(job_handle);
        }
        self.by_win_job.insert(job_name, session_id.to_owned());
        true
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn register_macos_es_root(
        &mut self,
        session_id: &str,
        owner: &CallerPrincipal,
        root: ProcessTreeKey,
        now_s: i64,
    ) -> bool {
        if Self::is_ignorable_system_pid(root.pid) || !self.upsert_session(session_id, owner, now_s)
        {
            return false;
        }
        if let Some(prev_sid) = self.by_es_member.get(&root)
            && prev_sid != session_id
            && self
                .sessions
                .get(prev_sid)
                .is_some_and(|rec| !rec.owner.same_account(owner))
        {
            return false;
        }
        if let Some(record) = self.sessions.get_mut(session_id) {
            record.es_members.insert(root);
        }
        self.by_es_member.insert(root, session_id.to_owned());
        self.bind_pid_internal(root.pid, None, session_id);
        true
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn register_process(
        &mut self,
        session_id: &str,
        owner: &CallerPrincipal,
        pid: u32,
        start_time: Option<u64>,
        es_pidversion: Option<u32>,
        now_s: i64,
    ) -> bool {
        if Self::is_ignorable_system_pid(pid) || !self.upsert_session(session_id, owner, now_s) {
            return false;
        }
        if let Some(pidversion) = es_pidversion {
            let key = ProcessTreeKey { pid, pidversion };
            if let Some(record) = self.sessions.get_mut(session_id) {
                record.es_members.insert(key);
            }
            self.by_es_member.insert(key, session_id.to_owned());
        }
        self.bind_pid_internal(pid, start_time, session_id);
        true
    }

    pub(crate) fn resolve_for_sensor(
        &mut self,
        meta: &SensorProcessMetadata,
        now_s: i64,
    ) -> Option<MembershipMatch> {
        let matched_sid = self.find_matching_session_id(meta)?;
        let record = self.sessions.get_mut(&matched_sid)?;
        if !account_compatible(&record.owner, meta) {
            return None;
        }
        record.last_seen_s = now_s;
        let owner = record.owner.clone();
        let es_key = meta
            .pid
            .zip(meta.es_pidversion)
            .filter(|(pid, _)| !Self::is_ignorable_system_pid(*pid))
            .map(|(pid, pidversion)| ProcessTreeKey { pid, pidversion });
        if let Some(key) = es_key {
            record.es_members.insert(key);
        }
        let outcome = MembershipMatch {
            session_id: matched_sid.clone(),
            owner,
            cgroup_dir: record.cgroup_dir.clone(),
            win_job_name: record.win_job_name.clone(),
            win_job_handle: record.win_job_handle.clone(),
            es_members: record.es_members.iter().copied().collect(),
        };
        if let Some(key) = es_key {
            self.by_es_member.insert(key, matched_sid.clone());
        }
        if let Some(pid) = meta.pid.filter(|p| !Self::is_ignorable_system_pid(*p)) {
            self.bind_pid_internal(pid, meta.start_time, &matched_sid);
        }
        Some(outcome)
    }

    pub(crate) fn match_for_session(&self, session_id: &str) -> Option<MembershipMatch> {
        let record = self.sessions.get(session_id)?;
        Some(MembershipMatch {
            session_id: record.session_id.clone(),
            owner: record.owner.clone(),
            cgroup_dir: record.cgroup_dir.clone(),
            win_job_name: record.win_job_name.clone(),
            win_job_handle: record.win_job_handle.clone(),
            es_members: record.es_members.iter().copied().collect(),
        })
    }

    fn find_matching_session_id(&mut self, meta: &SensorProcessMetadata) -> Option<String> {
        if let Some(cg) = meta.cgroup_id.filter(|id| *id != 0)
            && let Some(sid) = self.by_cgroup.get(&cg)
            && self
                .sessions
                .get(sid)
                .is_some_and(|rec| account_compatible(&rec.owner, meta))
        {
            return Some(sid.clone());
        }
        if let Some(job) = meta.job_name.as_deref().filter(|j| !j.is_empty())
            && let Some(sid) = self.by_win_job.get(job)
            && self
                .sessions
                .get(sid)
                .is_some_and(|rec| account_compatible(&rec.owner, meta))
        {
            return Some(sid.clone());
        }
        if let Some((pid, ver)) = meta
            .pid
            .zip(meta.es_pidversion)
            .filter(|(pid, _)| !Self::is_ignorable_system_pid(*pid))
        {
            let key = ProcessTreeKey {
                pid,
                pidversion: ver,
            };
            if let Some(sid) = self.by_es_member.get(&key)
                && self
                    .sessions
                    .get(sid)
                    .is_some_and(|rec| account_compatible(&rec.owner, meta))
            {
                return Some(sid.clone());
            }
        }
        if let Some(pid) = meta.pid.filter(|p| !Self::is_ignorable_system_pid(*p))
            && let Some(sid) = self.lookup_pid_verified(pid, meta.start_time, meta)
        {
            return Some(sid);
        }
        if let Some(ppid) = meta.ppid.filter(|p| !Self::is_ignorable_system_pid(*p))
            && let Some(sid) = self.lookup_pid_verified(ppid, None, meta)
        {
            return Some(sid);
        }
        if let Some(pid) = meta.pid.filter(|p| !Self::is_ignorable_system_pid(*p))
            && let Some(sid) = self.resolve_live_ancestor_session(pid, meta)
        {
            return Some(sid);
        }
        None
    }

    fn lookup_pid_verified(
        &mut self,
        pid: u32,
        start_time: Option<u64>,
        meta: &SensorProcessMetadata,
    ) -> Option<String> {
        if let Some(start) = start_time.filter(|s| *s != 0) {
            if let Some(sid) = self.by_pid.get(&(pid, start))
                && self
                    .sessions
                    .get(sid)
                    .is_some_and(|rec| account_compatible(&rec.owner, meta))
            {
                return Some(sid.clone());
            }
            // Evict any reused PID binding with a different creation time.
            let stale: Vec<(u32, u64)> = self
                .by_pid
                .range((pid, 0)..=(pid, u64::MAX))
                .map(|(k, _)| *k)
                .filter(|(_, s)| *s != start)
                .collect();
            for key in stale {
                self.by_pid.remove(&key);
            }
            self.by_pid_fallback.remove(&pid);
            return None;
        }
        if let Some((_, sid)) = self
            .by_pid
            .range((pid, 0)..=(pid, u64::MAX))
            .find(|(_, sid)| {
                self.sessions
                    .get(*sid)
                    .is_some_and(|rec| account_compatible(&rec.owner, meta))
            })
        {
            return Some(sid.clone());
        }
        if let Some(sid) = self.by_pid_fallback.get(&pid)
            && self
                .sessions
                .get(sid)
                .is_some_and(|rec| account_compatible(&rec.owner, meta))
        {
            return Some(sid.clone());
        }
        None
    }

    fn resolve_live_ancestor_session(
        &mut self,
        pid: u32,
        meta: &SensorProcessMetadata,
    ) -> Option<String> {
        let chain = OsPeerReader
            .read_parent_chain(pid, MAX_PARENT_CHAIN_DEPTH)
            .ok()?;
        for node in chain.nodes.iter().skip(1) {
            if Self::is_ignorable_system_pid(node.pid) {
                break;
            }
            let start = (node.started_at_ticks != 0).then_some(node.started_at_ticks);
            if let Some(sid) = self.lookup_pid_verified(node.pid, start, meta) {
                return Some(sid);
            }
        }
        None
    }

    fn upsert_session(&mut self, session_id: &str, owner: &CallerPrincipal, now_s: i64) -> bool {
        if session_id.trim().is_empty() || !owner.identified() {
            return false;
        }
        if let Some(existing) = self.sessions.get_mut(session_id) {
            if !existing.owner.same_account(owner) {
                return false;
            }
            existing.last_seen_s = now_s;
            return true;
        }
        if self.sessions.len() >= self.max_sessions
            && let Some(oldest_sid) = self
                .sessions
                .iter()
                .min_by_key(|(_, rec)| rec.last_seen_s)
                .map(|(sid, _)| sid.clone())
        {
            self.remove_session(&oldest_sid);
        }
        self.sessions.insert(
            session_id.to_owned(),
            SessionMembershipRecord {
                session_id: session_id.to_owned(),
                owner: owner.clone(),
                cgroup_id: None,
                cgroup_dir: None,
                win_job_name: None,
                win_job_handle: None,
                es_members: BTreeSet::new(),
                last_seen_s: now_s,
            },
        );
        true
    }

    fn remove_session(&mut self, session_id: &str) {
        let Some(removed) = self.sessions.remove(session_id) else {
            return;
        };
        if let Some(cg) = removed.cgroup_id {
            self.by_cgroup.remove(&cg);
        }
        if let Some(job) = removed.win_job_name {
            self.by_win_job.remove(&job);
        }
        self.by_es_member.retain(|_, sid| sid != session_id);
        self.by_pid.retain(|_, sid| sid != session_id);
        self.by_pid_fallback.retain(|_, sid| sid != session_id);
    }

    fn bind_pid_internal(&mut self, pid: u32, start_time: Option<u64>, session_id: &str) {
        if Self::is_ignorable_system_pid(pid) {
            return;
        }
        let total_bindings = self.by_pid.len().saturating_add(self.by_pid_fallback.len());
        if total_bindings >= self.max_pid_bindings {
            if let Some(first) = self.by_pid_fallback.keys().next().copied() {
                self.by_pid_fallback.remove(&first);
            } else if let Some(first) = self.by_pid.keys().next().copied() {
                self.by_pid.remove(&first);
            }
        }
        if let Some(start) = start_time.filter(|s| *s != 0) {
            self.by_pid.insert((pid, start), session_id.to_owned());
        } else {
            self.by_pid_fallback.insert(pid, session_id.to_owned());
        }
    }
}

pub(crate) fn account_compatible(owner: &CallerPrincipal, meta: &SensorProcessMetadata) -> bool {
    if !owner.identified() {
        return false;
    }
    if let Some(ev_uid) = meta.uid
        && let Some(own_uid) = owner.uid
        && ev_uid != own_uid
    {
        return false;
    }
    if let Some(ev_sid) = meta.windows_sid.as_deref()
        && let Some(own_sid) = owner.windows_sid.as_deref()
        && !ev_sid.eq_ignore_ascii_case(own_sid)
    {
        return false;
    }
    true
}

fn live_pid_start_time(pid: u32) -> Option<u64> {
    let chain = OsPeerReader.read_parent_chain(pid, 1).ok()?;
    chain
        .nodes
        .first()
        .map(|node| node.started_at_ticks)
        .filter(|ticks| *ticks != 0)
}
