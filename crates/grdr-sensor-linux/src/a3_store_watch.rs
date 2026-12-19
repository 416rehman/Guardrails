// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use grdr_model::log_safe::sanitize_log_fragment;
use grdr_model::{ActionClass, Finding, FindingClass, FindingLifecycle, FindingSeverity};

pub use crate::a3_store_watchlist::{AgentStoreWatchList, default_agent_store_watchlist};
use crate::a3_store_watchlist::{catalogue_read_limit, max_watched_inodes};
use crate::catalogue::HarnessCatalogue;
use crate::ebpf_decoder::{current_boot_wall_offset_ns, kernel_monotonic_to_wall};
use crate::ebpf_wire::{DecodedPayload, DecodedRingEvent};
use crate::kernel_abi::{OPEN_ACCESS_MODE_MASK, OPEN_FLAG_WRONLY};
use crate::limits::sensor_limit;

const PID_ORDER_COMPACT_FLOOR: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStoreEvent<'a> {
    pub seq: u64,
    pub pid: u32,
    pub ppid: u32,
    pub cgroup_id: u64,
    pub comm: &'a str,
    pub cmdline: &'a [String],
    pub exe_path: Option<&'a str>,
    pub target_path: &'a str,
    pub is_write: bool,
    pub timestamp: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreAccessOutcome {
    NotProtectedStore,
    AgentMainSelfRead,
    AgentSubprocessStoreRead,
    NonAgentInfostealerRead(Box<Finding>),
}

#[derive(Debug, Default)]
pub struct AgentStoreTracker {
    watch: Option<AgentStoreWatchList>,
    proc_root: Option<PathBuf>,
    agent_main_pids: HashSet<u32>,
    agent_pid_order: VecDeque<(u64, u32)>,
    next_pid_seq: u64,
    pid_info: HashMap<u32, (u64, u32, String)>,
    pid_order: VecDeque<(u64, u32)>,
    watched_inodes: HashMap<(u64, u64), String>,
    boot_wall_offset_override: Option<i128>,
    findings: Vec<Finding>,
}

impl AgentStoreTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_watchlist(mut self, watch: AgentStoreWatchList) -> Self {
        self.watch = Some(watch);
        self
    }

    pub fn with_proc_root(mut self, proc_root: PathBuf) -> Self {
        self.proc_root = Some(proc_root);
        self
    }

    pub const fn with_boot_wall_offset_ns(mut self, offset_ns: i128) -> Self {
        self.boot_wall_offset_override = Some(offset_ns);
        self
    }

    pub fn register_watched_inode(&mut self, dev: u64, ino: u64, path: String) {
        if ino == 0 {
            return;
        }
        let key = (dev, ino);
        if self.watched_inodes.contains_key(&key)
            || self.watched_inodes.len() < max_watched_inodes()
        {
            self.watched_inodes.insert(key, path);
        }
    }

    pub fn sync_watched_inodes(&mut self, entries: impl IntoIterator<Item = (u64, u64, String)>) {
        self.watched_inodes.clear();
        let cap = max_watched_inodes();
        for (dev, ino, path) in entries {
            if self.watched_inodes.len() >= cap {
                break;
            }
            if ino != 0 {
                self.watched_inodes.insert((dev, ino), path);
            }
        }
    }

    /// Removes exited or non-agent PIDs from `agent_main_pids` using live `/proc` state when
    /// configured, preventing PID-reuse suppression of A3 findings for unmanaged processes.
    pub fn prune_dead_agent_pids(&mut self, catalogue: &HarnessCatalogue) {
        let Some(proc_root) = self.proc_root.as_deref() else {
            return;
        };
        let stale: Vec<u32> = self
            .agent_main_pids
            .iter()
            .copied()
            .filter(|&pid| !is_live_agent_pid(proc_root, pid, catalogue))
            .collect();
        if stale.is_empty() {
            return;
        }
        for pid in stale {
            self.agent_main_pids.remove(&pid);
            self.pid_info.remove(&pid);
        }
        self.compact_agent_pid_order();
        self.compact_pid_order();
    }

    fn event_timestamp(&self, monotonic_ns: u64) -> Timestamp {
        let offset = self
            .boot_wall_offset_override
            .or_else(current_boot_wall_offset_ns);
        kernel_monotonic_to_wall(monotonic_ns, offset)
    }

    fn compact_pid_order(&mut self) {
        let limit = self
            .pid_info
            .len()
            .saturating_mul(2)
            .max(PID_ORDER_COMPACT_FLOOR);
        if self.pid_order.len() < limit {
            return;
        }
        self.pid_order.retain(|(seq, pid)| {
            self.pid_info
                .get(pid)
                .is_some_and(|(cur_seq, _, _)| *cur_seq == *seq)
        });
    }

    fn compact_agent_pid_order(&mut self) {
        let limit = self
            .agent_main_pids
            .len()
            .saturating_mul(2)
            .max(PID_ORDER_COMPACT_FLOOR);
        if self.agent_pid_order.len() < limit {
            return;
        }
        self.agent_pid_order.retain(|(seq, pid)| {
            self.agent_main_pids.contains(pid)
                && self
                    .pid_info
                    .get(pid)
                    .is_some_and(|(cur_seq, _, _)| *cur_seq == *seq)
        });
    }

    fn record_pid(&mut self, tgid: u32, ppid: u32, comm: String) -> u64 {
        let cap = max_tracked_processes();
        if !self.pid_info.contains_key(&tgid) && self.pid_info.len() >= cap {
            self.evict_oldest_non_agent();
        }
        let seq = self.next_pid_seq;
        self.next_pid_seq = self.next_pid_seq.wrapping_add(1);
        self.pid_info.insert(tgid, (seq, ppid, comm));
        self.pid_order.push_back((seq, tgid));
        self.compact_pid_order();
        seq
    }

    fn record_agent_main_pid(&mut self, tgid: u32, seq: u64, catalogue: &HarnessCatalogue) {
        let cap = max_tracked_processes();
        if cap == 0 {
            return;
        }
        if !self.agent_main_pids.contains(&tgid) && self.agent_main_pids.len() >= cap {
            self.prune_dead_agent_pids(catalogue);
            while self.agent_main_pids.len() >= cap {
                let Some((old_seq, old_pid)) = self.agent_pid_order.pop_front() else {
                    if let Some(&any_pid) = self.agent_main_pids.iter().next() {
                        self.agent_main_pids.remove(&any_pid);
                        self.pid_info.remove(&any_pid);
                    } else {
                        break;
                    }
                    continue;
                };
                if self.agent_main_pids.contains(&old_pid)
                    && self
                        .pid_info
                        .get(&old_pid)
                        .is_none_or(|(cur_seq, _, _)| *cur_seq == old_seq)
                {
                    self.agent_main_pids.remove(&old_pid);
                    self.pid_info.remove(&old_pid);
                }
            }
        }
        self.agent_main_pids.insert(tgid);
        self.agent_pid_order.push_back((seq, tgid));
        self.compact_agent_pid_order();
    }

    fn evict_oldest_non_agent(&mut self) {
        let limit = self.pid_order.len();
        for _ in 0..limit {
            let Some((seq, candidate)) = self.pid_order.pop_front() else {
                break;
            };
            let Some((cur_seq, _, _)) = self.pid_info.get(&candidate) else {
                continue;
            };
            if *cur_seq != seq {
                continue;
            }
            if self.agent_main_pids.contains(&candidate) {
                self.pid_order.push_back((seq, candidate));
                continue;
            }
            if self.pid_info.remove(&candidate).is_some() {
                return;
            }
        }
        while let Some((seq, fallback)) = self.pid_order.pop_front() {
            if self
                .pid_info
                .get(&fallback)
                .is_some_and(|(cur_seq, _, _)| *cur_seq == seq)
            {
                self.pid_info.remove(&fallback);
                self.agent_main_pids.remove(&fallback);
                return;
            }
        }
    }

    pub fn observe_decoded(
        &mut self,
        event: &DecodedRingEvent,
        catalogue: &HarnessCatalogue,
        device_id: &str,
        device_name: &str,
    ) {
        let tgid = event.header.tgid;
        match &event.payload {
            DecodedPayload::Execve {
                ppid,
                comm,
                filename,
                argv_preview,
                ..
            } => {
                let seq = self.record_pid(tgid, *ppid, comm.clone());
                let argv: Vec<String> = argv_preview
                    .split_whitespace()
                    .map(ToString::to_string)
                    .collect();
                let is_agent = catalogue
                    .match_process(comm, &argv, Some(filename), &[])
                    .is_some();
                if is_agent && !self.agent_main_pids.contains(ppid) {
                    self.record_agent_main_pid(tgid, seq, catalogue);
                } else if !is_agent {
                    self.agent_main_pids.remove(&tgid);
                }
            }
            DecodedPayload::ProcExit => {
                self.pid_info.remove(&tgid);
                self.agent_main_pids.remove(&tgid);
                self.compact_agent_pid_order();
                self.compact_pid_order();
            }
            DecodedPayload::FileOp {
                op: 0,
                flags,
                cgroup_id,
                dev,
                ino,
                path,
                ..
            } if (flags & OPEN_ACCESS_MODE_MASK) != OPEN_FLAG_WRONLY => {
                let target_path = if *ino != 0 {
                    self.watched_inodes
                        .get(&(*dev, *ino))
                        .map_or(path.as_str(), String::as_str)
                } else {
                    path.as_str()
                };
                if !self
                    .watch
                    .as_ref()
                    .unwrap_or_else(|| default_agent_store_watchlist())
                    .matches_path(target_path)
                {
                    return;
                }
                let live_snap = self
                    .proc_root
                    .as_deref()
                    .and_then(|root| crate::read_pid_snapshot(root, tgid, catalogue_read_limit()));
                if let Some(ref snap) = live_snap {
                    let live_is_agent = catalogue
                        .match_process(&snap.comm, &snap.cmdline, snap.exe_path.as_deref(), &[])
                        .is_some();
                    if !live_is_agent && self.agent_main_pids.remove(&tgid) {
                        self.pid_info.remove(&tgid);
                    }
                } else if self.proc_root.is_some() && self.agent_main_pids.contains(&tgid) {
                    let cached_matches = self.pid_info.get(&tgid).is_some_and(|(_, _, c)| {
                        catalogue.match_process(c, &[], None, &[]).is_some()
                    });
                    if !cached_matches {
                        self.agent_main_pids.remove(&tgid);
                        self.pid_info.remove(&tgid);
                    }
                }
                let ppid = live_snap.as_ref().map_or_else(
                    || self.pid_info.get(&tgid).map_or(0u32, |(_, p, _)| *p),
                    |snap| snap.ppid,
                );
                if ppid > 0
                    && self.agent_main_pids.contains(&ppid)
                    && let Some(root) = self.proc_root.as_deref()
                    && !is_live_agent_pid(root, ppid, catalogue)
                {
                    self.agent_main_pids.remove(&ppid);
                    self.pid_info.remove(&ppid);
                }
                let (comm, cmdline, exe_path) = if let Some(ref snap) = live_snap {
                    (
                        snap.comm.as_str(),
                        snap.cmdline.as_slice(),
                        snap.exe_path.as_deref(),
                    )
                } else {
                    let c = self.pid_info.get(&tgid).map_or("", |(_, _, c)| c.as_str());
                    (c, &[][..], None)
                };
                let ts = self.event_timestamp(event.header.timestamp_ns);
                let store_ev = AgentStoreEvent {
                    seq: event.header.seq,
                    pid: tgid,
                    ppid,
                    cgroup_id: *cgroup_id,
                    comm,
                    cmdline,
                    exe_path,
                    target_path,
                    is_write: false,
                    timestamp: ts,
                };
                let watch = self
                    .watch
                    .as_ref()
                    .unwrap_or_else(|| default_agent_store_watchlist());
                if let StoreAccessOutcome::NonAgentInfostealerRead(finding) =
                    evaluate_agent_store_read(
                        watch,
                        catalogue,
                        &self.agent_main_pids,
                        &store_ev,
                        device_id,
                        device_name,
                    )
                    && self.findings.len() < max_pending_findings()
                {
                    self.findings.push(*finding);
                }
            }
            _ => {}
        }
    }

    pub fn take_findings(&mut self) -> Vec<Finding> {
        std::mem::take(&mut self.findings)
    }
}

fn max_tracked_processes() -> usize {
    sensor_limit(|limits| limits.store_watch_processes_max) as usize
}

fn max_pending_findings() -> usize {
    sensor_limit(|limits| limits.store_watch_findings_max) as usize
}

fn is_live_agent_pid(proc_root: &Path, pid: u32, catalogue: &HarnessCatalogue) -> bool {
    crate::read_pid_snapshot(proc_root, pid, catalogue_read_limit()).is_some_and(|snap| {
        catalogue
            .match_process(&snap.comm, &snap.cmdline, snap.exe_path.as_deref(), &[])
            .is_some()
    })
}

pub fn evaluate_agent_store_read(
    watch: &AgentStoreWatchList,
    catalogue: &HarnessCatalogue,
    tracked_agent_main_pids: &HashSet<u32>,
    event: &AgentStoreEvent<'_>,
    device_id: &str,
    device_name: &str,
) -> StoreAccessOutcome {
    if event.is_write || !watch.matches_path(event.target_path) {
        return StoreAccessOutcome::NotProtectedStore;
    }

    let actor_match = catalogue.match_process(event.comm, event.cmdline, event.exe_path, &[]);
    if tracked_agent_main_pids.contains(&event.pid) || actor_match.is_some() {
        return StoreAccessOutcome::AgentMainSelfRead;
    }
    if event.ppid > 0 && tracked_agent_main_pids.contains(&event.ppid) {
        return StoreAccessOutcome::AgentSubprocessStoreRead;
    }

    let safe_comm = sanitize_log_fragment(event.comm, 64);
    let safe_target = sanitize_log_fragment(event.target_path, 256);
    let actor_label = if safe_comm.is_empty() {
        "non-agent-process".to_string()
    } else {
        safe_comm
    };

    let finding = Finding {
        organisation: None,
        id: format!("fnd-a3-store-{}-{}", event.pid, event.seq),
        session_id: format!("sess-cg-{}", event.cgroup_id),
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        agent_name: actor_label.clone(),
        class: FindingClass::Threat,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some("grdr.det.core.r32.non-agent-store-read".into()),
        title: "Non-agent process read agent credential/configuration store".into(),
        summary: format!(
            "{} pid={} ppid={} action={:?} accessed protected agent-store target",
            actor_label,
            event.pid,
            event.ppid,
            ActionClass::FileRead
        ),
        target: safe_target,
        detected_at: event.timestamp,
    };
    StoreAccessOutcome::NonAgentInfostealerRead(Box::new(finding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SensorError;
    use crate::catalogue::{HarnessMatchKind, HarnessMatchRule};

    #[test]
    fn raises_a3_finding_only_for_non_agent_reads_of_claude_json() {
        let watch = default_agent_store_watchlist();
        assert!(watch.matches_path("/home/dev/.claude.json"));
        assert!(watch.matches_path("/root/.claude/.credentials.json"));
        assert!(!watch.matches_path("/home/dev/project/README.md"));

        let catalogue = HarnessCatalogue::from_rules(vec![HarnessMatchRule {
            id: "claude-code".into(),
            display_name: "Claude Code".into(),
            kind: HarnessMatchKind::CommExact,
            patterns: vec!["claude".into()],
        }]);
        let mut agent_pids = HashSet::new();
        agent_pids.insert(1042);

        let non_agent = AgentStoreEvent {
            seq: 1,
            pid: 9001,
            ppid: 1,
            cgroup_id: 77,
            comm: "python3",
            cmdline: &["python3".into(), "stealer.py".into()],
            exe_path: Some("/usr/bin/python3"),
            target_path: "/home/dev/.claude.json",
            is_write: false,
            timestamp: Timestamp::UNIX_EPOCH,
        };
        match evaluate_agent_store_read(watch, &catalogue, &agent_pids, &non_agent, "d1", "box") {
            StoreAccessOutcome::NonAgentInfostealerRead(f) => {
                assert_eq!(f.class, FindingClass::Threat);
                assert_eq!(
                    f.rule_id.as_deref(),
                    Some("grdr.det.core.r32.non-agent-store-read")
                );
                assert_eq!(f.target, "/home/dev/.claude.json");
            }
            other => panic!("expected A3 finding, got {other:?}"),
        }

        let agent_self = AgentStoreEvent {
            seq: 2,
            pid: 1042,
            ppid: 900,
            cgroup_id: 77,
            comm: "claude",
            cmdline: &["claude".into()],
            exe_path: Some("/usr/local/bin/claude"),
            target_path: "/home/dev/.claude.json",
            is_write: false,
            timestamp: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(
            evaluate_agent_store_read(watch, &catalogue, &agent_pids, &agent_self, "d1", "box"),
            StoreAccessOutcome::AgentMainSelfRead
        );

        let agent_child = AgentStoreEvent {
            seq: 3,
            pid: 2044,
            ppid: 1042,
            cgroup_id: 77,
            comm: "cat",
            cmdline: &["cat".into()],
            exe_path: Some("/bin/cat"),
            target_path: "/home/dev/.claude.json",
            is_write: false,
            timestamp: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(
            evaluate_agent_store_read(watch, &catalogue, &agent_pids, &agent_child, "d1", "box"),
            StoreAccessOutcome::AgentSubprocessStoreRead
        );
    }

    fn build_test_frame(kind: u16, channel: u8, seq: u64, tgid: u32, payload: &[u8]) -> Vec<u8> {
        use crate::ebpf_wire::{RING_EVENT_HEADER_LEN, RING_EVENT_MAGIC, RING_EVENT_VERSION};
        let mut frame = Vec::with_capacity(RING_EVENT_HEADER_LEN.saturating_add(payload.len()));
        frame.extend_from_slice(&RING_EVENT_MAGIC);
        frame.extend_from_slice(&RING_EVENT_VERSION.to_le_bytes());
        frame.extend_from_slice(&kind.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        frame.push(0);
        frame.push(channel);
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
        frame.extend_from_slice(&((u64::from(tgid) << 32) | u64::from(tgid)).to_le_bytes());
        frame.extend_from_slice(&((1000u64 << 32) | 1000u64).to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn exec_payload(ppid: u32, comm: &[u8], file: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&ppid.to_le_bytes());
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&42u64.to_le_bytes());
        p.push(comm.len() as u8);
        p.extend_from_slice(&(file.len() as u16).to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(comm);
        p.extend_from_slice(file);
        p
    }

    fn file_read_payload(path: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(0);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&42u64.to_le_bytes());
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&(path.len() as u16).to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(path);
        p
    }

    #[test]
    fn linux_sensor_emits_a3_finding_on_non_agent_claude_json_read() {
        use crate::LinuxSensor;
        use crate::ebpf_decoder::LinuxEventSource;
        use grdr_ports::SensorPort;
        use std::collections::VecDeque;

        struct QueueSource(VecDeque<Vec<u8>>);
        impl LinuxEventSource for QueueSource {
            fn poll_raw_frames(&mut self, max_frames: usize) -> Result<Vec<Vec<u8>>, SensorError> {
                let mut out = Vec::new();
                while out.len() < max_frames {
                    let Some(f) = self.0.pop_front() else {
                        break;
                    };
                    out.push(f);
                }
                Ok(out)
            }
        }

        let frames = VecDeque::from([
            build_test_frame(
                1,
                0,
                1,
                100,
                &exec_payload(1, b"claude", b"/usr/bin/claude"),
            ),
            build_test_frame(2, 1, 2, 100, &file_read_payload(b"/home/dev/.claude.json")),
            build_test_frame(1, 0, 3, 200, &exec_payload(1, b"curl", b"/usr/bin/curl")),
            build_test_frame(2, 1, 4, 200, &file_read_payload(b"/home/dev/.claude.json")),
        ]);
        let catalogue = HarnessCatalogue::from_rules(vec![HarnessMatchRule {
            id: "claude-code".into(),
            display_name: "Claude Code".into(),
            kind: HarnessMatchKind::CommExact,
            patterns: vec!["claude".into()],
        }]);
        let mut sensor =
            LinuxSensor::new(QueueSource(frames), catalogue, None, "dev-1", "linux-host");
        let events = sensor.poll_events(10).unwrap();
        assert_eq!(events.len(), 4);
        let findings = sensor.drain_findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].agent_name, "curl");
        assert_eq!(
            findings[0].rule_id.as_deref(),
            Some("grdr.det.core.r32.non-agent-store-read")
        );
        assert_eq!(findings[0].target, "/home/dev/.claude.json");
        let watch = default_agent_store_watchlist();
        assert!(watch.matches_path("/home/dev/../dev/.claude.json"));

        let rdwr_ev = DecodedRingEvent {
            header: crate::ebpf_wire::DecodedHeader {
                kind: crate::kernel_abi::RingEventKind::FileOpen,
                payload_len: 0,
                verdict: crate::kernel_abi::RingEventVerdict::Observed,
                channel: crate::kernel_abi::RingbufChannel::File,
                flags: 0,
                seq: 99,
                timestamp_ns: 1_700_000_000_000_000_000,
                tgid: 9001,
                pid: 9001,
                uid: 1000,
                gid: 1000,
            },
            payload: DecodedPayload::FileOp {
                op: 0,
                flags: 2,
                mode: 0,
                cgroup_id: 42,
                dev: 0,
                ino: 0,
                path: "/home/dev/.claude.json".into(),
                target_path: String::new(),
            },
        };
        let mut tracker =
            AgentStoreTracker::new().with_boot_wall_offset_ns(1_750_000_000_000_000_000);
        let cat2 = HarnessCatalogue::from_rules(vec![HarnessMatchRule {
            id: "claude-code".into(),
            display_name: "Claude Code".into(),
            kind: HarnessMatchKind::CommExact,
            patterns: vec!["claude".into()],
        }]);
        tracker.observe_decoded(&rdwr_ev, &cat2, "dev-1", "box");
        assert_eq!(tracker.take_findings().len(), 1);

        // Live kernel events carry basename + (dev, ino); inode map resolves full path and wall time.
        tracker.register_watched_inode(8, 404, "/home/dev/.claude.json".into());
        let live_kernel_ev = DecodedRingEvent {
            header: crate::ebpf_wire::DecodedHeader {
                kind: crate::kernel_abi::RingEventKind::FileOpen,
                payload_len: 0,
                verdict: crate::kernel_abi::RingEventVerdict::Observed,
                channel: crate::kernel_abi::RingbufChannel::File,
                flags: 0,
                seq: 100,
                timestamp_ns: 5_000_000_000,
                tgid: 9002,
                pid: 9002,
                uid: 1000,
                gid: 1000,
            },
            payload: DecodedPayload::FileOp {
                op: 0,
                flags: 0,
                mode: 1,
                cgroup_id: 42,
                dev: 8,
                ino: 404,
                path: ".claude.json".into(),
                target_path: String::new(),
            },
        };
        tracker.observe_decoded(&live_kernel_ev, &cat2, "dev-1", "box");
        let live_findings = tracker.take_findings();
        assert_eq!(live_findings.len(), 1);
        assert_eq!(live_findings[0].target, "/home/dev/.claude.json");
        assert_eq!(
            live_findings[0].detected_at.as_nanosecond(),
            1_750_000_005_000_000_000
        );

        let mut wronly_ev = live_kernel_ev;
        wronly_ev.header.seq = 101;
        if let DecodedPayload::FileOp { ref mut flags, .. } = wronly_ev.payload {
            *flags = 1;
        }
        tracker.observe_decoded(&wronly_ev, &cat2, "dev-1", "box");
        assert!(tracker.take_findings().is_empty());

        let mut churn = AgentStoreTracker::new();
        for i in 0u32..5_000 {
            let pid = 20_000u32.saturating_add(i);
            churn.record_pid(pid, 1, "worker".into());
            churn.pid_info.remove(&pid);
            churn.compact_pid_order();
        }
        assert!(
            churn.pid_order.len() <= PID_ORDER_COMPACT_FLOOR,
            "pid_order grew unbounded: {}",
            churn.pid_order.len()
        );
    }

    #[test]
    fn prunes_dead_and_recycled_unmanaged_agent_pids_and_bounds_whitelist() {
        let proc_root =
            std::env::temp_dir().join(format!("grdr-a3-proc-reuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proc_root);
        let p_agent = proc_root.join("500");
        std::fs::create_dir_all(&p_agent).expect("create fake /proc/500");
        std::fs::write(
            p_agent.join("status"),
            "Name:\tclaude\nPPid:\t1\nUid:\t1000\n",
        )
        .expect("write live claude status");
        std::fs::write(p_agent.join("cmdline"), b"claude\0").expect("write claude cmdline");

        let catalogue = HarnessCatalogue::from_rules(vec![HarnessMatchRule {
            id: "claude-code".into(),
            display_name: "Claude Code".into(),
            kind: HarnessMatchKind::CommExact,
            patterns: vec!["claude".into()],
        }]);
        let mut tracker = AgentStoreTracker::new().with_proc_root(proc_root.clone());

        let exec_claude = crate::ebpf_wire::decode_raw_frame(&build_test_frame(
            1,
            0,
            1,
            500,
            &exec_payload(1, b"claude", b"/usr/bin/claude"),
        ))
        .expect("decode exec");
        tracker.observe_decoded(&exec_claude, &catalogue, "dev-1", "box");
        assert!(tracker.agent_main_pids.contains(&500));

        let read_store = |seq: u64, tgid: u32| {
            crate::ebpf_wire::decode_raw_frame(&build_test_frame(
                2,
                1,
                seq,
                tgid,
                &file_read_payload(b"/home/dev/.claude.json"),
            ))
            .expect("decode read")
        };

        tracker.observe_decoded(&read_store(2, 500), &catalogue, "dev-1", "box");
        assert!(tracker.take_findings().is_empty());

        // Simulate PID 500 exiting without ProcExit and being recycled by a non-agent process
        // whose Execve was dropped or that forked without exec.
        std::fs::write(
            p_agent.join("status"),
            "Name:\tpython3\nPPid:\t1\nUid:\t1000\n",
        )
        .expect("overwrite status with recycled stealer");
        std::fs::write(p_agent.join("cmdline"), b"python3\0stealer.py\0")
            .expect("overwrite cmdline");

        tracker.observe_decoded(&read_store(3, 500), &catalogue, "dev-1", "box");
        let findings = tracker.take_findings();
        assert_eq!(
            findings.len(),
            1,
            "recycled PID must not inherit stale agent_main_pids exemption"
        );
        assert_eq!(findings[0].agent_name, "python3");
        assert!(!tracker.agent_main_pids.contains(&500));

        let p_dead = proc_root.join("501");
        std::fs::create_dir_all(&p_dead).expect("create fake /proc/501");
        std::fs::write(
            p_dead.join("status"),
            "Name:\tclaude\nPPid:\t1\nUid:\t1000\n",
        )
        .expect("write live claude 501");
        let exec_501 = crate::ebpf_wire::decode_raw_frame(&build_test_frame(
            1,
            0,
            4,
            501,
            &exec_payload(1, b"claude", b"/usr/bin/claude"),
        ))
        .expect("decode exec 501");
        tracker.observe_decoded(&exec_501, &catalogue, "dev-1", "box");
        assert!(tracker.agent_main_pids.contains(&501));
        std::fs::remove_dir_all(&p_dead).expect("remove exited /proc/501");
        tracker.prune_dead_agent_pids(&catalogue);
        assert!(!tracker.agent_main_pids.contains(&501));

        let cap = max_tracked_processes();
        let mut bounded = AgentStoreTracker::new();
        for i in 0..cap.saturating_add(32) {
            let pid = 30_000u32.saturating_add(u32::try_from(i).unwrap_or(0));
            let seq = bounded.record_pid(pid, 1, "claude".into());
            bounded.record_agent_main_pid(pid, seq, &catalogue);
        }
        assert!(bounded.agent_main_pids.len() <= cap);

        let _ = std::fs::remove_dir_all(&proc_root);
    }
}
