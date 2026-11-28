// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::LazyLock;

use jiff::Timestamp;

use grdr_model::log_safe::sanitize_log_fragment;
use grdr_model::{ActionClass, Finding, FindingClass, FindingLifecycle, FindingSeverity};

use crate::SensorError;
use crate::catalogue::HarnessCatalogue;
use crate::ebpf_wire::{DecodedPayload, DecodedRingEvent};
use crate::fs_safe::{embedded_limit_u64, read_nofollow_bounded_utf8};

const EMBEDDED_LOCATORS_YAML: &str =
    include_str!("../../../packs/credential-locator/lists/locators.yaml");

static DEFAULT_AGENT_STORE_WATCH: LazyLock<AgentStoreWatchList> =
    LazyLock::new(|| AgentStoreWatchList::from_locators_yaml(EMBEDDED_LOCATORS_YAML));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStoreWatchList {
    store_globs: Vec<String>,
}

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
    agent_main_pids: HashSet<u32>,
    pid_info: HashMap<u32, (u32, String)>,
    pid_order: VecDeque<u32>,
    findings: Vec<Finding>,
}

fn max_tracked_processes() -> usize {
    embedded_limit_u64("broker.circuit_breaker", "max_outcomes")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(4096)
        .clamp(128, 32_768)
}

fn max_pending_findings() -> usize {
    embedded_limit_u64("uplink.schedule", "max_batch_events")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1024)
        .clamp(64, 8_192)
}

pub fn default_agent_store_watchlist() -> &'static AgentStoreWatchList {
    &DEFAULT_AGENT_STORE_WATCH
}

fn catalogue_read_limit() -> u64 {
    embedded_limit_u64("endpoint.linux_sensor", "catalogue_file_max_bytes")
        .unwrap_or(1_048_576)
        .max(1024)
}

impl AgentStoreWatchList {
    pub fn from_locators_yaml(yaml: &str) -> Self {
        let mut store_globs = Vec::new();
        let mut in_agent_store = false;
        let mut in_globs = false;

        for raw in yaml.lines() {
            let trimmed = raw.trim();
            if trimmed.starts_with("- id:") {
                in_agent_store = false;
                in_globs = false;
                continue;
            }
            if let Some(kind) = trimmed.strip_prefix("store_kind:") {
                in_agent_store = kind.trim() == "agent_store";
                in_globs = false;
                continue;
            }
            if trimmed == "path_globs:" {
                in_globs = in_agent_store;
                continue;
            }
            if in_globs {
                if let Some(item) = trimmed.strip_prefix("- ") {
                    let clean = item.trim().trim_matches(['"', '\'']).replace('\\', "/");
                    if let Some(normalized) = normalize_watch_pattern(&clean)
                        && !store_globs.contains(&normalized)
                    {
                        store_globs.push(normalized);
                    }
                } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    in_globs = false;
                }
            }
        }
        Self { store_globs }
    }

    pub fn from_packs_dir(packs_dir: &Path) -> Result<Self, SensorError> {
        let path = packs_dir.join("credential-locator/lists/locators.yaml");
        let yaml = read_nofollow_bounded_utf8(&path, catalogue_read_limit(), "credential-locator")?;
        Ok(Self::from_locators_yaml(&yaml))
    }

    pub fn patterns(&self) -> &[String] {
        &self.store_globs
    }

    pub fn matches_path(&self, raw_path: &str) -> bool {
        let Some(path_norm) = normalize_lexical_path(raw_path) else {
            return false;
        };
        self.store_globs
            .iter()
            .any(|pat| match_store_pattern(pat, &path_norm))
    }
}

impl AgentStoreTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_watchlist(mut self, watch: AgentStoreWatchList) -> Self {
        self.watch = Some(watch);
        self
    }

    fn record_pid(&mut self, tgid: u32, ppid: u32, comm: String) {
        let cap = max_tracked_processes();
        if !self.pid_info.contains_key(&tgid) && self.pid_info.len() >= cap {
            self.evict_oldest_non_agent();
        }
        self.pid_info.insert(tgid, (ppid, comm));
        self.pid_order.push_back(tgid);
    }

    fn evict_oldest_non_agent(&mut self) {
        let limit = self.pid_order.len();
        for _ in 0..limit {
            let Some(candidate) = self.pid_order.pop_front() else {
                break;
            };
            if self.agent_main_pids.contains(&candidate) {
                self.pid_order.push_back(candidate);
                continue;
            }
            if self.pid_info.remove(&candidate).is_some() {
                return;
            }
        }
        if let Some(fallback) = self.pid_order.pop_front() {
            self.pid_info.remove(&fallback);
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
                self.record_pid(tgid, *ppid, comm.clone());
                let argv: Vec<String> = argv_preview
                    .split_whitespace()
                    .map(ToString::to_string)
                    .collect();
                let is_agent = catalogue
                    .match_process(comm, &argv, Some(filename), &[])
                    .is_some();
                if is_agent && !self.agent_main_pids.contains(ppid) {
                    self.agent_main_pids.insert(tgid);
                } else if !is_agent {
                    self.agent_main_pids.remove(&tgid);
                }
            }
            DecodedPayload::ProcExit => {
                self.pid_info.remove(&tgid);
                self.agent_main_pids.remove(&tgid);
            }
            DecodedPayload::FileOp {
                op: 0,
                flags,
                cgroup_id,
                path,
                ..
            } if (flags & 0o3) != 1 => {
                let (ppid, comm) = self
                    .pid_info
                    .get(&tgid)
                    .map_or((0u32, ""), |(p, c)| (*p, c.as_str()));
                let ts = i64::try_from(event.header.timestamp_ns)
                    .ok()
                    .and_then(|ns| Timestamp::from_nanosecond(i128::from(ns)).ok())
                    .unwrap_or_else(Timestamp::now);
                let store_ev = AgentStoreEvent {
                    seq: event.header.seq,
                    pid: tgid,
                    ppid,
                    cgroup_id: *cgroup_id,
                    comm,
                    cmdline: &[],
                    exe_path: None,
                    target_path: path,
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

fn normalize_watch_pattern(raw: &str) -> Option<String> {
    if raw.contains('%') || raw.contains('*') {
        return None;
    }
    let suffix = raw
        .strip_prefix("~/")
        .or_else(|| raw.strip_prefix('/'))
        .unwrap_or(raw)
        .trim();
    if suffix.is_empty() {
        return None;
    }
    Some(format!("/{suffix}"))
}

fn normalize_lexical_path(raw: &str) -> Option<String> {
    let clean = raw.trim().replace('\\', "/");
    if clean.is_empty() {
        return None;
    }
    let abs = clean.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in clean.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() {
                    parts.pop();
                } else if !abs {
                    return None;
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return abs.then(|| "/".into());
    }
    let joined = parts.join("/");
    if abs {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

fn match_store_pattern(suffix: &str, path_norm: &str) -> bool {
    path_norm == suffix || path_norm.ends_with(suffix)
}

#[cfg(test)]
mod tests {
    use super::*;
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
                kind: crate::ebpf_wire::RingKind::FileOpen,
                payload_len: 0,
                verdict: crate::ebpf_wire::KernelVerdict::Observed,
                channel: crate::ebpf_wire::RingChannel::File,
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
                cgroup_id: 42,
                path: "/home/dev/.claude.json".into(),
                target_path: String::new(),
            },
        };
        let mut tracker = AgentStoreTracker::new();
        let cat2 = HarnessCatalogue::from_rules(vec![HarnessMatchRule {
            id: "claude-code".into(),
            display_name: "Claude Code".into(),
            kind: HarnessMatchKind::CommExact,
            patterns: vec!["claude".into()],
        }]);
        tracker.observe_decoded(&rdwr_ev, &cat2, "dev-1", "box");
        assert_eq!(tracker.take_findings().len(), 1);
    }
}
