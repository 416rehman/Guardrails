// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use grdr_model::ActionClass;
use jiff::Timestamp;

use crate::brand::MacOsLimitsSnapshot;
use crate::catalogue::HarnessCatalogue;
#[cfg(target_os = "macos")]
use crate::console_users::LiveConsoleUserProbe;
use crate::console_users::{
    ConsoleUserProbe, ConsoleUserSession, filter_console_users, infer_agent_for_users,
    resolve_multi_user_watch_roots,
};
use crate::macos_probes::{
    FseventsDirectoryWatch, MacOsProcessIdentity, enumerate_macos_processes,
};
use crate::tier1_tree::Tier1ProcessTree;
use crate::transcript_tail::{TranscriptCanaryOutcome, TranscriptDeltaParser, TranscriptTailer};
use crate::{MacOsEventSource, MacOsRawEvent, MacOsSensorError};

const DEFAULT_CONSOLE_USER_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

pub trait ProcessDiscoveryProbe: Send {
    fn list_processes(&mut self) -> Result<Vec<MacOsProcessIdentity>, MacOsSensorError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LiveProcessProbe;

#[derive(Debug, Clone)]
pub struct MacOsTier1Config {
    pub home_dir: Option<PathBuf>,
    pub user_homes: Vec<PathBuf>,
    pub workspace_root: Option<PathBuf>,
    pub watch_roots: Vec<PathBuf>,
    pub transcript_paths: Vec<PathBuf>,
    pub max_transcript_bytes: usize,
}

pub struct MacOsTier1EventSource<P = LiveProcessProbe> {
    probe: P,
    console_user_probe: Option<Box<dyn ConsoleUserProbe>>,
    console_user_refresh_interval: Duration,
    last_console_user_refresh: Option<Instant>,
    console_user_probe_failures: u64,
    catalogue: HarnessCatalogue,
    user_homes: Vec<PathBuf>,
    workspace_root: Option<PathBuf>,
    watch: FseventsDirectoryWatch,
    tailers: Vec<TranscriptTailer>,
    parser: Option<Box<dyn TranscriptDeltaParser + Send>>,
    tree: Tier1ProcessTree,
    pending_handoffs: VecDeque<PathBuf>,
    pending_config_changes: VecDeque<PathBuf>,
    seq_counter: u64,
    max_transcript_bytes: usize,
}

impl ProcessDiscoveryProbe for LiveProcessProbe {
    fn list_processes(&mut self) -> Result<Vec<MacOsProcessIdentity>, MacOsSensorError> {
        enumerate_macos_processes()
    }
}

impl MacOsTier1Config {
    pub fn from_catalogue(
        catalogue: &HarnessCatalogue,
        home_dir: Option<&Path>,
        workspace_root: Option<&Path>,
    ) -> Result<Self, MacOsSensorError> {
        let limits = MacOsLimitsSnapshot::try_embedded()?;
        Ok(Self {
            home_dir: home_dir.map(Path::to_path_buf),
            user_homes: home_dir.into_iter().map(Path::to_path_buf).collect(),
            workspace_root: workspace_root.map(Path::to_path_buf),
            watch_roots: catalogue.resolve_watch_roots(home_dir, workspace_root),
            transcript_paths: Vec::new(),
            max_transcript_bytes: limits.transcript_chunk_max_bytes,
        })
    }

    pub fn from_console_users(
        catalogue: &HarnessCatalogue,
        users: &[ConsoleUserSession],
        workspace_root: Option<&Path>,
    ) -> Result<Self, MacOsSensorError> {
        let limits = MacOsLimitsSnapshot::try_embedded()?;
        let filtered = filter_console_users(users);
        let user_homes = filtered.iter().map(|u| u.home_dir.clone()).collect();
        Ok(Self {
            home_dir: None,
            user_homes,
            workspace_root: workspace_root.map(Path::to_path_buf),
            watch_roots: resolve_multi_user_watch_roots(catalogue, &filtered, workspace_root),
            transcript_paths: Vec::new(),
            max_transcript_bytes: limits.transcript_chunk_max_bytes,
        })
    }

    pub fn host_default() -> Self {
        let catalogue = HarnessCatalogue::embedded();
        #[cfg(target_os = "macos")]
        {
            // LaunchDaemons run as root with HOME=/var/root and cwd=/; resolve signed-in
            // console users from Directory Services instead of reading HOME.
            let cwd = std::env::current_dir()
                .ok()
                .filter(|path| path != Path::new("/"));
            let users = LiveConsoleUserProbe
                .list_console_users()
                .unwrap_or_default();
            Self::from_console_users(catalogue, &users, cwd.as_deref()).unwrap_or_else(|_| {
                let filtered = filter_console_users(&users);
                Self {
                    home_dir: None,
                    user_homes: filtered.iter().map(|u| u.home_dir.clone()).collect(),
                    workspace_root: cwd.clone(),
                    watch_roots: resolve_multi_user_watch_roots(
                        catalogue,
                        &filtered,
                        cwd.as_deref(),
                    ),
                    transcript_paths: Vec::new(),
                    max_transcript_bytes: 65_536,
                }
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let cwd = std::env::current_dir().ok();
            Self::from_catalogue(catalogue, home.as_deref(), cwd.as_deref()).unwrap_or_else(|_| {
                Self {
                    home_dir: home.clone(),
                    user_homes: home.clone().into_iter().collect(),
                    workspace_root: cwd.clone(),
                    watch_roots: catalogue.resolve_watch_roots(home.as_deref(), cwd.as_deref()),
                    transcript_paths: Vec::new(),
                    max_transcript_bytes: 65_536,
                }
            })
        }
    }
}

impl Default for MacOsTier1EventSource<LiveProcessProbe> {
    fn default() -> Self {
        let src = Self::new(
            LiveProcessProbe,
            HarnessCatalogue::embedded().clone(),
            MacOsTier1Config::host_default(),
        );
        #[cfg(target_os = "macos")]
        let src = src.with_console_user_probe(Box::new(LiveConsoleUserProbe));
        src
    }
}

impl MacOsTier1EventSource<LiveProcessProbe> {
    pub fn live() -> Self {
        Self::default()
    }
}

impl<P: ProcessDiscoveryProbe> MacOsTier1EventSource<P> {
    pub fn new(probe: P, catalogue: HarnessCatalogue, config: MacOsTier1Config) -> Self {
        let tailers = config
            .transcript_paths
            .into_iter()
            .map(TranscriptTailer::new)
            .collect();
        let user_homes = if config.user_homes.is_empty() {
            config.home_dir.into_iter().collect()
        } else {
            config.user_homes
        };
        Self {
            probe,
            console_user_probe: None,
            console_user_refresh_interval: DEFAULT_CONSOLE_USER_REFRESH_INTERVAL,
            last_console_user_refresh: None,
            console_user_probe_failures: 0,
            catalogue,
            user_homes,
            workspace_root: config.workspace_root,
            watch: FseventsDirectoryWatch::new(config.watch_roots),
            tailers,
            parser: None,
            tree: Tier1ProcessTree::default(),
            pending_handoffs: VecDeque::new(),
            pending_config_changes: VecDeque::new(),
            seq_counter: 1,
            max_transcript_bytes: config.max_transcript_bytes.max(1),
        }
    }

    pub fn with_console_user_probe(mut self, probe: Box<dyn ConsoleUserProbe>) -> Self {
        self.console_user_probe = Some(probe);
        self
    }

    pub fn with_console_user_refresh_interval(mut self, interval: Duration) -> Self {
        self.console_user_refresh_interval = interval;
        self
    }

    pub fn console_user_probe_failures(&self) -> u64 {
        self.console_user_probe_failures
    }

    pub fn dropped_tree_members(&self) -> u64 {
        self.tree.dropped_members()
    }

    pub fn take_dropped_tree_members(&mut self) -> u64 {
        self.tree.take_dropped_members()
    }

    fn refresh_console_users_if_due(&mut self) {
        let should_refresh = self
            .last_console_user_refresh
            .is_none_or(|last| last.elapsed() >= self.console_user_refresh_interval);
        if !should_refresh {
            return;
        }
        let Some(probe) = self.console_user_probe.as_mut() else {
            return;
        };
        self.last_console_user_refresh = Some(Instant::now());
        match probe.list_console_users() {
            Ok(users) => self.sync_console_users(&users),
            Err(_) => {
                // Keep the previous watch roots and let process/FSEvents polling proceed.
                self.console_user_probe_failures =
                    self.console_user_probe_failures.saturating_add(1);
            }
        }
    }

    pub fn watch_roots(&self) -> &[PathBuf] {
        self.watch.roots()
    }

    /// Reconciles active FSEvents watch roots with the current set of signed-in console users.
    pub fn sync_console_users(&mut self, users: &[ConsoleUserSession]) {
        let filtered = filter_console_users(users);
        let new_homes: Vec<PathBuf> = filtered.iter().map(|u| u.home_dir.clone()).collect();
        if new_homes == self.user_homes {
            return;
        }
        let new_roots = resolve_multi_user_watch_roots(
            &self.catalogue,
            &filtered,
            self.workspace_root.as_deref(),
        );
        self.watch.set_roots(new_roots);
        self.pending_config_changes
            .retain(|path| self.watch.roots().iter().any(|root| path.starts_with(root)));
        self.user_homes = new_homes;
    }

    pub fn with_transcript_parser(mut self, parser: Box<dyn TranscriptDeltaParser + Send>) -> Self {
        self.parser = Some(parser);
        self
    }

    pub fn add_transcript_path(&mut self, path: PathBuf) {
        if !self.tailers.iter().any(|t| t.path() == path) {
            self.tailers.push(TranscriptTailer::new(path));
        }
    }

    pub fn record_pre_hook(&mut self, tool_use_id: &str) {
        for tailer in &mut self.tailers {
            tailer.record_pre_hook(tool_use_id);
        }
    }

    pub fn drain_ready_transcript_handoffs(&mut self) -> Vec<PathBuf> {
        self.pending_handoffs.drain(..).collect()
    }

    fn push_pending_handoff(&mut self, path: PathBuf, max_pending_handoff_paths: usize) {
        if self.pending_handoffs.iter().any(|p| p == &path) {
            return;
        }
        if self.pending_handoffs.len() >= max_pending_handoff_paths {
            self.pending_handoffs.pop_front();
        }
        self.pending_handoffs.push_back(path);
    }
}

impl<P: ProcessDiscoveryProbe> MacOsEventSource for MacOsTier1EventSource<P> {
    fn source_name(&self) -> &str {
        "macos-tier1-live"
    }

    fn poll_raw_events(
        &mut self,
        max_events: usize,
    ) -> Result<Vec<MacOsRawEvent>, MacOsSensorError> {
        if max_events == 0 {
            return Ok(Vec::new());
        }
        let limits = self.watch.limits()?;
        let now = Timestamp::now();
        // Refresh console users before mutating tree or sequence state so a probe
        // fault never discards already-polled process events.
        self.refresh_console_users_if_due();

        let mut events = Vec::new();
        let live_procs = self.probe.list_processes()?;
        let mut seq_counter = self.seq_counter;
        let mut next_seq = || {
            let seq = seq_counter;
            seq_counter = seq_counter.saturating_add(1);
            seq
        };
        self.tree.observe(
            &self.catalogue,
            &live_procs,
            max_events,
            now,
            &mut next_seq,
            &mut events,
        );
        self.seq_counter = seq_counter;

        if events.len() < max_events {
            let backlog_room = limits
                .max_queued_events
                .saturating_sub(self.pending_config_changes.len());
            let changed_paths = self.watch.poll_changed_paths(backlog_room)?;
            let lost_events = self.watch.take_lost_events();
            self.pending_config_changes.extend(changed_paths);
            if lost_events > 0 {
                events.push(MacOsRawEvent::FseventsGap {
                    lost_events,
                    timestamp: now,
                });
            }
            while events.len() < max_events {
                let Some(path) = self.pending_config_changes.pop_front() else {
                    break;
                };
                if self.tailers.iter().any(|t| t.path() == path) {
                    continue;
                }
                let agent_name = infer_agent_for_users(
                    &self.catalogue,
                    &path,
                    &self.user_homes,
                    self.workspace_root.as_deref(),
                )
                .unwrap_or("undetermined")
                .to_string();
                events.push(MacOsRawEvent::FseventsConfigWatch {
                    session_id: "tier1-fsevents".to_string(),
                    agent_name,
                    target: path.display().to_string(),
                    timestamp: now,
                });
            }
        }

        if events.len() < max_events {
            let max_chunk = self.max_transcript_bytes;
            let mut handoffs_ready = Vec::new();
            for tailer in &mut self.tailers {
                if events.len() >= max_events {
                    break;
                }
                if let Some(parser) = self.parser.as_deref_mut() {
                    let outcomes = tailer.poll_reconciled_with(parser, max_chunk)?;
                    for outcome in outcomes {
                        if events.len() >= max_events {
                            break;
                        }
                        if let TranscriptCanaryOutcome::CanaryMissed { entry, .. } = outcome {
                            events.push(MacOsRawEvent::TranscriptClaim {
                                session_id: entry.session_id,
                                agent_name: "transcript-tail".to_string(),
                                action_class: ActionClass::Exec,
                                target: entry.target,
                                timestamp: entry.observed_at,
                            });
                        }
                    }
                } else if let Some(handoff) = tailer.open_fd_handoff()?
                    && handoff.file_len() > handoff.start_offset()
                {
                    handoffs_ready.push(tailer.path().to_path_buf());
                }
            }
            for p in handoffs_ready {
                self.push_pending_handoff(p, limits.max_pending_handoff_paths);
            }
        }

        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::es_tree::{EsEventPayload, ProcessTreeKey};
    use grdr_model::ActionClass;
    use std::collections::BTreeSet;
    use std::io::Write;

    struct ScriptedProcessProbe {
        batches: VecDeque<Vec<MacOsProcessIdentity>>,
    }

    impl ProcessDiscoveryProbe for ScriptedProcessProbe {
        fn list_processes(&mut self) -> Result<Vec<MacOsProcessIdentity>, MacOsSensorError> {
            Ok(self.batches.pop_front().unwrap_or_default())
        }
    }

    struct LineMockParser;

    impl TranscriptDeltaParser for LineMockParser {
        fn parse_raw_delta(
            &mut self,
            _path_hint: &str,
            raw_bytes: &[u8],
        ) -> Result<Vec<crate::TranscriptToolUseEntry>, MacOsSensorError> {
            let text = std::str::from_utf8(raw_bytes)
                .map_err(|e| MacOsSensorError::Source(e.to_string()))?;
            let mut out = Vec::new();
            for line in text.lines() {
                if let Some((id, target)) = line.split_once('|') {
                    out.push(crate::TranscriptToolUseEntry {
                        tool_use_id: id.to_string(),
                        session_id: "sess-tier1".to_string(),
                        tool_name: "Bash".to_string(),
                        target: target.to_string(),
                        observed_at: Timestamp::UNIX_EPOCH,
                    });
                }
            }
            Ok(out)
        }
    }

    #[test]
    fn config_changes_beyond_max_events_carry_over_to_the_next_poll() {
        let dir = std::env::temp_dir().join(format!("grdr-tier1-carry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_dir = dir.join(".claude");
        std::fs::create_dir_all(&cfg_dir).expect("create cfg dir");
        let written: BTreeSet<String> = (0..5)
            .map(|n| {
                let file = cfg_dir.join(format!("f{n}.json"));
                std::fs::write(&file, b"{}").expect("write cfg");
                file.display().to_string()
            })
            .collect();
        let cfg = MacOsTier1Config {
            home_dir: Some(dir.clone()),
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: vec![cfg_dir],
            transcript_paths: Vec::new(),
            max_transcript_bytes: 8_192,
        };
        let probe = ScriptedProcessProbe {
            batches: VecDeque::new(),
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg);

        let mut reported = BTreeSet::new();
        for _ in 0..3 {
            let batch = src.poll_raw_events(2).expect("poll");
            assert!(batch.len() <= 2);
            for event in batch {
                if let MacOsRawEvent::FseventsConfigWatch { target, .. } = event {
                    reported.insert(target);
                }
            }
        }
        assert_eq!(reported, written);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn more_changes_than_the_backlog_holds_are_all_reported_over_several_polls() {
        const MAX_EVENTS: usize = 1_000;
        const POLLS: usize = 30;
        let dir = std::env::temp_dir().join(format!("grdr-tier1-backlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_dir = dir.join(".claude");
        std::fs::create_dir_all(&cfg_dir).expect("create cfg dir");
        let max_queued_events = MacOsLimitsSnapshot::try_embedded()
            .expect("schema limits")
            .max_queued_events;
        let written: BTreeSet<String> = (0..max_queued_events.saturating_add(400))
            .map(|n| {
                let file = cfg_dir.join(format!("f{n}.json"));
                std::fs::write(&file, b"{}").expect("write cfg");
                file.display().to_string()
            })
            .collect();
        let cfg = MacOsTier1Config {
            home_dir: Some(dir.clone()),
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: vec![cfg_dir],
            transcript_paths: Vec::new(),
            max_transcript_bytes: 8_192,
        };
        let probe = ScriptedProcessProbe {
            batches: VecDeque::new(),
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg);

        let mut reported = BTreeSet::new();
        for _ in 0..POLLS {
            for event in src.poll_raw_events(MAX_EVENTS).expect("poll") {
                if let MacOsRawEvent::FseventsConfigWatch { target, .. } = event {
                    reported.insert(target);
                }
            }
            if reported.len() >= written.len() {
                break;
            }
        }
        assert_eq!(reported, written);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transcript_handoffs_keep_the_newest_paths_up_to_the_configured_limit() {
        let limits = MacOsLimitsSnapshot::try_embedded().expect("schema limits");
        let dir = std::env::temp_dir().join(format!("grdr-tier1-handoffs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create transcript dir");
        let paths: Vec<PathBuf> = (0..=limits.max_pending_handoff_paths)
            .map(|n| {
                let path = dir.join(format!("transcript-{n}.log"));
                std::fs::write(&path, b"event").expect("write transcript");
                path
            })
            .collect();
        let config = MacOsTier1Config {
            home_dir: None,
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: Vec::new(),
            transcript_paths: paths.clone(),
            max_transcript_bytes: limits.transcript_chunk_max_bytes,
        };
        let probe = ScriptedProcessProbe {
            batches: VecDeque::new(),
        };
        let mut src =
            MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), config);

        src.poll_raw_events(1).expect("poll transcripts");
        assert_eq!(
            src.drain_ready_transcript_handoffs(),
            paths.into_iter().skip(1).collect::<Vec<_>>()
        );
        std::fs::remove_dir_all(&dir).expect("remove transcript dir");
    }

    #[test]
    fn discovers_processes_watches_config_and_tails_transcripts_without_json() {
        let dir = std::env::temp_dir().join(format!("grdr-tier1-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_dir = dir.join(".claude");
        std::fs::create_dir_all(&cfg_dir).expect("create cfg dir");
        let cfg_file = cfg_dir.join("settings.json");
        std::fs::write(&cfg_file, b"{}").expect("write cfg");

        let transcript = dir.join("transcript.log");
        {
            let mut f = std::fs::File::create(&transcript).expect("create transcript");
            writeln!(f, "tu-1|echo hi").expect("write line");
        }

        let probe = ScriptedProcessProbe {
            batches: VecDeque::from([
                vec![MacOsProcessIdentity {
                    key: ProcessTreeKey {
                        pid: 4242,
                        pidversion: 7,
                    },
                    parent_pid: 1,
                    uid: 501,
                    executable_path: "/opt/homebrew/bin/claude".to_string(),
                    team_id: Some("TEAM123456".to_string()),
                    signing_id: Some("com.anthropic.claude-code".to_string()),
                    cdhash: Some("deadbeef".to_string()),
                    argv: vec!["claude".to_string()],
                    adhoc_signed: false,
                }],
                vec![],
            ]),
        };
        let cfg = MacOsTier1Config {
            home_dir: Some(dir.clone()),
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: vec![cfg_dir],
            transcript_paths: vec![transcript],
            max_transcript_bytes: 8_192,
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg)
            .with_transcript_parser(Box::new(LineMockParser));

        let batch1 = src.poll_raw_events(16).expect("first poll");
        assert!(batch1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::RegisterAgentRoot { .. },
                agent_name,
                ..
            } if agent_name == "claude-code"
        )));
        assert!(batch1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::FseventsConfigWatch {
                agent_name,
                ..
            } if agent_name == "claude-code"
        )));
        assert!(batch1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::TranscriptClaim {
                action_class: ActionClass::Exec,
                target,
                ..
            } if target == "echo hi"
        )));

        let batch2 = src.poll_raw_events(16).expect("second poll");
        assert!(batch2.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExit {
                    key: ProcessTreeKey {
                        pid: 4242,
                        pidversion: 7
                    }
                },
                ..
            }
        )));

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct ScriptedConsoleUserProbe {
        batches: VecDeque<Vec<ConsoleUserSession>>,
    }

    impl ConsoleUserProbe for ScriptedConsoleUserProbe {
        fn list_console_users(&mut self) -> Result<Vec<ConsoleUserSession>, MacOsSensorError> {
            Ok(self.batches.pop_front().unwrap_or_default())
        }
    }

    fn proc_entry(pid: u32, pidversion: u32, parent_pid: u32, exe: &str) -> MacOsProcessIdentity {
        MacOsProcessIdentity {
            key: ProcessTreeKey { pid, pidversion },
            parent_pid,
            uid: 501,
            executable_path: exe.to_string(),
            team_id: None,
            signing_id: None,
            cdhash: None,
            argv: vec![exe.to_string()],
            adhoc_signed: false,
        }
    }

    #[test]
    fn dynamically_adds_and_drops_console_user_watch_roots() {
        let base = std::env::temp_dir().join(format!("grdr-tier1-users-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = base.join("alice");
        let bob = base.join("bob");
        let alice_cfg = alice.join(".claude");
        let bob_cfg = bob.join(".cursor");
        std::fs::create_dir_all(&alice_cfg).expect("alice cfg");
        std::fs::create_dir_all(&bob_cfg).expect("bob cfg");
        std::fs::write(alice_cfg.join("settings.json"), b"{}").expect("write alice");
        std::fs::write(bob_cfg.join("hooks.json"), b"{}").expect("write bob");

        let user_probe = ScriptedConsoleUserProbe {
            batches: VecDeque::from([
                vec![
                    ConsoleUserSession {
                        uid: 0,
                        home_dir: PathBuf::from("/var/root"),
                    },
                    ConsoleUserSession {
                        uid: 501,
                        home_dir: alice.clone(),
                    },
                    ConsoleUserSession {
                        uid: 502,
                        home_dir: bob.clone(),
                    },
                ],
                vec![ConsoleUserSession {
                    uid: 502,
                    home_dir: bob.clone(),
                }],
            ]),
        };
        let cfg = MacOsTier1Config::from_console_users(HarnessCatalogue::embedded(), &[], None)
            .expect("empty console config");
        let mut src = MacOsTier1EventSource::new(
            ScriptedProcessProbe {
                batches: VecDeque::new(),
            },
            HarnessCatalogue::embedded().clone(),
            cfg,
        )
        .with_console_user_probe(Box::new(user_probe))
        .with_console_user_refresh_interval(Duration::ZERO);

        let batch1 = src.poll_raw_events(64).expect("poll both users");
        assert!(batch1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::FseventsConfigWatch { agent_name, target, .. }
                if agent_name == "claude-code" && target.contains("alice")
        )));
        assert!(batch1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::FseventsConfigWatch { agent_name, target, .. }
                if agent_name == "cursor" && target.contains("bob")
        )));
        assert!(
            src.watch_roots()
                .iter()
                .all(|r| !r.starts_with("/var/root"))
        );

        let _ = src.poll_raw_events(64).expect("poll after alice logout");
        assert!(
            src.watch_roots().iter().all(|r| !r.starts_with(&alice)),
            "logged-out user's roots must be removed"
        );
        assert!(src.watch_roots().iter().any(|r| r.starts_with(&bob)));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn emits_fork_exec_and_exit_for_children_and_grandchildren_only() {
        let root = MacOsProcessIdentity {
            key: ProcessTreeKey {
                pid: 4000,
                pidversion: 1,
            },
            parent_pid: 1,
            uid: 501,
            executable_path: "/opt/homebrew/bin/claude".to_string(),
            team_id: Some("TEAM123456".to_string()),
            signing_id: Some("com.anthropic.claude-code".to_string()),
            cdhash: None,
            argv: vec!["claude".to_string()],
            adhoc_signed: false,
        };
        let child_v1 = proc_entry(4001, 1, 4000, "/bin/sh");
        let child_v2 = proc_entry(4001, 2, 4000, "/usr/bin/curl");
        let grandchild = proc_entry(4002, 1, 4001, "/usr/bin/env");
        let unrelated = proc_entry(9999, 1, 1, "/usr/bin/say");

        let probe = ScriptedProcessProbe {
            batches: VecDeque::from([
                vec![
                    grandchild.clone(),
                    child_v1,
                    root.clone(),
                    unrelated.clone(),
                ],
                vec![child_v2, root.clone(), unrelated.clone()],
                vec![root, unrelated],
            ]),
        };
        let cfg = MacOsTier1Config {
            home_dir: None,
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: Vec::new(),
            transcript_paths: Vec::new(),
            max_transcript_bytes: 8_192,
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg);

        let b1 = src.poll_raw_events(32).expect("poll 1");
        assert!(b1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyFork { parent, child }, ..
            } if parent.pid == 4000 && child.key.pid == 4001
        )));
        assert!(b1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyFork { parent, child }, ..
            } if parent.pid == 4001 && child.key.pid == 4002
        )));
        assert!(b1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExec { new_token, executable_path, .. }, ..
            } if new_token.key.pid == 4001 && executable_path == "/bin/sh"
        )));
        assert!(b1.iter().all(|ev| match ev {
            MacOsRawEvent::EsEvent { target, .. } => !target.contains("say"),
            _ => true,
        }));

        let b2 = src.poll_raw_events(32).expect("poll 2");
        assert!(b2.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExec { old_key, new_token, executable_path }, ..
            } if old_key.pidversion == 1
                && new_token.key.pidversion == 2
                && executable_path == "/usr/bin/curl"
        )));
        assert!(b2.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExit { key }, ..
            } if key.pid == 4002
        )));

        let b3 = src.poll_raw_events(32).expect("poll 3");
        assert!(b3.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExit { key }, ..
            } if key.pid == 4001 && key.pidversion == 2
        )));
    }

    #[test]
    fn closes_recycled_pid_and_defers_exec_when_poll_budget_splits_fork() {
        let root = MacOsProcessIdentity {
            key: ProcessTreeKey {
                pid: 4100,
                pidversion: 1,
            },
            parent_pid: 1,
            uid: 501,
            executable_path: "/opt/homebrew/bin/claude".to_string(),
            team_id: Some("TEAM123456".to_string()),
            signing_id: Some("com.anthropic.claude-code".to_string()),
            cdhash: None,
            argv: vec!["claude".to_string()],
            adhoc_signed: false,
        };
        let child = proc_entry(4101, 1, 4100, "/bin/sh");
        let recycled = proc_entry(4101, 2, 1, "/usr/bin/unrelated");

        let probe = ScriptedProcessProbe {
            batches: VecDeque::from([
                vec![root.clone(), child.clone()],
                vec![root.clone(), child],
                vec![root, recycled],
            ]),
        };
        let cfg = MacOsTier1Config {
            home_dir: None,
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: Vec::new(),
            transcript_paths: Vec::new(),
            max_transcript_bytes: 8_192,
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg);

        let b1 = src.poll_raw_events(2).expect("split poll");
        assert_eq!(b1.len(), 2);
        assert!(b1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyFork { child, .. }, ..
            } if child.key.pid == 4101
        )));

        let b2 = src.poll_raw_events(8).expect("deferred exec poll");
        assert!(b2.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExec { new_token, executable_path, .. }, ..
            } if new_token.key.pid == 4101 && executable_path == "/bin/sh"
        )));

        let b3 = src.poll_raw_events(8).expect("recycled pid poll");
        assert!(b3.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExit { key }, ..
            } if key.pid == 4101 && key.pidversion == 1
        )));
        assert!(b3.iter().all(|ev| !matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExec { executable_path, .. }, ..
            } if executable_path == "/usr/bin/unrelated"
        )));
    }

    fn agent_proc(pid: u32, pidversion: u32, exe: &str, signing_id: &str) -> MacOsProcessIdentity {
        MacOsProcessIdentity {
            key: ProcessTreeKey { pid, pidversion },
            parent_pid: 1,
            uid: 501,
            executable_path: exe.to_string(),
            team_id: Some("TEAM123456".to_string()),
            signing_id: Some(signing_id.to_string()),
            cdhash: None,
            argv: vec![exe.to_string()],
            adhoc_signed: false,
        }
    }

    #[test]
    fn recycled_child_pid_under_different_root_cannot_hijack_prior_session() {
        let root_a = agent_proc(
            4200,
            1,
            "/opt/homebrew/bin/claude",
            "com.anthropic.claude-code",
        );
        let root_b = agent_proc(4300, 1, "/opt/homebrew/bin/codex", "com.openai.codex");
        let child_a = proc_entry(4201, 1, 4200, "/bin/sh");
        let recycled_under_b = proc_entry(4201, 2, 4300, "/usr/bin/python3");

        let probe = ScriptedProcessProbe {
            batches: VecDeque::from([
                vec![root_a.clone(), root_b.clone(), child_a],
                vec![root_a, root_b, recycled_under_b],
            ]),
        };
        let cfg = MacOsTier1Config {
            home_dir: None,
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: Vec::new(),
            transcript_paths: Vec::new(),
            max_transcript_bytes: 8_192,
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg);

        let _ = src.poll_raw_events(32).expect("poll 1");
        let b2 = src.poll_raw_events(32).expect("poll 2");
        assert!(b2.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyExit { key }, agent_name, ..
            } if key.pid == 4201 && key.pidversion == 1 && agent_name == "claude-code"
        )));
        assert!(b2.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::NotifyFork { parent, child }, agent_name, ..
            } if parent.pid == 4300 && child.key.pid == 4201 && child.key.pidversion == 2 && agent_name == "codex"
        )));
    }

    #[test]
    fn recycled_root_and_promoted_descendant_emit_exit_before_replacement() {
        let root_v1 = agent_proc(
            4400,
            1,
            "/opt/homebrew/bin/claude",
            "com.anthropic.claude-code",
        );
        let root_v2 = agent_proc(
            4400,
            2,
            "/opt/homebrew/bin/claude",
            "com.anthropic.claude-code",
        );
        let child_v1 = proc_entry(4401, 1, 4400, "/bin/sh");
        let promoted_v2 = MacOsProcessIdentity {
            parent_pid: 4400,
            ..agent_proc(4401, 2, "/opt/homebrew/bin/codex", "com.openai.codex")
        };

        let probe = ScriptedProcessProbe {
            batches: VecDeque::from([vec![root_v1, child_v1], vec![root_v2, promoted_v2]]),
        };
        let cfg = MacOsTier1Config {
            home_dir: None,
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: Vec::new(),
            transcript_paths: Vec::new(),
            max_transcript_bytes: 8_192,
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg);

        let _ = src.poll_raw_events(32).expect("poll 1");
        let b2 = src.poll_raw_events(32).expect("poll 2");
        let exit_idx = |pid: u32, pidversion: u32| {
            b2.iter().position(|ev| {
                matches!(
                    ev,
                    MacOsRawEvent::EsEvent {
                        payload: EsEventPayload::NotifyExit { key }, ..
                    } if key.pid == pid && key.pidversion == pidversion
                )
            })
        };
        let reg_idx = |pid: u32, pidversion: u32| {
            b2.iter().position(|ev| {
                matches!(
                    ev,
                    MacOsRawEvent::EsEvent {
                        payload: EsEventPayload::RegisterAgentRoot { root, .. }, ..
                    } if root.key.pid == pid && root.key.pidversion == pidversion
                )
            })
        };
        assert!(exit_idx(4400, 1).expect("old root exit") < reg_idx(4400, 2).expect("new root"));
        assert!(
            exit_idx(4401, 1).expect("old child exit") < reg_idx(4401, 2).expect("promoted root")
        );
    }

    struct FailingThenCountingUserProbe {
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ConsoleUserProbe for FailingThenCountingUserProbe {
        fn list_console_users(&mut self) -> Result<Vec<ConsoleUserSession>, MacOsSensorError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(MacOsSensorError::Source("who timed out".to_string()))
        }
    }

    #[test]
    fn console_user_probe_failure_is_throttled_and_keeps_process_events() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let root = agent_proc(
            4500,
            1,
            "/opt/homebrew/bin/claude",
            "com.anthropic.claude-code",
        );
        let probe = ScriptedProcessProbe {
            batches: VecDeque::from([vec![root.clone()], vec![root]]),
        };
        let cfg = MacOsTier1Config {
            home_dir: None,
            user_homes: Vec::new(),
            workspace_root: None,
            watch_roots: Vec::new(),
            transcript_paths: Vec::new(),
            max_transcript_bytes: 8_192,
        };
        let mut src = MacOsTier1EventSource::new(probe, HarnessCatalogue::embedded().clone(), cfg)
            .with_console_user_probe(Box::new(FailingThenCountingUserProbe {
                calls: std::sync::Arc::clone(&calls),
            }))
            .with_console_user_refresh_interval(Duration::from_secs(60));

        let b1 = src
            .poll_raw_events(8)
            .expect("poll 1 succeeds despite user probe failure");
        assert!(b1.iter().any(|ev| matches!(
            ev,
            MacOsRawEvent::EsEvent {
                payload: EsEventPayload::RegisterAgentRoot { root, .. }, ..
            } if root.key.pid == 4500
        )));
        let _ = src.poll_raw_events(8).expect("poll 2 throttled");
        assert_eq!(src.console_user_probe_failures(), 1);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
