// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! One agent inventory scan, and when scans run: at start, every `scan_interval_s`, and shortly
//! after the files the catalogue points at change (design 05). The daemon reads files and the
//! process table; the engine parses them and answers with the inventory.

use std::path::Path;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use grdr_model::discovery_probe::{CatalogueRoutePlan, DiscoveryRequest, DiscoveryResult};
use grdr_model::{DiscoveryReport, Inventory};
use grdr_wire::limits::embedded_limits;

use crate::catalogue_packs::{packs_fingerprint, resync_if_changed};
use crate::dir_guard::DirTrust;
use crate::engine_snapshot::{read_verified_private_text, verify_private_dir_if_exists};
use crate::inventory_probe::{ProbeRoots, capture, fingerprint};
use crate::state::{DaemonState, now_wall};

const SCAN_FAILURE_CODE: &str = "GRDR-DAEM-0024";
const ENGINE_CMD_DISCOVER: &str = "discover";
const DECLARATIONS_SUBDIR: &str = "declarations";
const DECLARATION_EXTENSION: &str = "toml";
const PROBE_TRUNCATED_WARNING: &str =
    "The scan reached its size bound; some agent files were not read.";
const NO_ENGINE_REASON: &str = "the engine is not running, so nothing could parse the scan";
const FIRST_RETRY_MIN_BACKOFF_S: u64 = 5;

/// What a finished scan tells the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanOutcome {
    /// The scan did not run: the engine had not told the daemon where to look yet.
    NotReady,
    /// The engine process was not running when the scan tried to reach it.
    EngineUnavailable,
    /// Nothing changed on disk and the interval has not passed.
    NotDue,
    Failed,
    Unchanged,
    /// The inventory differs from the previous scan; the server should hear of it now.
    Changed,
}

/// When the next scan is due by the clock.
#[derive(Debug, Clone, Copy)]
enum ScanTimer {
    /// No scan has completed yet; retries use a short backoff when the engine is absent.
    First {
        retry_at_s: u64,
    },
    Every {
        next_s: u64,
    },
}

/// What the watched paths did since the last poll.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteWatch {
    /// Nothing to compare with yet.
    Unarmed,
    Quiet {
        fingerprint: String,
    },
    /// Changed since the last poll; a scan starts once the next poll agrees.
    Settling {
        fingerprint: String,
    },
}

pub(crate) struct ScanSchedule {
    timer: ScanTimer,
    watch: Arc<Mutex<RouteWatch>>,
    next_poll_s: u64,
}

/// One turn of the schedule, run on the discovery worker so that walking the watched paths never
/// holds up the supervision loop.
pub(crate) struct ScanCycle {
    clock_due: bool,
    watch: Arc<Mutex<RouteWatch>>,
}

/// What the schedule needs from the daemon state, copied out so the lock is not held while
/// the filesystem is walked.
struct ScheduleView {
    plan: CatalogueRoutePlan,
    data_dir: std::path::PathBuf,
    roots: ProbeRoots,
    limits: grdr_schema::limits::EndpointDiscoveryLimits,
}

struct ScanInputs {
    plan: CatalogueRoutePlan,
    hostname: String,
    profile: grdr_model::InstallProfile,
    data_dir: std::path::PathBuf,
    dir_trust: DirTrust,
    limits: grdr_schema::limits::EndpointDiscoveryLimits,
    process_cap: usize,
    cmdline_deadline: std::time::Duration,
    max_frame_bytes: usize,
}

impl RouteWatch {
    /// The state after one poll that saw `now`, and whether a scan should start.
    fn observe(self, now: String) -> (Self, bool) {
        match self {
            Self::Unarmed => (Self::Quiet { fingerprint: now }, false),
            Self::Quiet { fingerprint } if fingerprint == now => {
                (Self::Quiet { fingerprint }, false)
            }
            Self::Settling { fingerprint } if fingerprint == now => {
                (Self::Quiet { fingerprint: now }, true)
            }
            Self::Quiet { .. } | Self::Settling { .. } => {
                (Self::Settling { fingerprint: now }, false)
            }
        }
    }
}

impl ScanSchedule {
    pub(crate) fn new() -> Self {
        Self {
            timer: ScanTimer::First { retry_at_s: 0 },
            watch: Arc::new(Mutex::new(RouteWatch::Unarmed)),
            next_poll_s: 0,
        }
    }

    /// The next turn of the schedule at tick `seq`, if one is due. Nothing runs until the engine
    /// has answered with the catalogue's route plan. The watched paths are polled once per
    /// `watch_debounce_s`, and a scan starts when the interval has passed or a change has settled.
    pub(crate) fn begin_cycle(&mut self, seq: u64, state: &DaemonState) -> Option<ScanCycle> {
        let debounce_s = embedded_limits().ok()?.discovery.watch_debounce_s;
        {
            let guard = state.inner.lock().ok()?;
            guard.inventory.catalogue.plan()?;
        }
        let clock_due = match self.timer {
            ScanTimer::First { retry_at_s } => seq >= retry_at_s,
            ScanTimer::Every { next_s } => seq >= next_s,
        };
        if !clock_due && (matches!(self.timer, ScanTimer::First { .. }) || seq < self.next_poll_s) {
            return None;
        }
        self.next_poll_s = seq.saturating_add(debounce_s);
        if clock_due {
            let backoff_s = debounce_s.max(FIRST_RETRY_MIN_BACKOFF_S);
            if let ScanTimer::First { retry_at_s } = &mut self.timer {
                *retry_at_s = seq.saturating_add(backoff_s);
            }
        }
        Some(ScanCycle {
            clock_due,
            watch: Arc::clone(&self.watch),
        })
    }

    /// Updates the scan timer from a completed cycle. While still waiting for the first scan, an
    /// absent engine keeps `ScanTimer::First` with a short retry backoff.
    pub(crate) fn record_outcome(&mut self, seq: u64, outcome: ScanOutcome, state: &DaemonState) {
        let debounce_s = embedded_limits().map_or(FIRST_RETRY_MIN_BACKOFF_S, |l| {
            l.discovery.watch_debounce_s.max(FIRST_RETRY_MIN_BACKOFF_S)
        });
        let interval_s = state
            .inner
            .lock()
            .ok()
            .map_or(debounce_s, |guard| guard.inventory.scan_interval_s);
        match (self.timer, outcome) {
            (ScanTimer::First { .. }, ScanOutcome::EngineUnavailable) => {
                self.timer = ScanTimer::First {
                    retry_at_s: seq.saturating_add(debounce_s.min(interval_s)),
                };
            }
            (
                _,
                ScanOutcome::Changed
                | ScanOutcome::Unchanged
                | ScanOutcome::Failed
                | ScanOutcome::EngineUnavailable,
            ) => {
                self.timer = ScanTimer::Every {
                    next_s: seq.saturating_add(interval_s),
                };
            }
            (_, ScanOutcome::NotReady | ScanOutcome::NotDue) => {}
        }
    }
}

impl ScanCycle {
    pub(crate) fn run(self, state: &DaemonState) -> ScanOutcome {
        let Some(view) = ScheduleView::read(state) else {
            return ScanOutcome::NotReady;
        };
        let changed = self.watch.lock().is_ok_and(|mut watch| {
            let (next, changed) =
                std::mem::replace(&mut *watch, RouteWatch::Unarmed).observe(view.fingerprint());
            *watch = next;
            changed
        });
        if self.clock_due || changed {
            run_scan(state)
        } else {
            ScanOutcome::NotDue
        }
    }
}

impl ScheduleView {
    fn read(state: &DaemonState) -> Option<Self> {
        let limits = embedded_limits().ok()?.discovery;
        let guard = state.inner.lock().ok()?;
        Some(Self {
            plan: guard.inventory.catalogue.plan()?.clone(),
            data_dir: guard.data_dir.clone(),
            roots: ProbeRoots::from_environment(),
            limits,
        })
    }

    fn fingerprint(&self) -> String {
        format!(
            "{}:{}",
            fingerprint(&self.plan, &self.roots, &self.limits),
            packs_fingerprint(&self.data_dir)
        )
    }
}

impl ScanInputs {
    fn read(state: &DaemonState) -> Option<Self> {
        let limits = embedded_limits().ok()?;
        let guard = state.inner.lock().ok()?;
        Some(Self {
            plan: guard.inventory.catalogue.plan()?.clone(),
            hostname: guard.hostname.clone(),
            profile: guard.install_profile,
            data_dir: guard.data_dir.clone(),
            dir_trust: guard.dir_trust,
            limits: limits.discovery,
            process_cap: limits.process_snapshot_max,
            cmdline_deadline: std::time::Duration::from_millis(limits.lineage_query_timeout_ms),
            max_frame_bytes: limits.max_frame_bytes,
        })
    }
}

/// Runs one scan end to end and records the result in the daemon state.
pub(crate) fn run_scan(state: &DaemonState) -> ScanOutcome {
    resync_if_changed(state);
    let Some(link) = crate::child_loop::live_link(&state.engine) else {
        record_failure(state, NO_ENGINE_REASON);
        return ScanOutcome::EngineUnavailable;
    };
    let ask_engine = |command: &str, payload: Vec<u8>| {
        link.send_control_request(command, payload)
            .map(|(_, bytes)| bytes)
            .map_err(|err| err.to_string())
    };
    run_scan_with(state, &ProbeRoots::from_environment(), ask_engine)
}

/// One scan, then the hooks it shows missing are installed and the scan runs again to see them.
/// `ask_engine` gets the control command and its encoded request.
pub(crate) fn run_scan_with(
    state: &DaemonState,
    roots: &ProbeRoots,
    mut ask_engine: impl FnMut(&str, Vec<u8>) -> Result<Vec<u8>, String>,
) -> ScanOutcome {
    let Some(inputs) = ScanInputs::read(state) else {
        return ScanOutcome::NotReady;
    };
    match scan_pass(state, roots, &inputs, &mut ask_engine, HookStep::Reconcile) {
        Pass::Done(outcome) => outcome,
        Pass::HooksWritten(managed) => {
            match scan_pass(state, roots, &inputs, &mut ask_engine, HookStep::Done(managed)) {
                Pass::Done(ScanOutcome::Unchanged) => ScanOutcome::Changed,
                Pass::Done(outcome) => outcome,
                Pass::HooksWritten(_) => ScanOutcome::Failed,
            }
        }
    }
}

/// How one pass over the machine ended.
enum Pass {
    Done(ScanOutcome),
    /// Hook files changed, so the result was not stored: the next pass sees them. Holds the
    /// agents protected through a managed-settings file, which no scan can read.
    HooksWritten(BTreeSet<String>),
}

/// What a pass does about hooks.
enum HookStep {
    /// Install the missing hooks, then store the result unless a file changed.
    Reconcile,
    /// Hooks were handled by an earlier pass; these agents are protected by managed settings.
    Done(BTreeSet<String>),
}

fn scan_pass(
    state: &DaemonState,
    roots: &ProbeRoots,
    inputs: &ScanInputs,
    ask_engine: &mut impl FnMut(&str, Vec<u8>) -> Result<Vec<u8>, String>,
    hook_step: HookStep,
) -> Pass {
    let captured = capture(&inputs.plan, roots, &inputs.limits);
    let raw_processes = grdr_peer_os::process_table::list(
        inputs.process_cap,
        inputs.cmdline_deadline,
        inputs.limits.max_cmdline_bytes,
    );
    let observations = observations(state);
    let processes = minimize_processes(
        raw_processes,
        &inputs.plan.cmdline_markers,
        &observations,
        &inputs.limits,
    );
    let request = DiscoveryRequest {
        device_name: inputs.hostname.clone(),
        profile: inputs.profile,
        snapshot: captured.snapshot,
        processes,
        observations,
        declaration_tomls: read_declarations(&inputs.data_dir, &inputs.limits, inputs.dir_trust),
    };
    let frame_budget = inputs
        .max_frame_bytes
        .saturating_sub(crate::catalogue_packs::FRAME_HEADROOM_BYTES);
    let encoded = serde_json::to_vec(&request)
        .map_err(|err| format!("encode the scan request: {err}"))
        .and_then(|bytes| {
            if bytes.len() > frame_budget {
                Err("the scan request exceeds the IPC frame limit".to_owned())
            } else {
                Ok(bytes)
            }
        });
    let reply = encoded
        .and_then(|bytes| ask_engine(ENGINE_CMD_DISCOVER, bytes))
        .and_then(|bytes| {
            serde_json::from_slice::<DiscoveryResult>(&bytes)
                .map_err(|_| "the engine sent an unreadable scan result".to_owned())
        });
    match reply {
        Ok(mut result) => {
            if captured.truncated {
                result
                    .report
                    .warnings
                    .push(PROBE_TRUNCATED_WARNING.to_owned());
            }
            let managed = match hook_step {
                HookStep::Reconcile => {
                    let reconciled = crate::hook_reconcile::reconcile(
                        state,
                        roots,
                        &request.snapshot,
                        &result.report.agents,
                        ask_engine,
                    );
                    if reconciled.wrote {
                        return Pass::HooksWritten(reconciled.managed_protected);
                    }
                    reconciled.managed_protected
                }
                HookStep::Done(managed) => managed,
            };
            crate::hook_reconcile::mark_managed_protected(&mut result.report.agents, &managed);
            Pass::Done(store_result(state, result))
        }
        Err(reason) => {
            record_failure(state, &reason);
            Pass::Done(ScanOutcome::Failed)
        }
    }
}

fn minimize_processes(
    rows: Vec<grdr_model::discovery_probe::ProcessRow>,
    markers: &[String],
    observations: &[grdr_model::discovery_probe::ProcessObservation],
    limits: &grdr_schema::limits::EndpointDiscoveryLimits,
) -> Vec<grdr_model::discovery_probe::ProcessRow> {
    let observed: std::collections::BTreeSet<&str> = observations
        .iter()
        .map(|obs| obs.process_name.as_str())
        .collect();
    let mut matched_rows = Vec::new();
    let mut other_rows = Vec::new();
    for mut row in rows {
        let matched_markers: Vec<&str> = row
            .command_line
            .as_deref()
            .map(|line| {
                let lower = line.to_ascii_lowercase();
                markers
                    .iter()
                    .filter(|marker| !marker.is_empty() && lower.contains(marker.as_str()))
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();
        row.command_line = if matched_markers.is_empty() {
            None
        } else {
            Some(truncate_utf8(
                matched_markers.join(" "),
                limits.max_cmdline_bytes,
            ))
        };
        row.image_name = truncate_utf8(row.image_name, limits.max_rel_path_len);
        row.executable_path = row
            .executable_path
            .as_deref()
            .and_then(|path| path.rsplit(['/', '\\']).next())
            .filter(|name| !name.is_empty())
            .map(|name| truncate_utf8(name.to_owned(), limits.max_rel_path_len));
        let is_priority = !matched_markers.is_empty()
            || observed.contains(row.image_name.to_ascii_lowercase().as_str());
        if is_priority {
            matched_rows.push(row);
        } else {
            other_rows.push(row);
        }
    }
    matched_rows.extend(other_rows);
    matched_rows.truncate(limits.max_process_rows);
    matched_rows
}

fn truncate_utf8(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.truncate(end);
    text
}

fn observations(state: &DaemonState) -> Vec<grdr_model::discovery_probe::ProcessObservation> {
    state.inner.lock().map_or_else(
        |_| Vec::new(),
        |mut guard| {
            let now_ms = guard.inventory.tracker.mono_now_ms();
            guard.inventory.tracker.snapshot(now_ms)
        },
    )
}

fn store_result(state: &DaemonState, result: DiscoveryResult) -> ScanOutcome {
    let Ok(mut guard) = state.inner.lock() else {
        return ScanOutcome::Failed;
    };
    let changed = inventory_differs(&guard.discovery, &result.report);
    guard.inventory.record_scan(&result.report, result.drift);
    guard.discovery = result.report;
    if changed {
        ScanOutcome::Changed
    } else {
        ScanOutcome::Unchanged
    }
}

/// Whether two scans found different agents, MCP servers or artifacts. A scan whose items cannot
/// be hashed counts as different, so the server is told rather than left behind.
fn inventory_differs(before: &DiscoveryReport, after: &DiscoveryReport) -> bool {
    let digest = |report: &DiscoveryReport| {
        Inventory {
            agents: report.agents.clone(),
            mcp_servers: report.mcp_servers.clone(),
            artifacts: report.artifacts.clone(),
        }
        .index()
        .ok()
        .map(|index| index.digest())
    };
    match (digest(before), digest(after)) {
        (Some(left), Some(right)) => left != right,
        _ => true,
    }
}

fn record_failure(state: &DaemonState, reason: &str) {
    tracing::warn!("{SCAN_FAILURE_CODE}: agent inventory scan failed: {reason}");
    if let Ok(mut guard) = state.inner.lock() {
        guard
            .inventory
            .record_scan_failure(now_wall().as_second(), SCAN_FAILURE_CODE, reason);
    }
}

/// The `grdr-agent.toml` declarations an operator placed in `<data-dir>/declarations`, as text for
/// the engine to parse. Only the privileged account may write that directory.
fn read_declarations(
    data_dir: &Path,
    limits: &grdr_schema::limits::EndpointDiscoveryLimits,
    dir_trust: DirTrust,
) -> Vec<String> {
    let dir = data_dir.join(DECLARATIONS_SUBDIR);
    if verify_private_dir_if_exists(&dir, dir_trust).is_err() {
        return Vec::new();
    }
    let Ok(listing) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let max_bytes = u64::try_from(limits.max_declaration_bytes).unwrap_or(0);
    let mut remaining_bytes = limits.max_declaration_total_bytes;
    let mut paths: Vec<_> = listing
        .take(limits.max_dir_entries_per_walk)
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some(DECLARATION_EXTENSION))
        .collect();
    paths.sort();
    let mut declarations = Vec::new();
    for path in paths.iter().take(limits.max_probe_files) {
        let cap = max_bytes.min(u64::try_from(remaining_bytes).unwrap_or(0));
        if cap == 0 {
            break;
        }
        if let Ok(text) = read_verified_private_text(path, cap, dir_trust) {
            remaining_bytes = remaining_bytes.saturating_sub(text.len());
            declarations.push(text);
        }
    }
    declarations
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Which polls of a fingerprint sequence start a scan.
    fn polls(sequence: &[&str]) -> Vec<bool> {
        let mut watch = RouteWatch::Unarmed;
        sequence
            .iter()
            .map(|now| {
                let (next, changed) =
                    std::mem::replace(&mut watch, RouteWatch::Unarmed).observe((*now).to_owned());
                watch = next;
                changed
            })
            .collect()
    }

    #[test]
    fn a_change_starts_a_scan_only_once_it_stops_changing() {
        assert_eq!(
            polls(&["a", "a", "b", "b", "b"]),
            [false, false, false, true, false]
        );
        assert_eq!(
            polls(&["a", "b", "c", "c"]),
            [false, false, false, true],
            "a path still changing waits"
        );
    }

    #[test]
    fn unchanged_paths_never_start_a_scan() {
        assert!(polls(&["a", "a", "a", "a"]).iter().all(|changed| !changed));
    }

    #[test]
    fn a_rescan_with_the_same_items_is_not_a_change() {
        assert!(!inventory_differs(&empty_report(), &empty_report()));
    }

    mod flow {
        use std::fs;
        use std::path::Path;

        use grdr_crypto::sha256_hex;
        use grdr_model::discovery_probe::{ProbeKind, ProbeRoot, RouteProbe};
        use grdr_model::{
            ArtifactEntry, ArtifactKind, ArtifactScope, AssuranceLevel, AssuranceRecord,
            ControlStrength, Device, DiscoveredAgent, InstallProfile, OnFailure, TamperGrade,
            Visibility,
        };
        use grdr_wire::messages::UplinkCheckinCommand;
        use jiff::Timestamp;

        use super::*;
        use crate::uplink::{CheckinIntent, build_checkin_payload_for};

        /// Stands in for the engine: one agent when its config exists, one artifact per skill.
        fn fake_engine(_command: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
            let request: DiscoveryRequest =
                serde_json::from_slice(&payload).map_err(|err| err.to_string())?;
            let now = Timestamp::now();
            let mut agents = Vec::new();
            let mut artifacts = Vec::new();
            for file in &request.snapshot.files {
                if file.rel_path == ".zephyr/config.json" {
                    agents.push(DiscoveredAgent {
                        id: "agent-zephyr-agent".to_owned(),
                        name: "Zephyr Agent".to_owned(),
                        kind: "zephyr-agent".to_owned(),
                        config_path: "~/.zephyr/config.json".to_owned(),
                        hook_installed: false,
                        mcp_count: 0,
                        assurance: AssuranceRecord {
                            visibility: Visibility::Observed,
                            control: ControlStrength::None,
                            on_failure: OnFailure::Open,
                            tamper: TamperGrade::User,
                        },
                        assurance_level: AssuranceLevel::Al1Observed,
                        sponsor: None,
                        detected_at: now,
                        protection: grdr_model::HookProtection::NotProtected,
                    });
                }
                if let Some(name) = file
                    .rel_path
                    .strip_prefix(".zephyr/skills/")
                    .and_then(|rest| rest.strip_suffix("/SKILL.md"))
                {
                    artifacts.push(ArtifactEntry {
                        id: format!("skill-{name}"),
                        name: name.to_owned(),
                        kind: ArtifactKind::Skill,
                        kind_other: None,
                        scope: ArtifactScope::User,
                        source_agent: "Zephyr Agent".to_owned(),
                        source_agents: vec!["Zephyr Agent".to_owned()],
                        path: format!("~/.zephyr/skills/{name}"),
                        content_digest: sha256_hex(&file.bytes),
                        file_count: 1,
                        total_bytes: u64::try_from(file.bytes.len()).unwrap_or(0),
                        usage_count: 0,
                        pinned: false,
                        risk_signals: Vec::new(),
                        device_id: request.device_name.clone(),
                        device_name: request.device_name.clone(),
                        user_id: None,
                        detected_at: now,
                    });
                }
            }
            let result = DiscoveryResult {
                report: DiscoveryReport {
                    device_name: request.device_name,
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    install_profile: InstallProfile::User,
                    agents,
                    mcp_servers: Vec::new(),
                    artifacts,
                    scanned_paths: Vec::new(),
                    warnings: Vec::new(),
                    scanned_at: now,
                },
                drift: Vec::new(),
            };
            serde_json::to_vec(&result).map_err(|err| err.to_string())
        }

        fn write(home: &Path, rel: &str, body: &str) {
            let path = home.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, body).expect("write");
        }

        fn routine_request(state: &DaemonState) -> grdr_model::DeviceCheckinRequest {
            let bytes = build_checkin_payload_for(state, CheckinIntent::Routine).expect("payload");
            serde_json::from_slice::<UplinkCheckinCommand>(&bytes)
                .expect("typed command")
                .request
        }

        /// What a verified reply does: the daemon learns what the server holds.
        fn server_echoes(state: &DaemonState) {
            let mut guard = state.inner.lock().expect("lock");
            let held = Device {
                id: guard.device_id.clone(),
                hostname: guard.hostname.clone(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                install_profile: InstallProfile::User,
                daemon_version: "0".to_owned(),
                online: true,
                hook_effective: true,
                agents: guard.discovery.agents.clone(),
                mcp_servers: guard.discovery.mcp_servers.clone(),
                artifacts: guard.discovery.artifacts.clone(),
                user_id: None,
                user_display: None,
                last_seen: Timestamp::now(),
                public_key: None,
                last_refusal: None,
            };
            guard.inventory.note_server_copy(&held);
        }

        #[test]
        fn a_new_skill_reaches_the_server_alone_and_an_unchanged_rescan_sends_no_bodies() {
            let base = crate::dir_guard::private_ephemeral_base_dir()
                .join(format!(".grdr-scan-flow-{}", uuid::Uuid::now_v7().simple()));
            let state = DaemonState::initialize(
                base.join("data"),
                base.join("state"),
                InstallProfile::User,
            )
            .expect("daemon state");
            let home = base.join("home");
            write(&home, ".zephyr/config.json", "{}");
            write(&home, ".zephyr/skills/review/SKILL.md", "# review");
            let roots = ProbeRoots {
                home: Some(home.clone()),
                appdata: None,
            };
            state.inner.lock().expect("lock").inventory.set_route_plan(
                CatalogueRoutePlan {
                    probes: vec![
                        RouteProbe {
                            root: ProbeRoot::Home,
                            rel_path: ".zephyr/config.json".to_owned(),
                            kind: ProbeKind::File,
                        },
                        RouteProbe {
                            root: ProbeRoot::Home,
                            rel_path: ".zephyr/skills".to_owned(),
                            kind: ProbeKind::Tree,
                        },
                    ],
                    managed_hooks: Vec::new(),
                    llm_hosts: Vec::new(),
                    cmdline_markers: Vec::new(),
                },
                String::new(),
            );

            assert_eq!(
                run_scan_with(&state, &roots, fake_engine),
                ScanOutcome::Changed
            );
            let first = routine_request(&state);
            assert!(
                first.inventory_delta.is_none(),
                "the server holds nothing yet"
            );
            assert_eq!(first.agents.len(), 1);
            assert_eq!(first.artifacts.len(), 1);
            server_echoes(&state);

            assert_eq!(
                run_scan_with(&state, &roots, fake_engine),
                ScanOutcome::Unchanged
            );
            let rescan = routine_request(&state);
            assert!(rescan.agents.is_empty() && rescan.artifacts.is_empty());
            let delta = rescan.inventory_delta.expect("a delta");
            assert!(delta.removed_item_keys.is_empty());

            write(&home, ".zephyr/skills/deploy/SKILL.md", "# deploy");
            assert_eq!(
                run_scan_with(&state, &roots, fake_engine),
                ScanOutcome::Changed
            );
            let added = routine_request(&state);
            assert!(added.agents.is_empty());
            let names: Vec<&str> = added.artifacts.iter().map(|a| a.name.as_str()).collect();
            assert_eq!(names, ["deploy"]);
            server_echoes(&state);

            fs::remove_dir_all(home.join(".zephyr/skills/review")).expect("remove skill");
            assert_eq!(
                run_scan_with(&state, &roots, fake_engine),
                ScanOutcome::Changed
            );
            let removed = routine_request(&state);
            assert!(removed.artifacts.is_empty());
            assert_eq!(
                removed.inventory_delta.expect("delta").removed_item_keys,
                ["8:artifact;12:skill-review;"]
            );

            let guard = state.inner.lock().expect("lock");
            assert!(matches!(
                guard.inventory.scan,
                crate::inventory::ScanStatus::Succeeded { .. }
            ));
            drop(guard);
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn a_failed_engine_answer_is_recorded_with_its_code_and_keeps_the_last_report() {
            let base = crate::dir_guard::private_ephemeral_base_dir()
                .join(format!(".grdr-scan-fail-{}", uuid::Uuid::now_v7().simple()));
            let state = DaemonState::initialize(
                base.join("data"),
                base.join("state"),
                InstallProfile::User,
            )
            .expect("daemon state");
            assert_eq!(
                run_scan_with(&state, &ProbeRoots::default(), fake_engine),
                ScanOutcome::NotReady,
                "no route plan from the engine yet"
            );
            state
                .inner
                .lock()
                .expect("lock")
                .inventory
                .set_route_plan(CatalogueRoutePlan::default(), String::new());
            let outcome = run_scan_with(&state, &ProbeRoots::default(), |_, _| {
                Err("the engine refused the scan".to_owned())
            });
            assert_eq!(outcome, ScanOutcome::Failed);
            let status = state
                .inner
                .lock()
                .expect("lock")
                .inventory
                .status_json(true);
            assert_eq!(status["scan"]["state"], "failed");
            assert_eq!(status["scan"]["failure"]["code"], SCAN_FAILURE_CODE);
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn missing_engine_on_first_scan_retries_with_short_backoff() {
            let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
                ".grdr-scan-retry-{}",
                uuid::Uuid::now_v7().simple()
            ));
            let state = DaemonState::initialize(
                base.join("data"),
                base.join("state"),
                InstallProfile::User,
            )
            .expect("daemon state");
            state
                .inner
                .lock()
                .expect("lock")
                .inventory
                .set_route_plan(CatalogueRoutePlan::default(), String::new());
            let mut schedule = ScanSchedule::new();
            assert!(schedule.begin_cycle(0, &state).is_some());
            schedule.record_outcome(0, ScanOutcome::EngineUnavailable, &state);
            assert!(schedule.begin_cycle(4, &state).is_none());
            assert!(schedule.begin_cycle(5, &state).is_some());
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn minimize_processes_strips_secrets_and_keeps_matched_markers() {
            let limits = embedded_limits().expect("limits").discovery;
            let rows = vec![grdr_model::discovery_probe::ProcessRow {
                pid: 42,
                parent_pid: 1,
                image_name: "node".to_owned(),
                executable_path: Some("/Users/alice/bin/node".to_owned()),
                command_line: Some("node @anthropic-ai/claude-code --api-key sk-SECRET".to_owned()),
            }];
            let minimized = minimize_processes(
                rows,
                &["@anthropic-ai/claude-code".to_owned()],
                &[],
                &limits,
            );
            assert_eq!(minimized.len(), 1);
            assert_eq!(
                minimized[0].command_line.as_deref(),
                Some("@anthropic-ai/claude-code")
            );
            assert_eq!(minimized[0].executable_path.as_deref(), Some("node"));
        }
    }

    fn empty_report() -> DiscoveryReport {
        DiscoveryReport {
            device_name: "host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            install_profile: grdr_model::InstallProfile::User,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            scanned_paths: Vec::new(),
            warnings: Vec::new(),
            scanned_at: jiff::Timestamp::UNIX_EPOCH,
        }
    }
}
