// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Trusted sibling binary discovery, `grdr-proxy` supervision, and jittered
//! scheduler ticks for discovery, uplink check-in, spool flush, offline hook spool ingest, and
//! updater handover.

use std::path::PathBuf;
use std::process::{Child, Stdio};

use grdr_crypto::{encode_lower_hex, sha256_hex};
use grdr_os_keystore::device_keystore::KeyCustodyTier;
use grdr_store_local::fs_hardening::{atomic_write_private_in_verified_dir, redact_path_label};
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{UpdaterCommandFrame, UplinkCommandFrame};
use serde::Serialize;

use crate::catalogue_guard::discover_installed_agents;
use crate::child_loop::minimal_child_env;
use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
use crate::state::{DaemonState, UplinkState, now_wall};
use crate::supervisor::child_link::ChildLink;
use crate::supervisor::{RestartSpec, SupervisedChild, SupervisorError};
use crate::uplink::{apply_checkin_reply, build_checkin_payload, record_worker_refusal};
use crate::uplink_transport::UplinkSession;
use jiff::Timestamp;

mod hook_spool_ingest;

const DISCOVERY_CADENCE_SECS: u64 = 15;
const CHECKIN_BASE_CADENCE_SECS: u64 = 30;
const FLUSH_BASE_CADENCE_SECS: u64 = 15;
const UPDATER_CHECK_CADENCE_SECS: u64 = 60;
const UPDATER_ERROR_PREFIX: &str = "GRDR-UPDATER-";
const UPDATER_GENERIC_START_ERROR: &str = "GRDR-DAEM-0005";
const MAX_FLUSH_BATCH_RECORDS: usize = 32;
const MAX_FLUSH_BATCH_BYTES: usize = 256 * 1024;

#[derive(Debug, Serialize)]
struct FlushRecordWire {
    seq: u64,
    entry_hash_hex: String,
    payload: Vec<u8>,
}

#[derive(Debug, Serialize)]
struct FlushSpoolWire<'a> {
    records: Vec<FlushRecordWire>,
    server_url: Option<&'a str>,
    resolved_ips: Vec<String>,
}

pub(crate) struct ProxyProcessSlot {
    pub(crate) spec: Option<ProxyRestartSpec>,
    pub(crate) child: Option<Child>,
    pub(crate) retry_not_before_s: i64,
}

#[derive(Clone, Debug)]
pub(crate) struct ProxyRestartSpec {
    pub(crate) bin_path: PathBuf,
    pub(crate) protected_profile: bool,
    pub(crate) decide_endpoint: Option<String>,
    pub(crate) local_endpoint: Option<String>,
    pub(crate) state_dir: PathBuf,
}

pub(crate) struct SchedulerCadence {
    device_jitter_s: u64,
    next_discovery_tick: u64,
    next_checkin_tick: u64,
    next_flush_tick: u64,
    next_updater_tick: u64,
    next_hook_spool_tick: u64,
    pub(crate) handover_requested: bool,
    checkin_worker: Option<std::thread::JoinHandle<()>>,
}

impl ProxyProcessSlot {
    pub(crate) const fn empty() -> Self {
        Self {
            spec: None,
            child: None,
            retry_not_before_s: 0,
        }
    }

    pub(crate) fn start_or_supervise(&mut self, now_s: i64) {
        let Some(ref spec) = self.spec else {
            return;
        };
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => return,
                Ok(Some(status)) => {
                    tracing::warn!(%status, "grdr-proxy exited; scheduling restart");
                    self.child = None;
                    self.retry_not_before_s = now_s.saturating_add(2);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed checking grdr-proxy status");
                    self.child = None;
                    self.retry_not_before_s = now_s.saturating_add(2);
                }
            }
        }
        if now_s < self.retry_not_before_s {
            return;
        }
        match spawn_proxy_child(spec) {
            Ok(proc_child) => {
                self.child = Some(proc_child);
                self.retry_not_before_s = 0;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed spawning grdr-proxy");
                self.retry_not_before_s = now_s.saturating_add(5);
            }
        }
    }

    pub(crate) fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl SchedulerCadence {
    pub(crate) fn new(device_id: &str) -> Self {
        let hash = sha256_hex(device_id.as_bytes());
        let first_byte = hash
            .as_bytes()
            .get(..2)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .unwrap_or(0);
        let jitter = first_byte % 7;
        Self {
            device_jitter_s: jitter,
            next_discovery_tick: DISCOVERY_CADENCE_SECS,
            next_checkin_tick: 2u64.saturating_add(jitter),
            next_flush_tick: 5u64.saturating_add(jitter),
            next_updater_tick: 10u64.saturating_add(jitter),
            next_hook_spool_tick: 1,
            handover_requested: false,
            checkin_worker: None,
        }
    }

    pub(crate) fn tick(&mut self, seq: u64, state: &DaemonState, state_dir: &std::path::Path) {
        if seq >= self.next_discovery_tick {
            self.next_discovery_tick = seq.saturating_add(DISCOVERY_CADENCE_SECS);
            refresh_state_discovery(state);
        }
        if seq >= self.next_checkin_tick {
            self.next_checkin_tick = seq
                .saturating_add(CHECKIN_BASE_CADENCE_SECS)
                .saturating_add(self.device_jitter_s);
            self.start_checkin_tick(seq, state);
        }
        if seq >= self.next_flush_tick {
            self.next_flush_tick = seq
                .saturating_add(FLUSH_BASE_CADENCE_SECS)
                .saturating_add(self.device_jitter_s);
            run_uplink_flush_tick(seq, state);
        }
        if seq >= self.next_hook_spool_tick {
            self.next_hook_spool_tick = seq.saturating_add(hook_spool_ingest_cadence_secs());
            run_hook_spool_ingest(state, state_dir);
        }
        if seq >= self.next_updater_tick {
            self.next_updater_tick = seq
                .saturating_add(UPDATER_CHECK_CADENCE_SECS)
                .saturating_add(self.device_jitter_s);
            if run_updater_tick(seq, state, state_dir) {
                self.handover_requested = true;
            }
        }
    }

    pub(crate) fn finish_checkin(&mut self) {
        if let Some(handle) = self.checkin_worker.take()
            && handle.join().is_err()
        {
            tracing::warn!("scheduled check-in worker ended abnormally");
        }
    }

    fn start_checkin_tick(&mut self, seq: u64, state: &DaemonState) {
        if self
            .checkin_worker
            .as_ref()
            .is_some_and(|running| !running.is_finished())
        {
            return;
        }
        self.finish_checkin();
        let state = state.clone();
        match std::thread::Builder::new()
            .name("uplink-checkin".into())
            .spawn(move || run_uplink_checkin_tick(seq, &state))
        {
            Ok(handle) => self.checkin_worker = Some(handle),
            Err(err) => tracing::warn!(error = %err, "could not start scheduled check-in"),
        }
    }
}

/// Seconds between offline hook spool passes, from `endpoint.hook.offline_ingest_cadence_s`.
fn hook_spool_ingest_cadence_secs() -> u64 {
    grdr_wire::limits::embedded_limits()
        .map_or(u64::MAX, |limits| limits.hook_offline_ingest_cadence_s)
}

/// Seals the hook shim's offline spool on the first tick after start and then on a cadence; a
/// failure keeps the batch on disk for the next pass, which resumes without repeating a record.
fn run_hook_spool_ingest(state: &DaemonState, state_dir: &std::path::Path) {
    match hook_spool_ingest::ingest_hook_offline_spool(state, state_dir) {
        Ok(report) if report.is_quiet() => {}
        Ok(report) => tracing::info!(
            sealed = report.sealed,
            remaining = report.remaining,
            malformed = report.malformed,
            dropped_by_shim = report.dropped_by_shim,
            rejected = report.rejected.map(|r| r.as_str()),
            "offline hook spool sealed into the audit spool"
        ),
        Err(error) => tracing::warn!(%error, "offline hook spool ingest deferred"),
    }
}

pub(crate) fn discover_trusted_sibling(base_name: &str, protected: bool) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    let filename = if cfg!(windows) && !base_name.ends_with(".exe") {
        format!("{base_name}.exe")
    } else {
        base_name.to_owned()
    };
    let candidate = parent.join(filename);
    if !candidate.is_file() {
        return None;
    }
    if let Err(reason) = verify_binary_ancestors_and_file(&candidate, protected) {
        tracing::warn!(
            path = %redact_path_label(&candidate),
            detail = %reason,
            "refusing untrusted sibling binary"
        );
        return None;
    }
    Some(candidate)
}

fn spawn_proxy_child(spec: &ProxyRestartSpec) -> Result<Child, String> {
    let binary = verify_binary_ancestors_and_file(&spec.bin_path, spec.protected_profile)?;
    let mut cmd = binary.command()?;
    cmd.env_clear();
    for (k, v) in minimal_child_env() {
        cmd.env(k, v);
    }
    if spec.protected_profile {
        cmd.arg("--protected");
    } else {
        if let Some(ref decide_ep) = spec.decide_endpoint {
            cmd.args(["--daemon-endpoint", decide_ep]);
        }
        if let Some(ref local_ep) = spec.local_endpoint {
            cmd.args(["--local-endpoint", local_ep]);
        }
        cmd.args(["--state-dir", &spec.state_dir.display().to_string()]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    binary.spawn(&mut cmd)
}

/// Refreshes the uplink transport key outside the slot lock and returns the link to send on.
fn ready_uplink_link(state: &DaemonState) -> Option<ChildLink> {
    let session = UplinkSession::from_slot(&state.uplink_child)?;
    session
        .ready_link(state)
        .inspect_err(|error| tracing::debug!(%error, "uplink transport provisioning failed"))
        .ok()
}

fn refresh_state_discovery(state: &DaemonState) {
    let (hostname, profile) = {
        let Ok(guard) = state.inner.lock() else {
            return;
        };
        (guard.hostname.clone(), guard.install_profile)
    };
    let report = discover_installed_agents(&hostname, profile, now_wall());
    if let Ok(mut guard) = state.inner.lock() {
        guard.discovery = report;
    }
}

fn run_uplink_checkin_tick(seq: u64, state: &DaemonState) {
    let payload = match build_checkin_payload(state) {
        Ok(p) => p,
        Err(err) => {
            tracing::debug!(error = %err, "build uplink check-in payload skipped");
            return;
        }
    };
    let Some(link) = ready_uplink_link(state) else {
        return;
    };
    let reply = link.send_uplink_command(UplinkCommandFrame {
        command_id: format!("sched-checkin-{seq}"),
        action: "check_in".to_owned(),
        lane: "decision".to_owned(),
        seq_hint: 0,
        payload,
    });
    let Ok(frame) = reply else {
        return;
    };
    let Some(WirePayload::UplinkEvent(ev)) = frame.payload else {
        return;
    };
    if ev.checkin_blob.is_empty() {
        record_worker_refusal(state, &ev.degraded_reason);
    } else if let Err(err) = apply_checkin_reply(
        state,
        &ev.ack_lane,
        &ev.checkin_blob,
        &ev.checkin_signature_b64,
        &ev.checkin_response_cert_b64,
    ) {
        tracing::debug!(error = %err, "scheduled check-in apply skipped");
    }
}

fn run_uplink_flush_tick(seq: u64, state: &DaemonState) {
    let (server_url, seq_tip, records) = {
        let Ok(guard) = state.inner.lock() else {
            return;
        };
        let srv = match &guard.uplink {
            UplinkState::Connected { server_url } => Some(server_url.clone()),
            _ => return,
        };
        let durable_cursor = guard
            .spool
            .head_state(SpoolLane::Decision)
            .map_or(0, |(_, _, durable)| durable);
        let Ok(batch) = guard.spool.read_lane_records_paginated(
            SpoolLane::Decision,
            durable_cursor,
            MAX_FLUSH_BATCH_RECORDS,
            MAX_FLUSH_BATCH_BYTES,
        ) else {
            return;
        };
        if batch.is_empty() {
            return;
        }
        let max_seq = batch.last().map_or(0, |r| r.seq);
        let records: Vec<FlushRecordWire> = batch
            .into_iter()
            .map(|r| FlushRecordWire {
                seq: r.seq,
                entry_hash_hex: encode_lower_hex(&r.entry_hash),
                payload: r.payload,
            })
            .collect();
        (srv, max_seq, records)
    };
    let wire = FlushSpoolWire {
        records,
        server_url: server_url.as_deref(),
        resolved_ips: Vec::new(),
    };
    let Ok(payload) = serde_json::to_vec(&wire) else {
        return;
    };
    let Some(link) = ready_uplink_link(state) else {
        return;
    };
    let reply = link.send_uplink_command(UplinkCommandFrame {
        command_id: format!("sched-flush-{seq}"),
        action: "flush_spool".to_owned(),
        lane: "decision".to_owned(),
        seq_hint: seq_tip,
        payload,
    });
    if let Ok(frame) = reply
        && let Some(WirePayload::UplinkEvent(ev)) = frame.payload
        && ev.durable_through_seq > 0
        && !ev.durable_through_hash.is_empty()
        && let Ok(mut guard) = state.inner.lock()
        && let Err(err) = guard.spool.acknowledge_durable_through(
            SpoolLane::Decision,
            ev.durable_through_seq,
            &ev.durable_through_hash,
        )
    {
        tracing::warn!(error = %err, "scheduled flush durable acknowledgement rejected");
    }
}

fn run_updater_tick(seq: u64, state: &DaemonState, state_dir: &std::path::Path) -> bool {
    let Some(link) = crate::child_loop::live_link(&state.updater_child) else {
        return false;
    };
    let reply = link.send_updater_command(UpdaterCommandFrame {
        command_id: format!("sched-updater-{seq}"),
        action: "prepare_handover".to_owned(),
        security_floor: 0,
        payload: Vec::new(),
    });
    let Ok(frame) = reply else {
        return false;
    };
    let Some(WirePayload::UpdaterEvent(ev)) = frame.payload else {
        return false;
    };
    record_journal_key_custody(state, &ev.journal_key_custody);
    if ev.handover_active {
        let marker = format!(
            "slot={};version={};floor={}\n",
            ev.active_slot, ev.active_version, ev.security_floor
        );
        return match atomic_write_private_in_verified_dir(
            &state_dir.join("handover.stage"),
            marker.as_bytes(),
        ) {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(error = %err, "handover stage marker write failed");
                false
            }
        };
    }
    false
}

/// Keep the updater's reported journal key custody for `grdr status`; an unknown label clears it.
pub(crate) fn record_journal_key_custody(state: &DaemonState, label: &str) {
    let custody = KeyCustodyTier::from_label(label);
    match state.inner.lock() {
        Ok(mut guard) => {
            guard.updater_journal_key_custody = custody;
            if custody.is_some() {
                guard.updater_journal_key_error = None;
            }
        }
        Err(_) => tracing::error!("daemon state lock poisoned; journal key custody not recorded"),
    }
}

pub(crate) fn record_updater_custody_from_frame(state: &DaemonState, frame: &WireFrame) {
    if let Some(WirePayload::UpdaterEvent(ev)) = &frame.payload {
        record_journal_key_custody(state, &ev.journal_key_custody);
    }
}

/// Extract a catalogued `GRDR-UPDATER-NNNN` code or fall back to `GRDR-DAEM-0005` for `grdr status`.
pub(crate) fn record_updater_start_error(state: &DaemonState, raw_error: &str) {
    let code = extract_updater_error_code(raw_error);
    match state.inner.lock() {
        Ok(mut guard) => {
            guard.updater_journal_key_custody = None;
            guard.updater_journal_key_error = Some(code);
        }
        Err(_) => tracing::error!("daemon state lock poisoned; updater start error not recorded"),
    }
}

pub(crate) fn clear_updater_start_error(state: &DaemonState) {
    if let Ok(mut guard) = state.inner.lock() {
        guard.updater_journal_key_error = None;
    }
}

pub(crate) fn spawn_updater_into_slot(state: &DaemonState, spec: RestartSpec, now: Timestamp) {
    let retry_s = now.as_second().saturating_add(2);
    match SupervisedChild::spawn(&spec, now) {
        Ok(child) => {
            clear_updater_start_error(state);
            if let Ok(mut slot) = state.updater_child.lock() {
                slot.spec = Some(spec);
                slot.last_ladder_rung = child.ladder.rung();
                slot.child = Some(child);
                slot.retry_not_before_s = 0;
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "grdr-updater start refused; retaining spec for backoff");
            record_updater_start_error(state, &err.to_string());
            if let Ok(mut slot) = state.updater_child.lock() {
                slot.spec = Some(spec);
                slot.child = None;
                slot.retry_not_before_s = retry_s;
            }
        }
    }
}

pub(crate) fn record_updater_spawn_outcome(
    updater_state: Option<&DaemonState>,
    outcome: &Result<SupervisedChild, SupervisorError>,
) {
    let Some(state) = updater_state else {
        return;
    };
    match outcome {
        Ok(_) => clear_updater_start_error(state),
        Err(err) => record_updater_start_error(state, &err.to_string()),
    }
}

pub(crate) fn retire_updater_status(state: &DaemonState) {
    if let Ok(mut guard) = state.inner.lock() {
        guard.updater_journal_key_custody = None;
        guard.updater_journal_key_error = None;
    }
}

fn extract_updater_error_code(raw_error: &str) -> String {
    if let Some(pos) = raw_error.find(UPDATER_ERROR_PREFIX) {
        let code_len = UPDATER_ERROR_PREFIX.len().saturating_add(4);
        if let Some(candidate) = raw_error.get(pos..pos.saturating_add(code_len))
            && candidate
                .get(UPDATER_ERROR_PREFIX.len()..)
                .is_some_and(|digits| {
                    digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit())
                })
        {
            return candidate.to_owned();
        }
    }
    UPDATER_GENERIC_START_ERROR.to_owned()
}
