// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! `grdr-proxy` supervision, and jittered
//! scheduler ticks for discovery, uplink check-in, spool flush, offline hook spool ingest, and
//! updater handover.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use grdr_crypto::{encode_lower_hex, sha256_hex};
use grdr_os_keystore::device_keystore::KeyCustodyTier;
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::UplinkCommandFrame;
use serde::Serialize;

use crate::inventory_scan::{ScanOutcome, ScanSchedule};
use crate::state::{DaemonState, UplinkState, now_wall};
use crate::supervisor::child_link::ChildLink;
use crate::supervisor::{RestartSpec, SupervisedChild, SupervisorError};
use crate::uplink::{
    CheckinIntent, apply_checkin_reply_coded, build_checkin_payload_for, record_worker_refusal,
};
use crate::uplink_transport::UplinkSession;
use jiff::Timestamp;

mod hook_spool_ingest;
mod proxy_slot;
mod worker_discovery;

pub(crate) use self::proxy_slot::{ProxyProcessSlot, ProxyRestartSpec};
pub(crate) use self::worker_discovery::{
    WorkerOverrides, discover_trusted_worker_for_dirs, discover_trusted_worker_for_state_dir,
    resolve_effective_update_authority, resolve_worker_bins,
};

const CHECKIN_BASE_CADENCE_SECS: u64 = 30;
const FLUSH_BASE_CADENCE_SECS: u64 = 15;
const UPDATER_CHECK_CADENCE_SECS: u64 = 60;
const UPDATER_TRANSIENT_RETRY_BACKOFF_SECS: i64 = 2;
const UPDATER_FATAL_RETRY_BACKOFF_SECS: i64 = 300;
const UPDATER_ERROR_PREFIX: &str = "GRDR-UPDATER-";
const UPDATER_GENERIC_START_ERROR: &str = "GRDR-DAEM-0005";
const MAX_FLUSH_BATCH_RECORDS: usize = 32;
const MAX_FLUSH_BATCH_BYTES: usize = 256 * 1024;
const CODE_CHECKIN: &str = "GRDR-DAEM-0002";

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

struct BackgroundSlot<T = ()> {
    name: &'static str,
    handle: Option<std::thread::JoinHandle<T>>,
}

pub(crate) struct SchedulerCadence {
    device_jitter_s: u64,
    scan_schedule: ScanSchedule,
    next_checkin_tick: u64,
    next_flush_tick: u64,
    next_updater_tick: u64,
    next_hook_spool_tick: u64,
    hook_spool_cursor: hook_spool_ingest::DropboxScanCursor,
    pub(crate) handover_requested: bool,
    handover_flag: Arc<AtomicBool>,
    discovery_worker: BackgroundSlot<ScanOutcome>,
    checkin_worker: BackgroundSlot,
    flush_worker: BackgroundSlot,
    hook_spool_worker: BackgroundSlot<hook_spool_ingest::DropboxScanCursor>,
    updater_worker: BackgroundSlot,
}

/// A check-in that did not deliver a verified reply: the registered code, the text for the
/// operator, and whether a retry can fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckinFailure {
    pub(crate) code: String,
    pub(crate) reason: String,
    pub(crate) refusal_final: bool,
}

impl<T: Send + 'static> BackgroundSlot<T> {
    const fn empty(name: &'static str) -> Self {
        Self { name, handle: None }
    }

    fn is_running(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| !h.is_finished())
    }

    fn spawn_if_idle(&mut self, task: impl FnOnce() -> T + Send + 'static) {
        if self.is_running() {
            return;
        }
        self.finish();
        match std::thread::Builder::new()
            .name(self.name.into())
            .spawn(task)
        {
            Ok(handle) => self.handle = Some(handle),
            Err(err) => {
                tracing::warn!(worker = self.name, error = %err, "could not start scheduler worker")
            }
        }
    }

    fn finish(&mut self) -> Option<T> {
        let handle = self.handle.take()?;
        match handle.join() {
            Ok(val) => Some(val),
            Err(_) => {
                tracing::warn!(worker = self.name, "scheduler worker ended abnormally");
                None
            }
        }
    }
}

impl CheckinFailure {
    fn local(reason: impl Into<String>) -> Self {
        Self {
            code: CODE_CHECKIN.to_owned(),
            reason: reason.into(),
            refusal_final: false,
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
            scan_schedule: ScanSchedule::new(),
            next_checkin_tick: 2u64.saturating_add(jitter),
            next_flush_tick: 5u64.saturating_add(jitter),
            next_updater_tick: 10u64.saturating_add(jitter),
            next_hook_spool_tick: 1,
            hook_spool_cursor: hook_spool_ingest::DropboxScanCursor::default(),
            handover_requested: false,
            handover_flag: Arc::new(AtomicBool::new(false)),
            discovery_worker: BackgroundSlot::empty("agent-discovery"),
            checkin_worker: BackgroundSlot::empty("uplink-checkin"),
            flush_worker: BackgroundSlot::empty("uplink-flush"),
            hook_spool_worker: BackgroundSlot::empty("hook-spool-ingest"),
            updater_worker: BackgroundSlot::empty("updater-handover"),
        }
    }

    pub(crate) fn tick(&mut self, seq: u64, state: &DaemonState, state_dir: &std::path::Path) {
        if self.handover_flag.load(Ordering::Acquire) {
            self.handover_requested = true;
        }
        if !self.discovery_worker.is_running() {
            if let Some(outcome) = self.discovery_worker.finish() {
                self.scan_schedule.record_outcome(seq, outcome, state);
                if outcome == ScanOutcome::Changed {
                    self.next_checkin_tick = seq;
                }
            }
            if let Some(cycle) = self.scan_schedule.begin_cycle(seq, state) {
                let state = state.clone();
                self.discovery_worker
                    .spawn_if_idle(move || cycle.run(&state));
            }
        }
        if seq >= self.next_checkin_tick {
            self.next_checkin_tick = seq
                .saturating_add(CHECKIN_BASE_CADENCE_SECS)
                .saturating_add(self.device_jitter_s);
            let state = state.clone();
            self.checkin_worker
                .spawn_if_idle(move || run_uplink_checkin_tick(seq, &state));
        }
        if seq >= self.next_flush_tick {
            self.next_flush_tick = seq
                .saturating_add(FLUSH_BASE_CADENCE_SECS)
                .saturating_add(self.device_jitter_s);
            let state = state.clone();
            self.flush_worker
                .spawn_if_idle(move || run_uplink_flush_tick(seq, &state));
        }
        if seq >= self.next_hook_spool_tick {
            self.next_hook_spool_tick = seq.saturating_add(hook_spool_ingest_cadence_secs());
            if !self.hook_spool_worker.is_running() {
                self.finish_hook_spool_ingest();
                let state = state.clone();
                let dir = state_dir.to_path_buf();
                let cursor = std::mem::take(&mut self.hook_spool_cursor);
                self.hook_spool_worker
                    .spawn_if_idle(move || run_hook_spool_ingest(&state, &dir, cursor));
            }
        }
        if seq >= self.next_updater_tick {
            self.next_updater_tick = seq
                .saturating_add(UPDATER_CHECK_CADENCE_SECS)
                .saturating_add(self.device_jitter_s);
            let state = state.clone();
            let dir = state_dir.to_path_buf();
            let handover_flag = Arc::clone(&self.handover_flag);
            self.updater_worker.spawn_if_idle(move || {
                if run_updater_tick(seq, &state, &dir) {
                    handover_flag.store(true, Ordering::Release);
                }
            });
        }
        if self.handover_flag.load(Ordering::Acquire) {
            self.handover_requested = true;
        }
    }

    pub(crate) fn finish_hook_spool_ingest(&mut self) {
        if let Some(cursor) = self.hook_spool_worker.finish() {
            self.hook_spool_cursor = cursor;
        }
    }

    pub(crate) fn finish(&mut self) {
        self.discovery_worker.finish();
        self.checkin_worker.finish();
        self.flush_worker.finish();
        self.finish_hook_spool_ingest();
        self.updater_worker.finish();
    }
}

/// Seconds between offline hook spool passes, from `endpoint.hook.offline_ingest_cadence_s`.
fn hook_spool_ingest_cadence_secs() -> u64 {
    grdr_wire::limits::embedded_limits()
        .map_or(u64::MAX, |limits| limits.hook_offline_ingest_cadence_s)
}

/// Seals pending offline hook spool batches on the first tick after start and then on a cadence; a
/// failure keeps the batch on disk for the next pass, which resumes without repeating a record.
fn run_hook_spool_ingest(
    state: &DaemonState,
    state_dir: &std::path::Path,
    mut cursor: hook_spool_ingest::DropboxScanCursor,
) -> hook_spool_ingest::DropboxScanCursor {
    match hook_spool_ingest::ingest_hook_offline_sweep_with_cursor(state, state_dir, &mut cursor) {
        Ok(report) if report.is_quiet() => {}
        Ok(report) => {
            tracing::info!(
                sealed = report.sealed,
                remaining = report.remaining,
                malformed = report.malformed,
                dropped_by_shim = report.dropped_by_shim,
                rejected = report.rejected.map(|r| r.as_str()),
                "offline hook spool sealed into the audit spool"
            );
        }
        Err(error) => {
            tracing::warn!(%error, "offline hook spool ingest deferred");
        }
    }
    cursor
}

/// Refreshes the uplink transport key outside the slot lock and returns the link to send on.
pub(crate) fn ready_uplink_link(state: &DaemonState) -> Option<ChildLink> {
    let session = UplinkSession::from_slot(&state.uplink_child)?;
    session
        .ready_link(state)
        .inspect_err(|error| tracing::debug!(%error, "uplink transport provisioning failed"))
        .ok()
}

fn run_uplink_checkin_tick(seq: u64, state: &DaemonState) {
    if state.inner.lock().is_ok_and(|guard| {
        guard.join.as_ref().is_some_and(|attempt| {
            matches!(
                attempt.progress,
                grdr_model::enrolment_join::JoinProgress::Joining { .. }
            )
        })
    }) {
        return;
    }
    if let Err(err) = check_in_now(
        format!("sched-checkin-{seq}"),
        state,
        CheckinIntent::Routine,
    ) {
        tracing::debug!(code = %err.code, error = %err.reason, "scheduled check-in skipped");
    }
}

/// Runs one check-in through the uplink and applies the verified reply, and keeps what happened
/// for `grdr status`. A failure carries the uplink's or the daemon's registered code and whether
/// the server or the reply was refused.
pub(crate) fn check_in_now(
    command_id: String,
    state: &DaemonState,
    intent: CheckinIntent,
) -> Result<(), CheckinFailure> {
    let result = deliver_checkin(command_id, state, intent);
    let at_unix_s = now_wall().as_second();
    if let Ok(mut guard) = state.inner.lock() {
        match &result {
            Ok(()) => guard.inventory.record_checkin_delivered(at_unix_s),
            Err(failure) => {
                guard
                    .inventory
                    .record_checkin_failure(at_unix_s, &failure.code, &failure.reason)
            }
        }
    }
    result
}

fn deliver_checkin(
    command_id: String,
    state: &DaemonState,
    intent: CheckinIntent,
) -> Result<(), CheckinFailure> {
    let payload = build_checkin_payload_for(state, intent).map_err(CheckinFailure::local)?;
    let link = ready_uplink_link(state)
        .ok_or_else(|| CheckinFailure::local("the uplink is not running yet"))?;
    let frame = link
        .send_uplink_command(UplinkCommandFrame {
            command_id,
            action: "check_in".to_owned(),
            lane: "decision".to_owned(),
            seq_hint: 0,
            payload,
        })
        .map_err(|err| CheckinFailure::local(err.to_string()))?;
    let Some(WirePayload::UplinkEvent(ev)) = frame.payload else {
        return Err(CheckinFailure::local("the uplink sent no check-in reply"));
    };
    if ev.checkin_blob.is_empty() {
        record_worker_refusal(state, &ev.error_code);
        return Err(CheckinFailure {
            code: ev.error_code,
            reason: ev.degraded_reason,
            refusal_final: ev.refusal_final,
        });
    }
    apply_checkin_reply_coded(
        state,
        &ev.ack_lane,
        &ev.checkin_blob,
        &ev.checkin_signature_b64,
        &ev.checkin_response_cert_b64,
    )
    .map_err(|rejected| CheckinFailure {
        code: rejected.code.to_owned(),
        reason: rejected.reason,
        refusal_final: rejected.refusal_final,
    })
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
    crate::update_ops::run_scheduled_updater_cycle(seq, state, state_dir)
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

/// Extract the updater's error code or fall back to the daemon child error code for `grdr status`.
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

pub(crate) fn updater_retry_delay_secs(err: &SupervisorError) -> i64 {
    let code = extract_updater_error_code(&err.to_string());
    if matches!(
        code.as_str(),
        "GRDR-UPDATER-0014" | "GRDR-UPDATER-0015" | "GRDR-UPDATER-0016"
    ) {
        UPDATER_FATAL_RETRY_BACKOFF_SECS
    } else {
        UPDATER_TRANSIENT_RETRY_BACKOFF_SECS
    }
}

pub(crate) fn spawn_updater_into_slot(state: &DaemonState, spec: RestartSpec, now: Timestamp) {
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
            let retry_s = now
                .as_second()
                .saturating_add(updater_retry_delay_secs(&err));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fatal_updater_custody_codes_back_off_longer_than_transient_errors() {
        for fatal in [
            "GRDR-UPDATER-0014",
            "GRDR-UPDATER-0015",
            "GRDR-UPDATER-0016",
        ] {
            let err = SupervisorError::ChildError(format!(
                "handshake with grdr-updater failed: {fatal}: custody failed"
            ));
            assert_eq!(
                updater_retry_delay_secs(&err),
                UPDATER_FATAL_RETRY_BACKOFF_SECS,
                "{fatal}"
            );
        }
        for transient in [
            "handshake with grdr-updater failed: GRDR-UPDATER-0021: TPM busy",
            "spawn failed: binary missing",
        ] {
            let err = SupervisorError::ChildError(transient.to_owned());
            assert_eq!(
                updater_retry_delay_secs(&err),
                UPDATER_TRANSIENT_RETRY_BACKOFF_SECS,
                "{transient}"
            );
        }
    }
}
