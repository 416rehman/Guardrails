// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Supervised child slot heartbeat, bundle-sync escalation, crash-ladder backoff, and teardown.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use grdr_os_clock::{Clock, SystemClock};
use grdr_os_service::ladder::{LadderAction, LadderRung};
use jiff::Timestamp;

use crate::state::{ChildSlot, DaemonState, now_wall};
use crate::supervisor::bundle_delivery::ResendAction;
use crate::supervisor::child_link::ChildLink;
use crate::supervisor::link_fault::LinkFault;
use crate::supervisor::{SupervisedChild, SupervisorError};

pub(crate) fn supervise_children(state: &DaemonState, clock: &SystemClock, hb_seq: u64) {
    let mono = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let now = now_wall();
    let now_s = now.as_second();
    // Never block heartbeats behind a slow policy compile or snapshot write holding `state.inner`.
    let epoch_opt = state.inner.try_lock().ok().map(|g| g.epoch);

    supervise_engine_slot(state, hb_seq, mono, epoch_opt, now, now_s);
    supervise_auxiliary_slot(
        &state.uplink_child,
        None,
        hb_seq,
        mono,
        epoch_opt,
        now,
        now_s,
    );
    supervise_auxiliary_slot(
        &state.updater_child,
        Some(state),
        hb_seq,
        mono,
        epoch_opt,
        now,
        now_s,
    );
}

fn read_active_digests(state: &DaemonState) -> Vec<String> {
    state.inner.lock().map_or_else(
        |_| Vec::new(),
        |g| {
            g.packs
                .iter()
                .map(|p| format!("{}:{}", p.id, p.version))
                .collect()
        },
    )
}

fn supervise_engine_slot(
    state: &DaemonState,
    hb_seq: u64,
    mono: u64,
    epoch_opt: Option<u64>,
    now: Timestamp,
    now_s: i64,
) {
    let Ok(mut slot) = state.engine.lock() else {
        return;
    };
    let mut respawn_needed = false;
    let mut resend_action = ResendAction::None;
    let mut owed_engine_epoch = None;
    let mut failed_child = None;
    if let Some(child) = slot.child.as_mut() {
        let hb_epoch = epoch_opt.unwrap_or_else(|| child.acked_epoch().unwrap_or(1));
        if !child.heartbeat_tick(hb_seq, mono, hb_epoch, now) {
            let reason = child
                .unhealthy_reason
                .clone()
                .unwrap_or_else(|| "child-unresponsive".to_string());
            failed_child = slot.child.take().map(|c| (reason, c));
        } else if let Some(epoch) = epoch_opt {
            resend_action = child.resend_action(epoch, Instant::now());
            owed_engine_epoch = child.acked_epoch();
            if resend_action == ResendAction::Escalate {
                let fault = LinkFault::BundleSyncFailed;
                let reason = fault.reason(child.role);
                child.unhealthy_reason = Some(reason.clone());
                child.link().close(fault);
                child.kill_and_wait();
                failed_child = slot.child.take().map(|c| (reason, c));
            }
        }
    } else if slot.spec.is_some() && now_s >= slot.retry_not_before_s {
        respawn_needed = true;
    }

    if let Some((reason, mut child)) = failed_child {
        let active_digests = read_active_digests(state);
        let transition = child.record_crash_event(now, &active_digests);
        let fail_closed_ids = child.ladder.effective_floor().fail_closed_rule_ids.clone();
        slot.last_ladder_rung = transition.to;
        if let LadderAction::EnterSafeMode { retry_after_secs } = transition.action {
            slot.retry_not_before_s = now_s.saturating_add(retry_after_secs.max(1));
        }
        if let Ok(mut data) = state.inner.lock() {
            if !data.lifecycle.is_recovery() {
                data.degraded_reason = reason;
            }
            for rule_id in fail_closed_ids {
                data.forced_deny_rule_ids.insert(rule_id);
            }
        }
        respawn_needed = !matches!(
            transition.action,
            LadderAction::StopServiceSuppressed { .. }
        );
    }

    if resend_action == ResendAction::SendNow {
        drop(slot);
        if state.resend_bundle_in_background() {
            tracing::warn!(
                engine_epoch = ?owed_engine_epoch,
                daemon_epoch = ?epoch_opt,
                "engine missed a policy change; sending the bundle again"
            );
        }
        return;
    }
    if !respawn_needed || matches!(slot.last_ladder_rung, LadderRung::Stopped) {
        return;
    }
    let Some(spec) = slot.spec.clone() else {
        return;
    };
    drop(slot);

    let _in_order = state
        .bundle_push
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let spawn_res = SupervisedChild::spawn(&spec, now).and_then(|child| {
        crate::engine_snapshot::initialize_engine_child(child.link(), state)
            .map_err(SupervisorError::ChildError)?;
        Ok(child)
    });
    if let Ok(mut slot) = state.engine.lock() {
        match spawn_res {
            Ok(child) => {
                let partial = child.sandbox_partial_reason.clone();
                slot.child = Some(child);
                slot.retry_not_before_s = 0;
                if let Ok(mut data) = state.inner.lock() {
                    data.sandbox_partial_reason = partial;
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "engine respawn attempt failed; retaining spec for backoff");
                if let Ok(mut data) = state.inner.lock()
                    && !data.lifecycle.is_recovery()
                {
                    data.degraded_reason = format!(
                        "engine-respawn-failed:{}",
                        crate::p8_scrub::scrub_p8_text(&err.to_string())
                    );
                }
                slot.retry_not_before_s = now_s.saturating_add(2);
            }
        }
    }
}

fn supervise_auxiliary_slot(
    slot_mutex: &Arc<Mutex<ChildSlot>>,
    updater_state: Option<&DaemonState>,
    hb_seq: u64,
    mono: u64,
    epoch_opt: Option<u64>,
    now: Timestamp,
    now_s: i64,
) {
    let Ok(mut slot) = slot_mutex.lock() else {
        return;
    };
    let mut respawn_needed = false;
    if let Some(child) = slot.child.as_mut() {
        let hb_epoch = epoch_opt.unwrap_or_else(|| child.acked_epoch().unwrap_or(1));
        if !child.heartbeat_tick(hb_seq, mono, hb_epoch, now) {
            let transition = child.record_crash_event(now, &[]);
            slot.last_ladder_rung = transition.to;
            if let LadderAction::EnterSafeMode { retry_after_secs } = transition.action {
                slot.retry_not_before_s = now_s.saturating_add(retry_after_secs.max(1));
            }
            slot.child = None;
            respawn_needed = !matches!(
                transition.action,
                LadderAction::StopServiceSuppressed { .. }
            );
        }
    } else if slot.spec.is_some() && now_s >= slot.retry_not_before_s {
        respawn_needed = true;
    }

    if !respawn_needed || matches!(slot.last_ladder_rung, LadderRung::Stopped) {
        return;
    }
    let Some(spec) = slot.spec.clone() else {
        return;
    };
    drop(slot);
    let spawn_res = SupervisedChild::spawn(&spec, now);
    crate::runtime_loops::record_updater_spawn_outcome(updater_state, &spawn_res);
    match spawn_res {
        Ok(child) => {
            if let Ok(mut slot) = slot_mutex.lock() {
                slot.child = Some(child);
                slot.retry_not_before_s = 0;
            }
        }
        Err(err) => {
            let delay = if updater_state.is_some() {
                crate::runtime_loops::updater_retry_delay_secs(&err)
            } else {
                2
            };
            if let Ok(mut slot) = slot_mutex.lock() {
                slot.retry_not_before_s = now_s.saturating_add(delay);
            }
        }
    }
}

fn kill_slot_inner(slot_mutex: &Arc<Mutex<ChildSlot>>, clear_spec: bool) {
    if let Ok(mut guard) = slot_mutex.lock() {
        if clear_spec {
            guard.spec = None;
            guard.retry_not_before_s = 0;
        }
        if let Some(mut child) = guard.child.take() {
            child.kill_and_wait();
        }
    }
}

/// The healthy child's link, cloned so the caller sends without holding the slot lock.
pub(crate) fn live_link(slot_mutex: &Mutex<ChildSlot>) -> Option<ChildLink> {
    let slot = slot_mutex.lock().ok()?;
    let child = slot.child.as_ref().filter(|child| child.is_healthy())?;
    Some(child.link().clone())
}

pub(crate) fn kill_slot(slot_mutex: &Arc<Mutex<ChildSlot>>) {
    kill_slot_inner(slot_mutex, false);
}

pub(crate) fn retire_slot(slot_mutex: &Arc<Mutex<ChildSlot>>) {
    kill_slot_inner(slot_mutex, true);
}
