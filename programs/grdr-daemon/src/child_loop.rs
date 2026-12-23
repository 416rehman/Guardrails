// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Child supervision loop (`grdr-engine`, `grdr-uplink`, `grdr-updater`) and CLI arg assembly.

use std::path::{Path, PathBuf};
#[cfg(any(not(windows), test))]
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use grdr_model::InstallProfile;
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_service::ladder::{LadderAction, LadderRung};
#[cfg(any(not(windows), test))]
use grdr_peer_os::fs_open::create_private_dir_all;
#[cfg(any(not(windows), test))]
use grdr_sandbox_engine::spawn::{ContainedLaunch, prepare_contained_spawn};
#[cfg(any(not(windows), test))]
use grdr_sandbox_engine::worker::engine_worker_spec;
#[cfg(any(not(windows), test))]
use grdr_store_local::fs_hardening::redact_path_label;
use jiff::Timestamp;

#[cfg(any(not(windows), test))]
use self::pinned_binary::{VerifiedBinary, verify_binary_ancestors_and_file};
use crate::DaemonError;
use crate::state::{ChildSlot, DaemonState, now_wall};
use crate::supervisor::bundle_delivery::ResendAction;
use crate::supervisor::child_link::ChildLink;
use crate::supervisor::link_fault::LinkFault;
use crate::supervisor::{RestartSpec, SupervisedChild, SupervisorError};

#[cfg(test)]
mod containment_tests;
pub(crate) mod pinned_binary;

const SAFE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "XDG_RUNTIME_DIR",
    "RUST_LOG",
    grdr_crypto::FIPS_REQUIRE_VALIDATED_ENV,
];

/// A child command ready to start, with the checked binary handle it must be started from and,
/// for the engine, the containment that must be attached to it and outlive it.
#[cfg(any(not(windows), test))]
pub(crate) struct PreparedChild {
    pub(crate) command: Command,
    pub(crate) containment: Option<ContainedLaunch>,
    pub(crate) binary: VerifiedBinary,
}

pub(crate) fn minimal_child_env() -> Vec<(String, String)> {
    SAFE_ENV_ALLOWLIST
        .iter()
        .filter_map(|&key| {
            std::env::var(key)
                .ok()
                .filter(|v| !v.is_empty())
                .map(|val| (key.to_string(), val))
        })
        .collect()
}

#[cfg(any(not(windows), test))]
pub(crate) fn build_child_command(spec: &RestartSpec) -> Result<PreparedChild, SupervisorError> {
    let binary = verify_binary_ancestors_and_file(&spec.bin_path, spec.protected_profile)
        .map_err(SupervisorError::ChildError)?;

    let safe_env = minimal_child_env();
    if spec.role == crate::supervisor::ChildRole::Engine {
        create_private_dir_all(&spec.work_dir).map_err(|e| {
            SupervisorError::ChildError(format!(
                "create engine workdir {}: {e}",
                redact_path_label(&spec.work_dir)
            ))
        })?;
        let prog_str = binary
            .launch_program()
            .map_err(SupervisorError::ChildError)?
            .to_string_lossy()
            .into_owned();
        let install_dirs = install_dirs(spec);
        let sandbox =
            engine_worker_spec(spec.work_dir.clone(), install_dirs, spec.helper_bins.len())
                .map_err(|err| {
                    SupervisorError::ChildError(format!("engine sandbox spec: {err}"))
                })?;
        let mut contained =
            prepare_contained_spawn(&prog_str, &spec.extra_args, &sandbox, &safe_env).map_err(
                |err| SupervisorError::ChildError(format!("sandbox prepare failed: {err}")),
            )?;
        binary.name_process(&mut contained.command);
        return Ok(PreparedChild {
            command: contained.command,
            containment: Some(contained.launch),
            binary,
        });
    }

    let mut command = binary.command().map_err(SupervisorError::ChildError)?;
    command.args(&spec.extra_args);
    command.env_clear();
    for (k, v) in safe_env {
        command.env(k, v);
    }
    Ok(PreparedChild {
        command,
        containment: None,
        binary,
    })
}

/// The folders of the child's binary and of every helper it starts, each once.
pub(crate) fn install_dirs(spec: &RestartSpec) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for bin in std::iter::once(&spec.bin_path).chain(&spec.helper_bins) {
        if let Some(dir) = bin.parent()
            && !dirs.iter().any(|known| known == dir)
        {
            dirs.push(dir.to_path_buf());
        }
    }
    dirs
}

pub(crate) fn supervise_children(state: &DaemonState, clock: &SystemClock, hb_seq: u64) {
    let mono = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let now = now_wall();
    let now_s = now.as_second();
    // Never block heartbeats behind a slow policy compile or snapshot write holding `state.inner`.
    let epoch_opt = state.inner.try_lock().ok().map(|g| g.epoch);

    supervise_engine_slot(state, hb_seq, mono, epoch_opt, now, now_s);
    supervise_auxiliary_slot(&state.uplink_child, hb_seq, mono, epoch_opt, now, now_s);
    supervise_auxiliary_slot(&state.updater_child, hb_seq, mono, epoch_opt, now, now_s);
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
    if let Ok(child) = SupervisedChild::spawn(&spec, now) {
        if let Ok(mut slot) = slot_mutex.lock() {
            slot.child = Some(child);
            slot.retry_not_before_s = 0;
        }
    } else if let Ok(mut slot) = slot_mutex.lock() {
        slot.retry_not_before_s = now_s.saturating_add(2);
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

/// Whether an install must run the policy engine. The one answer for startup (a Protected
/// daemon never serves without one) and for the floor's engine-unavailable rows (D-15).
pub(crate) const fn engine_required(profile: InstallProfile) -> bool {
    matches!(profile, InstallProfile::Protected)
}

pub(crate) fn resolve_engine_bin(
    cli_engine_bin: Option<PathBuf>,
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Result<Option<PathBuf>, DaemonError> {
    if !engine_required(profile) {
        return Ok(cli_engine_bin);
    }
    crate::runtime_loops::discover_trusted_worker_for_state_dir("grdr-engine", true, state_dir)
        .map(Some)
        .map_err(DaemonError::EngineMissing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_env_allowlist_preserves_fips_mode_var() {
        assert!(
            SAFE_ENV_ALLOWLIST.contains(&grdr_crypto::FIPS_REQUIRE_VALIDATED_ENV),
            "uplink and child processes must inherit FIPS enforcement policy"
        );
    }
}
