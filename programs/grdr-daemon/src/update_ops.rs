// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Endpoint update orchestration, IPC control dispatch, and scheduled update ticks (`D-22`, `D-48`).

use std::path::Path;

use grdr_model::{UpdateAuthority, UpdateReport};
use grdr_wire::messages::{
    LocalCommandKind, LocalRequestFrame, LocalResponseFrame, UpdaterCommandFrame,
};
use grdr_wire::update_ipc::{UpdateActionRequest, UpdateActionResult, UpdateStatusSnapshot};
use serde_json::{Value, json};

use crate::dir_guard::ensure_dir_secure;
use crate::local_dispatch::{local_err, local_ok};
use crate::p8_scrub::scrub_p8_text;
use crate::state::{DaemonState, UplinkState};
use crate::update_commands::{
    enqueue_update_report, flush_pending_update_reports, poll_pending_signed_commands,
};
use crate::update_handover::{
    decode_updater_snapshot_from_frame, store_pending_handover_if_needed,
};
use crate::update_stage::{
    copy_rel_files_bounded, run_uplink_poll, select_candidate_target_path,
    send_verify_and_activate, send_verify_tuf_repo,
};

/// Refreshes cached slot state and drains any latest `UpdateReport` from `grdr-updater`.
pub(crate) fn refresh_updater_status(
    state: &DaemonState,
    command_id: &str,
) -> Result<UpdateStatusSnapshot, String> {
    let mut snap = query_updater_snapshot_raw(state, command_id)?;
    let _ = drain_last_report_from_updater(state, &format!("{command_id}-rep"));
    if let Ok(mut guard) = state.inner.lock() {
        if snap.missing_root_reason.is_none() {
            snap.missing_root_reason = guard.update_missing_root_reason.clone();
        }
        guard.update_authority = snap.authority;
        if snap.last_report.is_none() {
            snap.last_report = guard.pending_update_reports.back().cloned();
        }
        guard.update_status = Some(snap.clone());
    }
    Ok(snap)
}

/// Dispatches `LocalCommandKind::Update*` requests over the privileged/local socket.
pub(crate) fn handle_local_update_command(
    kind: LocalCommandKind,
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
) -> LocalResponseFrame {
    let action_req = if req.payload.is_empty() {
        UpdateActionRequest::default()
    } else {
        match serde_json::from_slice::<UpdateActionRequest>(&req.payload) {
            Ok(v) => v,
            Err(err) => {
                return local_err(
                    req,
                    "GRDR-DAEM-0004",
                    &format!("invalid update request: {err}"),
                );
            }
        }
    };
    let result = match kind {
        LocalCommandKind::UpdateStatus => {
            refresh_or_cached_status(state, &req.request_id).map(|mut s| {
                if !privileged_caller {
                    s.active_binary_path = None;
                }
                UpdateActionResult {
                    report: s.last_report.clone(),
                    status: s,
                    handover_scheduled: false,
                }
            })
        }
        LocalCommandKind::UpdateCheck => {
            poll_and_verify_update(state, action_req.source.as_deref(), false)
        }
        LocalCommandKind::UpdateApply => {
            poll_and_verify_update(state, action_req.source.as_deref(), !action_req.dry_run)
        }
        LocalCommandKind::UpdateRollback => {
            execute_rollback(state, &req.request_id, action_req.reason.as_deref())
        }
        LocalCommandKind::UpdatePause => {
            let reason = action_req
                .reason
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| "paused by local operator".to_owned());
            send_updater_control(
                state,
                &req.request_id,
                "set_pause",
                json!({ "reason": reason }),
            )
        }
        LocalCommandKind::UpdateResume => send_updater_control(
            state,
            &req.request_id,
            "set_pause",
            json!({ "reason": Value::Null }),
        ),
        LocalCommandKind::UpdatePin => send_updater_control(
            state,
            &req.request_id,
            "set_pin",
            json!({ "version": action_req.version }),
        ),
        _ => Err("unsupported local update command".to_owned()),
    };
    match result {
        Ok(res) => match serde_json::to_vec(&res) {
            Ok(bytes) => local_ok(req, "update_ok", bytes, Some(state.health_summary())),
            Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
        },
        Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err)),
    }
}

/// Periodic scheduled updater tick: confirm commit window, process signed remote update
/// commands, poll/verify updates, flush reports, and return `true` when swap is ready.
pub(crate) fn run_scheduled_updater_cycle(
    seq: u64,
    state: &DaemonState,
    _state_dir: &Path,
) -> bool {
    if state.pending_handover.lock().is_ok_and(|g| g.is_some()) {
        return true;
    }
    poll_pending_signed_commands(seq, state);
    let Ok(snap) = refresh_updater_status(state, &format!("sched-q-{seq}")) else {
        flush_pending_update_reports(seq, state);
        return false;
    };
    if snap.pending_commit
        && let Some(link) = crate::child_loop::live_link(&state.updater_child)
    {
        let _ = link.send_updater_command(UpdaterCommandFrame {
            command_id: format!("sched-commit-{seq}"),
            action: "confirm_commit".to_owned(),
            security_floor: 0,
            payload: Vec::new(),
        });
    }
    let (data_dir, state_dir, profile, paused_or_disabled) = {
        let Ok(guard) = state.inner.lock() else {
            return false;
        };
        (
            guard.data_dir.clone(),
            guard.state_dir.clone(),
            guard.install_profile,
            snap.paused,
        )
    };
    let env = resolve_daemon_update_env(profile, &data_dir, &state_dir);
    let enabled = env.settings.updates_enabled.unwrap_or(true);
    let mut handover_ready = false;
    if enabled && !paused_or_disabled && env.authority != UpdateAuthority::Managed {
        match poll_and_verify_update(state, None, true) {
            Ok(res) => handover_ready = res.handover_scheduled,
            Err(err) => {
                tracing::debug!(error = %scrub_p8_text(&err), "scheduled update poll deferred")
            }
        }
    }
    flush_pending_update_reports(seq, state);
    if !handover_ready
        && let Ok(latest) = refresh_updater_status(state, &format!("sched-ho-{seq}"))
        && let Ok(Some(_)) = store_pending_handover_if_needed(state, &latest)
    {
        handover_ready = true;
    }
    handover_ready
}

fn resolve_daemon_update_env(
    profile: grdr_model::InstallProfile,
    data_dir: &Path,
    state_dir: &Path,
) -> grdr_wire::install_settings::ResolvedUpdateEnvironment {
    #[cfg(windows)]
    let reg = grdr_peer_os::win_registry::read_windows_update_authority();
    #[cfg(not(windows))]
    let reg = None;
    let env_auth = std::env::var("GRDR_UPDATE_AUTHORITY").ok();
    grdr_wire::install_settings::resolve_update_environment(
        profile,
        data_dir,
        Some(state_dir),
        reg,
        env_auth.as_deref(),
    )
}

fn query_updater_snapshot_raw(
    state: &DaemonState,
    command_id: &str,
) -> Result<UpdateStatusSnapshot, String> {
    let Some(link) = crate::child_loop::live_link(&state.updater_child) else {
        return Err("updater worker unavailable".to_owned());
    };
    let frame = link
        .send_updater_command(UpdaterCommandFrame {
            command_id: command_id.to_owned(),
            action: "query_slots".to_owned(),
            security_floor: 0,
            payload: Vec::new(),
        })
        .map_err(|e| e.to_string())?;
    crate::runtime_loops::record_updater_custody_from_frame(state, &frame);
    decode_updater_snapshot_from_frame(&frame)
}

fn refresh_or_cached_status(
    state: &DaemonState,
    command_id: &str,
) -> Result<UpdateStatusSnapshot, String> {
    match refresh_updater_status(state, command_id) {
        Ok(s) => Ok(s),
        Err(err) => {
            if let Ok(guard) = state.inner.lock()
                && let Some(cached) = guard.update_status.clone()
            {
                return Ok(cached);
            }
            baseline_status_snapshot(state, Some(err))
        }
    }
}

fn baseline_status_snapshot(
    state: &DaemonState,
    note: Option<String>,
) -> Result<UpdateStatusSnapshot, String> {
    let Ok(guard) = state.inner.lock() else {
        return Err("daemon state lock poisoned".to_owned());
    };
    let env = resolve_daemon_update_env(guard.install_profile, &guard.data_dir, &guard.state_dir);
    Ok(UpdateStatusSnapshot {
        installed_version: env!("CARGO_PKG_VERSION").to_owned(),
        authority: guard.update_authority,
        channel: env.settings.channel.unwrap_or_else(|| "stable".to_owned()),
        pinned_version: env.settings.pin_version,
        paused: env.settings.paused.unwrap_or(false),
        project_root_present: env.project_root_path.is_some(),
        deployment_root_present: env.deployment_root_path.is_some(),
        missing_root_reason: guard.update_missing_root_reason.clone(),
        last_result: note,
        last_report: guard.pending_update_reports.back().cloned(),
        ..Default::default()
    })
}

fn drain_last_report_from_updater(state: &DaemonState, command_id: &str) -> Option<UpdateReport> {
    let link = crate::child_loop::live_link(&state.updater_child)?;
    let reply = link
        .send_updater_command(UpdaterCommandFrame {
            command_id: command_id.to_owned(),
            action: "last_report".to_owned(),
            security_floor: 0,
            payload: Vec::new(),
        })
        .ok()?;
    let grdr_wire::frame::WirePayload::UpdaterEvent(ev) = reply.payload? else {
        return None;
    };
    if !ev.ok || ev.detail == "null" {
        return None;
    }
    let mut report = serde_json::from_str::<UpdateReport>(&ev.detail).ok()?;
    if let Ok(mut guard) = state.inner.lock() {
        if report.device_id.trim().is_empty() {
            report.device_id = guard.device_id.clone();
        }
        enqueue_update_report(&mut guard, report.clone());
    }
    Some(report)
}

pub(crate) fn send_updater_control(
    state: &DaemonState,
    command_id: &str,
    action: &str,
    body: Value,
) -> Result<UpdateActionResult, String> {
    let payload = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let Some(link) = crate::child_loop::live_link(&state.updater_child) else {
        return Err("updater worker unavailable".to_owned());
    };
    let reply = link
        .send_updater_command(UpdaterCommandFrame {
            command_id: command_id.to_owned(),
            action: action.to_owned(),
            security_floor: 0,
            payload,
        })
        .map_err(|e| e.to_string())?;
    match reply.payload {
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) if ev.ok => {
            let status = refresh_updater_status(state, &format!("{command_id}-q"))?;
            let handover_scheduled = store_pending_handover_if_needed(state, &status)?.is_some();
            Ok(UpdateActionResult {
                report: status.last_report.clone(),
                status,
                handover_scheduled,
            })
        }
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) => {
            Err(format!("{}: {}", ev.error_code, ev.detail))
        }
        _ => Err("unexpected updater reply".to_owned()),
    }
}

pub(crate) fn execute_rollback(
    state: &DaemonState,
    command_id: &str,
    reason: Option<&str>,
) -> Result<UpdateActionResult, String> {
    let res = send_updater_control(
        state,
        command_id,
        "rollback",
        json!({ "reason": reason.unwrap_or("operator rollback") }),
    )?;
    flush_pending_update_reports(0, state);
    Ok(res)
}

pub(crate) fn poll_and_verify_update(
    state: &DaemonState,
    explicit_source: Option<&str>,
    apply: bool,
) -> Result<UpdateActionResult, String> {
    let (device_id, data_dir, state_dir, profile, dir_trust, server_url) = {
        let Ok(guard) = state.inner.lock() else {
            return Err("daemon state lock poisoned".to_owned());
        };
        let srv = match &guard.uplink {
            UplinkState::Connected { server_url } => Some(server_url.clone()),
            _ => None,
        };
        (
            guard.device_id.clone(),
            guard.data_dir.clone(),
            guard.state_dir.clone(),
            guard.install_profile,
            guard.dir_trust,
            srv,
        )
    };
    let snap = refresh_or_cached_status(state, "poll-q")?;
    let env = resolve_daemon_update_env(profile, &data_dir, &state_dir);
    let sources = match explicit_source.map(str::trim).filter(|s| !s.is_empty()) {
        Some(src) => vec![src.to_owned()],
        None => env.settings.update_sources.clone(),
    };
    let uplink_stage = state_dir.join("uplink-staging").join("updates");
    let updater_stage = state_dir.join("updater-slots").join("staging");
    ensure_dir_secure(&uplink_stage, false, dir_trust)?;
    ensure_dir_secure(&updater_stage, false, dir_trust)?;

    let poll_meta = run_uplink_poll(
        state,
        &json!({
            "channel": snap.channel,
            "authority": env.authority,
            "paused": snap.paused,
            "pinned_version": snap.pinned_version,
            "server_url": server_url,
            "sources": sources,
            "staging_dir": uplink_stage,
        }),
    )?;
    if let Some(reason) = poll_meta.skipped_reason {
        let mut updated = snap;
        updated.last_result = Some(reason);
        return Ok(UpdateActionResult {
            report: updated.last_report.clone(),
            status: updated,
            handover_scheduled: false,
        });
    }
    copy_rel_files_bounded(
        &poll_meta.staging_dir,
        &updater_stage,
        &poll_meta.staged_files,
    )?;
    let target_rel = select_candidate_target_path(&updater_stage)?;
    let poll_target = run_uplink_poll(
        state,
        &json!({
            "channel": snap.channel,
            "authority": env.authority,
            "paused": false,
            "pinned_version": snap.pinned_version,
            "server_url": server_url,
            "sources": sources,
            "target_rel_path": target_rel,
            "staging_dir": poll_meta.staging_dir,
        }),
    )?;
    copy_rel_files_bounded(
        &poll_target.staging_dir,
        &updater_stage,
        &poll_target.staged_files,
    )?;

    let verified_desc = send_verify_tuf_repo(
        state,
        &updater_stage,
        &device_id,
        &target_rel,
        &env.settings,
        env.project_root_path.as_deref(),
    )?;
    let available_version = verified_desc
        .get("version")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    if apply {
        send_verify_and_activate(
            state,
            &updater_stage,
            &target_rel,
            &snap.channel,
            &poll_target,
        )?;
    }
    flush_pending_update_reports(0, state);
    let mut final_snap = refresh_updater_status(state, "poll-final")?;
    final_snap.available_version = available_version.or(final_snap.available_version);
    let handover_scheduled = if apply {
        store_pending_handover_if_needed(state, &final_snap)?.is_some()
    } else {
        false
    };
    Ok(UpdateActionResult {
        report: final_snap.last_report.clone(),
        status: final_snap,
        handover_scheduled,
    })
}
