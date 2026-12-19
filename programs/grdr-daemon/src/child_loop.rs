// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Child supervision loop (`grdr-engine`, `grdr-uplink`, `grdr-updater`) and CLI arg assembly.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use grdr_model::InstallProfile;
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_service::ladder::{LadderAction, LadderRung};
use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_sandbox_engine::spawn::{ContainedLaunch, prepare_contained_spawn};
use grdr_sandbox_engine::worker::engine_worker_spec;
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::install_layout::UpdateAuthorityKind;
use jiff::Timestamp;

use self::pinned_binary::{VerifiedBinary, verify_binary_ancestors_and_file};
use self::slot_restart::{
    RestartPoll, begin_restart, finish_and_stop, poll_restart, restarts_off_loop,
    stop_in_background,
};
use crate::DaemonError;
use crate::state::{ChildSlot, DaemonState, now_wall};
use crate::supervisor::bundle_delivery::ResendAction;
use crate::supervisor::child_link::ChildLink;
use crate::supervisor::link_fault::LinkFault;
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild, SupervisorError};

#[cfg(test)]
mod containment_tests;
pub(crate) mod pinned_binary;
pub(crate) mod slot_restart;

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

pub(crate) struct UplinkArgSpec<'a> {
    pub state_dir: &'a Path,
    pub device_id: &'a str,
    pub server: Option<&'a str>,
    pub isolated: bool,
    pub protected: bool,
    pub deployment_id: Option<&'a str>,
    pub pinned_keys: &'a [String],
    pub spki_pins: &'a [String],
    pub tls_ca_file: Option<&'a Path>,
}

#[derive(Clone, Copy)]
pub(crate) struct UpdaterSpecConfig<'a> {
    pub state_dir: &'a Path,
    pub data_dir: &'a Path,
    pub deployment_id: Option<&'a str>,
    pub is_protected: bool,
    pub authority: UpdateAuthorityKind,
}

/// A child command ready to start, with the checked binary handle it must be started from and,
/// for the engine, the containment that must be attached to it and outlive it.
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
        let sandbox = engine_worker_spec(spec.work_dir.clone(), install_dirs)
            .map_err(|err| SupervisorError::ChildError(format!("engine sandbox spec: {err}")))?;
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
fn install_dirs(spec: &RestartSpec) -> Vec<PathBuf> {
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

fn spawn_engine_child(
    state: &DaemonState,
    spec: &RestartSpec,
    now: Timestamp,
) -> Result<SupervisedChild, SupervisorError> {
    let _in_order = state
        .bundle_push
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    SupervisedChild::spawn(spec, now).and_then(|child| {
        crate::engine_snapshot::initialize_engine_child(child.link(), state)
            .map_err(SupervisorError::ChildError)?;
        Ok(child)
    })
}

fn apply_engine_respawn(
    state: &DaemonState,
    slot: &mut ChildSlot,
    spawn_res: Result<SupervisedChild, SupervisorError>,
    now_s: i64,
) {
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
    match poll_restart(&mut slot) {
        RestartPoll::Running => return,
        RestartPoll::Done(done) => {
            if let Some(spawn_res) = *done {
                apply_engine_respawn(state, &mut slot, spawn_res, now_s);
            }
            return;
        }
        RestartPoll::Idle => {}
    }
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
                failed_child = slot.child.take().map(|c| (reason, c));
            }
        }
    } else if slot.spec.is_some() && now_s >= slot.retry_not_before_s {
        respawn_needed = true;
    }

    let mut teardown = None;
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
        teardown = Some(child);
    }
    let off_loop = restarts_off_loop(slot.spec.as_ref());
    if !off_loop {
        drop(teardown.take());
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
        if let Some(old) = teardown {
            stop_in_background(&mut slot, old);
        }
        return;
    }
    let Some(spec) = slot.spec.clone() else {
        return;
    };
    if off_loop {
        let state = state.clone();
        begin_restart(&mut slot, teardown, move || {
            spawn_engine_child(&state, &spec, now)
        });
        return;
    }
    drop(slot);

    let spawn_res = spawn_engine_child(state, &spec, now);
    if let Ok(mut slot) = state.engine.lock() {
        apply_engine_respawn(state, &mut slot, spawn_res, now_s);
    }
}

fn apply_auxiliary_respawn(
    slot: &mut ChildSlot,
    spawn_res: Result<SupervisedChild, SupervisorError>,
    now_s: i64,
) {
    match spawn_res {
        Ok(child) => {
            slot.child = Some(child);
            slot.retry_not_before_s = 0;
        }
        Err(_) => slot.retry_not_before_s = now_s.saturating_add(2),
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
    match poll_restart(&mut slot) {
        RestartPoll::Running => return,
        RestartPoll::Done(done) => {
            if let Some(spawn_res) = *done {
                apply_auxiliary_respawn(&mut slot, spawn_res, now_s);
            }
            return;
        }
        RestartPoll::Idle => {}
    }
    let mut respawn_needed = false;
    let mut teardown = None;
    if let Some(child) = slot.child.as_mut() {
        let hb_epoch = epoch_opt.unwrap_or_else(|| child.acked_epoch().unwrap_or(1));
        if !child.heartbeat_tick(hb_seq, mono, hb_epoch, now) {
            let transition = child.record_crash_event(now, &[]);
            slot.last_ladder_rung = transition.to;
            if let LadderAction::EnterSafeMode { retry_after_secs } = transition.action {
                slot.retry_not_before_s = now_s.saturating_add(retry_after_secs.max(1));
            }
            teardown = slot.child.take();
            respawn_needed = !matches!(
                transition.action,
                LadderAction::StopServiceSuppressed { .. }
            );
        }
    } else if slot.spec.is_some() && now_s >= slot.retry_not_before_s {
        respawn_needed = true;
    }
    let off_loop = restarts_off_loop(slot.spec.as_ref());
    if !off_loop {
        drop(teardown.take());
    }

    if !respawn_needed || matches!(slot.last_ladder_rung, LadderRung::Stopped) {
        if let Some(old) = teardown {
            stop_in_background(&mut slot, old);
        }
        return;
    }
    let Some(spec) = slot.spec.clone() else {
        return;
    };
    if off_loop {
        begin_restart(&mut slot, teardown, move || {
            SupervisedChild::spawn(&spec, now)
        });
        return;
    }
    drop(slot);
    let spawn_res = SupervisedChild::spawn(&spec, now);
    if let Ok(mut slot) = slot_mutex.lock() {
        apply_auxiliary_respawn(&mut slot, spawn_res, now_s);
    }
}

fn kill_slot_inner(slot_mutex: &Arc<Mutex<ChildSlot>>, clear_spec: bool) {
    if let Ok(mut guard) = slot_mutex.lock() {
        if clear_spec {
            guard.spec = None;
            guard.retry_not_before_s = 0;
        }
        finish_and_stop(&mut guard);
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

pub(crate) fn build_engine_args(
    device_id: &str,
    infer_bin: Option<&Path>,
    protected: bool,
) -> Vec<String> {
    let mut args = vec![
        "--device-id".to_string(),
        device_id.to_string(),
        "--profile".to_string(),
        if protected {
            "protected".to_string()
        } else {
            "user".to_string()
        },
    ];
    if let Some(infer) = infer_bin {
        args.push("--infer-bin".to_string());
        args.push(infer.display().to_string());
    }
    args
}

pub(crate) fn build_uplink_args(spec: UplinkArgSpec<'_>) -> Vec<String> {
    let staging = spec.state_dir.join("uplink-staging");
    let mut args = vec![
        "daemon-worker".to_string(),
        "--staging-root".to_string(),
        staging.display().to_string(),
        "--device-id".to_string(),
        spec.device_id.to_string(),
    ];
    if spec.isolated {
        args.push("--isolated".to_string());
    }
    if spec.protected {
        args.push("--protected".to_string());
    }
    if let Some(srv) = spec.server {
        args.push("--server".to_string());
        args.push(srv.to_string());
        args.push("--allow".to_string());
        args.push(srv.to_string());
    }
    if let Some(dep) = spec.deployment_id {
        args.push("--deployment-id".to_string());
        args.push(dep.to_string());
        for pk in spec.pinned_keys {
            args.push("--pinned-key".to_string());
            args.push(pk.clone());
        }
    }
    for pin in spec.spki_pins {
        args.push("--spki-pin".to_string());
        args.push(pin.clone());
    }
    if let Some(ca_file) = spec.tls_ca_file {
        args.push("--tls-ca-file".to_string());
        args.push(ca_file.display().to_string());
    }
    args
}

pub(crate) fn build_updater_args(
    state_dir: &Path,
    data_dir: &Path,
    deployment_id: Option<&str>,
    install_profile: InstallProfile,
    authority: UpdateAuthorityKind,
) -> Result<Vec<String>, DaemonError> {
    #[cfg(windows)]
    let registry_authority = grdr_peer_os::win_registry::read_windows_update_authority();
    #[cfg(not(windows))]
    let registry_authority = None;
    let dist_keyring = grdr_ports::dist::load_embedded_dist_manifest()
        .map_err(|e| DaemonError::InitFailed(format!("load embedded dist.toml: {e}")))?
        .trust
        .linux_pgp_keyring_path;
    let env_authority = std::env::var("GRDR_UPDATE_AUTHORITY").ok();
    let update_env = grdr_wire::install_settings::resolve_update_environment_with_dist_keyring(
        install_profile,
        data_dir,
        Some(state_dir),
        registry_authority,
        env_authority.as_deref(),
        (!dist_keyring.is_empty()).then_some(dist_keyring.as_str()),
    );
    let channel = update_env
        .settings
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stable")
        .to_string();

    let explicit_authority_override = update_env.settings.update_authority.is_some()
        || registry_authority.is_some()
        || env_authority
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|s| s.parse::<grdr_model::UpdateAuthority>().is_ok());
    let effective_authority = if explicit_authority_override {
        update_env.authority.as_str()
    } else {
        authority.as_str()
    };

    let updater_root = state_dir.join("updater-slots");
    let mut args = vec![
        "daemon-worker".to_string(),
        "--state-root".to_string(),
        updater_root.display().to_string(),
        "--authority".to_string(),
        effective_authority.to_string(),
        "--install-profile".to_string(),
        install_profile.as_str().to_string(),
        "--handover-dir".to_string(),
        state_dir.display().to_string(),
        "--channel".to_string(),
        channel,
    ];
    if let Some(proj_root) = update_env.project_root_path {
        args.push("--project-root-json".to_string());
        args.push(proj_root.display().to_string());
    }
    if let Some(dep_root) = update_env.deployment_root_path {
        args.push("--deployment-root-json".to_string());
        args.push(dep_root.display().to_string());
    }
    if let Some(keyring_path) = update_env.pgp_keyring_path {
        args.push("--pgp-keyring".to_string());
        args.push(keyring_path.display().to_string());
    }
    if let Some(dep_id) = deployment_id {
        if !grdr_model::enrolment::is_valid_deployment_id(dep_id) {
            return Err(DaemonError::InitFailed(
                "deployment_id must be non-empty without whitespace or control characters"
                    .to_string(),
            ));
        }
        args.push("--deployment-id".to_string());
        args.push(dep_id.to_string());
    }
    Ok(args)
}

pub(crate) fn build_updater_spec(
    updater_bin: &Path,
    cfg: UpdaterSpecConfig<'_>,
) -> Result<RestartSpec, DaemonError> {
    let profile = if cfg.is_protected {
        InstallProfile::Protected
    } else {
        InstallProfile::User
    };
    Ok(RestartSpec {
        role: ChildRole::Updater,
        uplink_origin: None,
        bin_path: updater_bin.to_path_buf(),
        extra_args: build_updater_args(
            cfg.state_dir,
            cfg.data_dir,
            cfg.deployment_id,
            profile,
            cfg.authority,
        )?,
        work_dir: cfg.state_dir.to_path_buf(),
        ladder_path: cfg.data_dir.join("updater-ladder.bin"),
        protected_profile: cfg.is_protected,
        helper_bins: Vec::new(),
    })
}

pub(crate) fn reconcile_updater_child(
    state: &DaemonState,
    updater_bin: Option<&Path>,
    cfg: UpdaterSpecConfig<'_>,
    now: Timestamp,
) {
    let Some(bin_path) = updater_bin else {
        retire_slot(&state.updater_child);
        return;
    };
    let new_spec = match build_updater_spec(bin_path, cfg) {
        Ok(spec) => spec,
        Err(err) => {
            tracing::warn!(error = %err, "refusing invalid deployment_id on updater reconcile");
            retire_slot(&state.updater_child);
            return;
        }
    };
    let updated_spec = {
        let Ok(mut slot) = state.updater_child.lock() else {
            return;
        };
        if slot
            .spec
            .as_ref()
            .is_some_and(|existing| existing.extra_args == new_spec.extra_args)
        {
            return;
        }
        if let Some(mut old) = slot.child.take() {
            old.kill_and_wait();
        }
        slot.spec = Some(new_spec.clone());
        slot.retry_not_before_s = 0;
        new_spec
    };
    if let Ok(child) = SupervisedChild::spawn(&updated_spec, now)
        && let Ok(mut slot) = state.updater_child.lock()
    {
        slot.last_ladder_rung = child.ladder.rung();
        slot.child = Some(child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_updater_args_passes_bootstrap_seeds_and_deployment_id() {
        let base = std::env::temp_dir().join(format!(
            "grdr-daemon-args-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state_dir = base.join("state");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(data_dir.join("project-root.json"), b"{}").unwrap();
        std::fs::write(data_dir.join("deployment-root.json"), b"{}").unwrap();

        let args = build_updater_args(
            &state_dir,
            &data_dir,
            Some("dep-prod-1"),
            InstallProfile::User,
            UpdateAuthorityKind::Managed,
        )
        .unwrap();
        assert!(args.windows(2).any(|w| w == ["--install-profile", "user"]));
        assert!(args.windows(2).any(|w| w == ["--authority", "managed"]));
        let protected_args = build_updater_args(
            &state_dir,
            &data_dir,
            Some("dep-prod-1"),
            InstallProfile::Protected,
            UpdateAuthorityKind::SelfManaged,
        )
        .unwrap();
        assert!(
            protected_args
                .windows(2)
                .any(|w| w == ["--install-profile", "protected"])
        );
        assert!(
            protected_args
                .windows(2)
                .any(|w| w == ["--authority", "self"])
        );
        std::fs::write(
            data_dir.join("install.toml"),
            "[updates]\nauthority = \"image\"\nchannel = \"canary\"\n",
        )
        .unwrap();
        let configured_args = build_updater_args(
            &state_dir,
            &data_dir,
            Some("dep-prod-1"),
            InstallProfile::Protected,
            UpdateAuthorityKind::SelfManaged,
        )
        .unwrap();
        assert!(
            configured_args
                .windows(2)
                .any(|w| w == ["--authority", "image"])
        );
        assert!(
            configured_args
                .windows(2)
                .any(|w| w == ["--channel", "canary"])
        );
        assert!(
            configured_args
                .windows(2)
                .any(|w| w == ["--handover-dir", &state_dir.display().to_string()])
        );
        assert!(args.windows(2).any(|w| w
            == [
                "--project-root-json",
                &data_dir.join("project-root.json").display().to_string()
            ]));
        assert!(args.windows(2).any(|w| w
            == [
                "--deployment-root-json",
                &data_dir.join("deployment-root.json").display().to_string()
            ]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--deployment-id", "dep-prod-1"])
        );
        for bad in ["", "   ", " dep-1", "dep 1", "dep\t1"] {
            assert!(
                build_updater_args(
                    &state_dir,
                    &data_dir,
                    Some(bad),
                    InstallProfile::User,
                    UpdateAuthorityKind::Managed,
                )
                .is_err(),
                "invalid deployment_id `{bad}` must fail closed instead of being ignored"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reconcile_updater_child_retires_slot_on_invalid_deployment_id_and_rearms() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-daemon-reconcile-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            grdr_model::InstallProfile::Protected,
        )
        .expect("init DaemonState");
        let fake_bin = base.join("grdr-updater-missing");
        let now = jiff::Timestamp::now();
        {
            let mut slot = state.updater_child.lock().expect("slot lock");
            slot.spec = Some(
                build_updater_spec(
                    &fake_bin,
                    UpdaterSpecConfig {
                        state_dir: &state_dir,
                        data_dir: &data_dir,
                        deployment_id: Some("dep-initial"),
                        is_protected: true,
                        authority: UpdateAuthorityKind::SelfManaged,
                    },
                )
                .expect("initial spec"),
            );
        }

        reconcile_updater_child(
            &state,
            Some(&fake_bin),
            UpdaterSpecConfig {
                state_dir: &state_dir,
                data_dir: &data_dir,
                deployment_id: Some("dep invalid"),
                is_protected: true,
                authority: UpdateAuthorityKind::SelfManaged,
            },
            now,
        );
        {
            let slot = state.updater_child.lock().expect("slot lock");
            assert!(
                slot.spec.is_none(),
                "invalid deployment_id must clear updater slot.spec to prevent stale respawn"
            );
            assert!(slot.child.is_none());
        }

        reconcile_updater_child(
            &state,
            Some(&fake_bin),
            UpdaterSpecConfig {
                state_dir: &state_dir,
                data_dir: &data_dir,
                deployment_id: Some("dep-recovered"),
                is_protected: true,
                authority: UpdateAuthorityKind::SelfManaged,
            },
            now,
        );
        {
            let slot = state.updater_child.lock().expect("slot lock");
            let spec = slot.spec.as_ref().expect("valid recovery must re-arm spec");
            assert!(
                spec.extra_args
                    .windows(2)
                    .any(|w| w == ["--deployment-id", "dep-recovered"]),
                "recovered spec must carry new deployment_id"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn build_updater_args_passes_discovered_and_configured_pgp_keyring() {
        let base = std::env::temp_dir().join(format!(
            "grdr-daemon-keyring-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state_dir = base.join("state");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let no_keyring_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::Protected,
            UpdateAuthorityKind::SelfManaged,
        )
        .unwrap();
        assert!(!no_keyring_args.iter().any(|a| a == "--pgp-keyring"));

        let default_keyring = data_dir.join("release-signing.asc");
        std::fs::write(&default_keyring, b"default-asc-keyring").unwrap();
        let discovered_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::Protected,
            UpdateAuthorityKind::SelfManaged,
        )
        .unwrap();
        assert!(
            discovered_args
                .windows(2)
                .any(|w| { w == ["--pgp-keyring", &default_keyring.display().to_string(),] })
        );

        let configured_keyring = data_dir.join("pinned-signing.asc");
        std::fs::write(&configured_keyring, b"configured-asc-keyring").unwrap();
        let install_toml = format!(
            "[updates]\npgp_keyring_path = \"{}\"\n",
            configured_keyring
                .display()
                .to_string()
                .replace('\\', "\\\\")
        );
        std::fs::write(state_dir.join("install.toml"), install_toml).unwrap();
        let configured_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::Protected,
            UpdateAuthorityKind::SelfManaged,
        )
        .unwrap();
        assert!(
            configured_args
                .windows(2)
                .any(|w| { w == ["--pgp-keyring", &configured_keyring.display().to_string(),] })
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn safe_env_allowlist_preserves_fips_mode_var() {
        assert!(
            SAFE_ENV_ALLOWLIST.contains(&grdr_crypto::FIPS_REQUIRE_VALIDATED_ENV),
            "uplink and child processes must inherit FIPS enforcement policy"
        );
    }
}
