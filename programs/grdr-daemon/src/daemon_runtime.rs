// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Privileged daemon runtime: service launch, sibling child startup, supervision loop, and
//! orderly shutdown.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use grdr_os_clock::SystemClock;
use grdr_os_service::unix_control::{
    install_signal_handlers, send_systemd_notify, shutdown_requested, take_reload_requested,
};
use grdr_os_service::win_scm::{ScmState, report_scm_state};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;

use crate::brand::{BrandIdentity, brand_identity};
use crate::child_args::{
    UpdaterSpecConfig, build_engine_args, build_updater_spec, reconcile_updater_child,
};
use crate::child_loop::{kill_slot, resolve_engine_bin, retire_slot, supervise_children};
use crate::cli_startup::{has_protected_override, resolve_dirs, resolve_profile};
use crate::engine_snapshot::initialize_engine_child;
use crate::enrolment_record::UplinkOverrides;
use crate::ipc_server::{ListenerThread, join_listeners, start_listeners};
#[cfg(unix)]
use crate::ipc_server::{PreservedUnixListeners, join_listeners_for_handover};
use crate::runtime_loops::{
    ProxyProcessSlot, ProxyRestartSpec, SchedulerCadence, WorkerOverrides,
    discover_trusted_worker_for_state_dir, resolve_effective_update_authority, resolve_worker_bins,
};
use crate::sensor_loop::SensorThread;
use crate::state::{DaemonState, now_wall};
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild};
use crate::update_handover;
use crate::uplink_launch::UplinkLauncher;
use crate::{Args, DaemonError};

const SUPERVISION_TICK_INTERVAL: Duration = Duration::from_secs(1);

struct ListenerGroup {
    stop: Arc<AtomicBool>,
    listeners: Option<Vec<ListenerThread>>,
}

impl ListenerGroup {
    const fn new(stop: Arc<AtomicBool>, listeners: Vec<ListenerThread>) -> Self {
        Self {
            stop,
            listeners: Some(listeners),
        }
    }

    fn any_finished(&self) -> bool {
        self.listeners
            .as_ref()
            .is_some_and(|handles| handles.iter().any(std::thread::JoinHandle::is_finished))
    }

    fn finish(mut self) -> Result<(), DaemonError> {
        self.stop.store(true, Ordering::SeqCst);
        match self.listeners.take() {
            Some(handles) => join_listeners(handles),
            None => Ok(()),
        }
    }

    #[cfg(unix)]
    fn finish_for_handover(mut self) -> Result<PreservedUnixListeners, DaemonError> {
        self.stop.store(true, Ordering::SeqCst);
        match self.listeners.take() {
            Some(handles) => join_listeners_for_handover(handles),
            None => Ok(Vec::new()),
        }
    }
}

impl Drop for ListenerGroup {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handles) = self.listeners.take() {
            let _ = join_listeners(handles);
        }
    }
}

pub(crate) fn launch_daemon(args: Args) -> Result<(), DaemonError> {
    let brand = brand_identity().map_err(DaemonError::InitFailed)?;
    #[cfg(windows)]
    if args.service {
        return grdr_os_service::win_scm::dispatch_service(
            brand.windows_daemon_service,
            move || {
                run_daemon(&args, &brand)
                    .map_err(|err| grdr_os_service::ServiceError::NotifyFailed(err.to_string()))
            },
        )
        .map_err(|err| DaemonError::InitFailed(err.to_string()));
    }
    run_daemon(&args, &brand)
}

fn run_daemon(args: &Args, brand: &BrandIdentity) -> Result<(), DaemonError> {
    grdr_crypto::startup_crypto_self_test_from_env()
        .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    install_signal_handlers().map_err(|e| DaemonError::InitFailed(e.to_string()))?;

    let (install_profile, profile) = resolve_profile(args)?;
    if profile == Profile::Protected && has_protected_override(args) {
        return Err(DaemonError::InitFailed(
            "Protected profile prohibits CLI binary, server, or endpoint overrides".to_string(),
        ));
    }
    let cli_pinned_keys = crate::pinned_keys::parse_cli_pinned_keys(&args.pinned_key)
        .map_err(DaemonError::InitFailed)?;

    let (data_dir, state_dir) = resolve_dirs(args, profile)?;
    let engine_bin =
        resolve_engine_bin(args.engine_bin.clone(), install_profile, Some(&state_dir))?;
    let key_scope = crate::dir_guard::key_scope_for_profile(install_profile);
    let dir_trust = crate::dir_guard::DirTrust::for_profile(install_profile);
    crate::dir_guard::ensure_data_dir_for_state(&data_dir, &state_dir, dir_trust)
        .map_err(DaemonError::InitFailed)?;
    crate::session_host::refuse_multi_session_host(&state_dir, dir_trust)?;
    let data_dir_lock = crate::data_dir_lock::lock_data_dir(
        &data_dir,
        crate::dir_guard::DirTrust::for_profile(install_profile),
    )
    .map_err(|err| DaemonError::InitFailed(err.to_string()))?;
    let state = DaemonState::initialize_with_keystore(
        data_dir.clone(),
        state_dir.clone(),
        install_profile,
        key_scope,
        crate::dir_guard::DirTrust::for_profile(install_profile),
        None,
    )
    .map_err(DaemonError::InitFailed)?;
    if let Some(report) = state.device_key_report() {
        tracing::info!(
            custody_tier = report.custody_tier.as_str(),
            key_protection = report.key_protection.as_str(),
            backend = ?report.backend,
            "device key custody initialized"
        );
    }
    report_scm_state(ScmState::StartPending, 0)
        .map_err(|err| DaemonError::InitFailed(err.to_string()))?;
    let is_protected = profile == Profile::Protected;
    #[cfg(windows)]
    let win_egress = if is_protected {
        Some(Arc::new(
            crate::win_egress::DaemonWfpEgress::activate_protected()
                .map_err(DaemonError::InitFailed)?,
        ))
    } else {
        None
    };
    let update_authority = resolve_effective_update_authority(is_protected, &data_dir, &state_dir);
    let workers = resolve_worker_bins(
        WorkerOverrides {
            uplink: args.uplink_bin.as_ref(),
            infer: args.infer_bin.as_ref(),
            engine: engine_bin.as_ref(),
            updater: args.updater_bin.as_ref(),
            proxy: args.proxy_bin.as_ref(),
        },
        is_protected,
        &data_dir,
        &state_dir,
    );
    let mut uplink = UplinkLauncher::new(
        workers.uplink,
        profile,
        args.isolated,
        UplinkOverrides {
            server: args.server.clone(),
            deployment_id: args.deployment_id.clone(),
            spki_pins: args.spki_pin.clone(),
        },
    )
    .map_err(DaemonError::InitFailed)?;
    #[cfg(windows)]
    {
        uplink = uplink.with_windows_egress(win_egress.clone());
    }
    crate::enrol_join::resume_at_boot(&state);
    uplink
        .start(&state, &cli_pinned_keys)
        .map_err(DaemonError::InitFailed)?;
    state.reload_provider_broker();
    let device_id = state.device_id();
    let hostname = state
        .inner
        .lock()
        .map_or_else(|_| brand.short_name.to_owned(), |g| g.hostname.clone());

    let handover_updater = workers.updater.clone().or_else(|| {
        args.handover
            .then(|| {
                discover_trusted_worker_for_state_dir(
                    "grdr-updater",
                    is_protected,
                    Some(&state_dir),
                )
                .ok()
            })
            .flatten()
    });
    if update_handover::consume_handover_if_requested(
        args.handover,
        handover_updater.as_deref(),
        &state_dir,
        install_profile,
    )? && let Ok(mut guard) = state.inner.lock()
    {
        guard.handover_consumed = true;
    }

    if let Some(ref engine_path) = workers.engine {
        let spec = RestartSpec {
            role: ChildRole::Engine,
            uplink_origin: None,
            bin_path: engine_path.clone(),
            extra_args: build_engine_args(&device_id, workers.infer.as_deref(), is_protected),
            work_dir: state_dir.join("engine-work"),
            ladder_path: data_dir.join("engine-ladder.bin"),
            protected_profile: is_protected,
            helper_bins: workers.infer.iter().cloned().collect(),
            #[cfg(windows)]
            windows_egress: win_egress.clone(),
        };
        let child = SupervisedChild::spawn(&spec, now_wall())
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
        let partial = child.sandbox_partial_reason.clone();
        initialize_engine_child(child.link(), &state).map_err(DaemonError::InitFailed)?;
        if let Ok(mut guard) = state.inner.lock() {
            guard.sandbox_partial_reason = partial;
        }
        if let Ok(mut slot) = state.engine.lock() {
            slot.spec = Some(spec);
            slot.last_ladder_rung = child.ladder.rung();
            slot.child = Some(child);
        }
    }

    if let Some(ref updater_path) = workers.updater {
        let updater_dep_id = uplink
            .effective_deployment_id()
            .map_err(DaemonError::InitFailed)?
            .map(ToOwned::to_owned);
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut spec = build_updater_spec(
            updater_path,
            UpdaterSpecConfig {
                state_dir: &state_dir,
                data_dir: &data_dir,
                deployment_id: updater_dep_id.as_deref(),
                is_protected,
                authority: update_authority,
            },
        )?;
        #[cfg(windows)]
        {
            spec.windows_egress = win_egress.clone();
        }
        let child = SupervisedChild::spawn(&spec, now_wall())
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
        if let Ok(mut slot) = state.updater_child.lock() {
            slot.spec = Some(spec);
            slot.last_ladder_rung = child.ladder.rung();
            slot.child = Some(child);
        }
    }

    let mut proxy_slot = ProxyProcessSlot::empty();
    if let Some(proxy_path) = workers.proxy {
        proxy_slot.spec = Some(ProxyRestartSpec {
            bin_path: proxy_path,
            protected_profile: is_protected,
            decide_endpoint: args.decide_endpoint.clone(),
            local_endpoint: args.local_endpoint.clone(),
            control_endpoint: args.proxy_control_endpoint.clone(),
            http_port: args.proxy_http_port,
            tunnel_port: args.proxy_tunnel_port,
            state_dir: state_dir.clone(),
            #[cfg(windows)]
            windows_egress: win_egress.clone(),
        });
    }

    let stop = Arc::new(AtomicBool::new(false));
    let preserve_for_handover = Arc::new(AtomicBool::new(false));
    let listeners = ListenerGroup::new(
        Arc::clone(&stop),
        start_listeners(
            profile,
            &[
                (EndpointServiceKind::Decide, args.decide_endpoint.as_deref()),
                (EndpointServiceKind::Local, args.local_endpoint.as_deref()),
                (
                    EndpointServiceKind::SensorIngest,
                    args.sensor_ingest_endpoint.as_deref(),
                ),
            ],
            &state,
            &stop,
            &preserve_for_handover,
        )?,
    );

    let sensor = SensorThread::start(device_id.clone(), hostname, state.clone());
    proxy_slot.start_or_supervise(&state, now_wall().as_second());

    let mut loop_err = notify_systemd_msg("READY=1\n")
        .and_then(|()| {
            report_scm_state(ScmState::Running, 0)
                .map_err(|err| DaemonError::RuntimeFailed(err.to_string()))
        })
        .err();

    let clock = SystemClock::new();
    let mut scheduler = SchedulerCadence::new(&device_id);
    let mut hb_seq = 1u64;
    let mut next_tick = advance_tick(Instant::now());
    while loop_err.is_none() && !shutdown_requested() && !stop.load(Ordering::SeqCst) {
        let failure = listeners
            .any_finished()
            .then(|| "IPC listener thread exited unexpectedly".to_owned())
            .or_else(|| sensor.failure());
        if let Some(err) = failure {
            loop_err = Some(DaemonError::RuntimeFailed(err));
            break;
        }
        // Keep child heartbeats ahead of periodic config/scheduler work on every tick.
        supervise_children(&state, &clock, hb_seq);
        if take_reload_requested() {
            if let Err(err) = notify_systemd_msg("RELOADING=1\n") {
                tracing::warn!(error = %err, "systemd RELOADING notify failed");
            }
            if let Err(err) = state.recompile_floor(None) {
                tracing::warn!(error = %err, "SIGHUP floor recompile failed");
            }
            if let Err(err) = notify_systemd_msg("READY=1\n") {
                tracing::warn!(error = %err, "systemd READY notify failed");
            }
        }
        let auth_epoch_before = state.enrolment_auth_epoch();
        uplink.follow_record(&state);
        crate::enrol_settle::drive(&state);
        if state.enrolment_auth_epoch() != auth_epoch_before {
            uplink.follow_record(&state);
        }
        match uplink.effective_deployment_id() {
            Ok(dep_id) => {
                reconcile_updater_child(
                    &state,
                    workers.updater.as_deref(),
                    UpdaterSpecConfig {
                        state_dir: &state_dir,
                        data_dir: &data_dir,
                        deployment_id: dep_id,
                        is_protected,
                        authority: update_authority,
                    },
                    now_wall(),
                );
            }
            Err(err) => {
                tracing::warn!(error = %err, "invalid deployment_id; retiring updater");
                retire_slot(&state.updater_child);
            }
        }
        proxy_slot.start_or_supervise(&state, now_wall().as_second());
        scheduler.tick(hb_seq, &state, &state_dir);
        let local_handover = state.pending_handover.lock().is_ok_and(|g| g.is_some());
        if scheduler.handover_requested || local_handover {
            preserve_for_handover.store(true, Ordering::SeqCst);
            if let Err(err) = notify_systemd_msg("STOPPING=1\n") {
                tracing::warn!(error = %err, "systemd STOPPING notify failed");
            }
            break;
        }
        hb_seq = hb_seq.saturating_add(1);
        let now_tick = Instant::now();
        if let Some(remaining) = next_tick.checked_duration_since(now_tick) {
            std::thread::sleep(remaining);
            next_tick = advance_tick(next_tick);
        } else {
            next_tick = advance_tick(now_tick);
        }
    }

    let handover_plan = if loop_err.is_none() && preserve_for_handover.load(Ordering::SeqCst) {
        state
            .pending_handover
            .lock()
            .ok()
            .and_then(|mut g| g.take())
    } else {
        None
    };

    stop.store(true, Ordering::SeqCst);
    let stopping = sensor.stop_after(|| {
        let reported = report_scm_state(ScmState::StopPending, 0);
        proxy_slot.kill_and_wait(&state);
        kill_slot(&state.engine);
        reported.map_err(|err| DaemonError::RuntimeFailed(err.to_string()))
    });
    state.finish_bundle_resend();
    kill_slot(&state.uplink_child);
    kill_slot(&state.updater_child);
    scheduler.finish();
    if let Some(plan) = handover_plan {
        let handover_params = update_handover::HandoverChildParams {
            profile,
            data_dir: args.data_dir.clone(),
            state_dir: args.state_dir.clone(),
            decide_endpoint: args.decide_endpoint.clone(),
            local_endpoint: args.local_endpoint.clone(),
            sensor_ingest_endpoint: args.sensor_ingest_endpoint.clone(),
            engine_bin: args.engine_bin.clone(),
            uplink_bin: args.uplink_bin.clone(),
            updater_bin: args.updater_bin.clone(),
            proxy_bin: args.proxy_bin.clone(),
            infer_bin: args.infer_bin.clone(),
            server: args.server.clone(),
            isolated: args.isolated,
            deployment_id: args.deployment_id.clone(),
            pinned_key: args.pinned_key.clone(),
            spki_pin: args.spki_pin.clone(),
        };
        drop(data_dir_lock);
        #[cfg(unix)]
        {
            let preserved = listeners.finish_for_handover()?;
            update_handover::execute_handover_swap(&plan, &handover_params, preserved)?;
        }
        #[cfg(windows)]
        {
            listeners.finish()?;
            update_handover::execute_handover_swap(&plan, &handover_params)?;
        }
        return stopping;
    }
    drop(data_dir_lock);
    let listener_result = listeners.finish();
    if let Some(err) = loop_err {
        return Err(err);
    }
    listener_result?;
    stopping
}

fn advance_tick(from: Instant) -> Instant {
    from.checked_add(SUPERVISION_TICK_INTERVAL).unwrap_or(from)
}

fn notify_systemd_msg(msg: &str) -> Result<(), DaemonError> {
    if let Ok(notify_sock) = std::env::var("NOTIFY_SOCKET")
        && !notify_sock.trim().is_empty()
    {
        send_systemd_notify(&notify_sock, msg)
            .map_err(|e| DaemonError::RuntimeFailed(format!("systemd notify: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_group_drop_signals_stop_and_joins_early_listeners() {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let exited = Arc::new(AtomicBool::new(false));
        let worker_exited = Arc::clone(&exited);
        let handle: ListenerThread = std::thread::spawn(move || {
            while !worker_stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            worker_exited.store(true, Ordering::SeqCst);
            #[cfg(unix)]
            let result = Ok(None);
            #[cfg(windows)]
            let result = Ok(());
            result
        });
        let group = ListenerGroup::new(Arc::clone(&stop), vec![handle]);
        drop(group);
        assert!(stop.load(Ordering::SeqCst));
        assert!(exited.load(Ordering::SeqCst));
    }
}
