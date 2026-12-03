// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Privileged Guardrails ADR daemon (`grdr-daemon`): OS peer-authenticated IPC listeners,
//! inherited child supervision (`grdr-engine`/`grdr-uplink`/`grdr-updater`/`grdr-proxy`),
//! live OS sensor telemetry, snapshot sync, and signed binary floor cache (`docs/design/11`).

mod approval_ops;
mod approver_roster;
mod brand;
mod catalogue_guard;
mod child_loop;
mod decision_outcome;
mod dir_guard;
mod engine_snapshot;
mod floor_compiler;
mod grant_ops;
mod grant_signer;
mod intel_packs;
mod ipc_server;
mod ladder_codec;
mod local_dispatch;
mod peer_lineage;
mod peer_transport;
mod pinned_keys;
mod receipt_audit;
mod rule_ops;
mod runtime_loops;
mod self_test;
mod sensor_health;
mod sensor_ingest;
mod sensor_loop;
mod state;
mod state_health;
mod status_projection;
mod supervisor;
mod types;
#[cfg(unix)]
mod unix_endpoint;
mod uplink;
mod uplink_config;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Parser, ValueEnum};
use grdr_model::InstallProfile;
use grdr_os_clock::SystemClock;
use grdr_os_service::unix_control::{
    install_signal_handlers, send_systemd_notify, shutdown_requested, take_reload_requested,
};
use grdr_os_service::win_scm::{ScmState, report_scm_state};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;
use thiserror::Error;

use crate::brand::{BrandIdentity, brand_identity, default_data_dir};
use crate::child_loop::{
    build_engine_args, build_updater_args, build_uplink_args, kill_slot, supervise_children,
};
use crate::engine_snapshot::initialize_engine_child;
use crate::ipc_server::{join_listeners, start_listeners};
use crate::runtime_loops::{
    ProxyProcessSlot, ProxyRestartSpec, SchedulerCadence, discover_trusted_sibling,
};
use crate::self_test::{run_ephemeral_self_test, run_readonly_self_test};
use crate::sensor_loop::{PlatformSensor, poll_and_dispatch_sensors};
use crate::state::{DaemonState, FleetEnrollment, now_wall};
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild};
use crate::uplink_config::{provision_uplink_child_auth, resolve_effective_uplink_settings};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum DaemonError {
    #[error("GRDR-DAEM-0001: daemon initialization failed: {0}")]
    InitFailed(String),
    #[error("GRDR-DAEM-0002: daemon supervision loop error: {0}")]
    RuntimeFailed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliProfile {
    Protected,
    User,
}

#[derive(Debug, Parser)]
#[command(
    name = "grdr-daemon",
    about = "Guardrails ADR privileged endpoint daemon"
)]
// grdr:allow-s4 independent CLI boolean flags parsed by clap
struct Args {
    #[arg(long, value_enum, default_value = "user")]
    profile: CliProfile,
    #[arg(long)]
    data_dir: Option<PathBuf>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    decide_endpoint: Option<String>,
    #[arg(long)]
    local_endpoint: Option<String>,
    #[arg(long)]
    sensor_ingest_endpoint: Option<String>,
    #[arg(long)]
    engine_bin: Option<PathBuf>,
    #[arg(long)]
    uplink_bin: Option<PathBuf>,
    #[arg(long)]
    updater_bin: Option<PathBuf>,
    #[arg(long)]
    proxy_bin: Option<PathBuf>,
    #[arg(long)]
    infer_bin: Option<PathBuf>,
    #[arg(long)]
    server: Option<String>,
    /// Connect to the Windows Service Control Manager.
    #[cfg(windows)]
    #[arg(long, conflicts_with = "self_test")]
    service: bool,
    #[arg(long)]
    isolated: bool,
    #[arg(long)]
    deployment_id: Option<String>,
    #[arg(long)]
    pinned_key: Vec<String>,
    /// Register a public Windows Hello credential from an elevated terminal.
    #[arg(long, value_name = "FILE", conflicts_with = "self_test")]
    enrol_approver: Option<PathBuf>,
    /// Device ID shown by the daemon whose Windows Hello key is being registered.
    #[arg(long, requires = "enrol_approver")]
    approval_device_id: Option<String>,
    #[arg(long = "spki-pin")]
    spki_pin: Vec<String>,
    #[arg(long)]
    self_test: bool,
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
    let args = Args::parse();

    let res = if let Some(path) = &args.enrol_approver {
        let profile = match args.profile {
            CliProfile::Protected => grdr_model::InstallProfile::Protected,
            CliProfile::User => grdr_model::InstallProfile::User,
        };
        approver_roster::enrol(profile, args.approval_device_id.as_deref(), path)
            .map_err(DaemonError::InitFailed)
    } else if args.self_test {
        run_self_test(&args)
    } else {
        launch_daemon(args)
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run_self_test(args: &Args) -> Result<(), DaemonError> {
    if args.profile == CliProfile::Protected {
        return Err(DaemonError::InitFailed(
            "Protected profile prohibits --self-test".to_string(),
        ));
    }
    if let Some(ref existing_data) = args.data_dir {
        let state_dir = args
            .state_dir
            .clone()
            .unwrap_or_else(|| existing_data.join("state"));
        return run_readonly_self_test(existing_data, &state_dir);
    }
    run_ephemeral_self_test(args.state_dir.as_deref())
}

fn launch_daemon(args: Args) -> Result<(), DaemonError> {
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
    install_signal_handlers().map_err(|e| DaemonError::InitFailed(e.to_string()))?;

    let (install_profile, profile) = match args.profile {
        CliProfile::Protected => (InstallProfile::Protected, Profile::Protected),
        CliProfile::User => (InstallProfile::User, Profile::User),
    };
    if profile == Profile::Protected
        && (args.decide_endpoint.is_some()
            || args.local_endpoint.is_some()
            || args.sensor_ingest_endpoint.is_some()
            || args.engine_bin.is_some()
            || args.uplink_bin.is_some()
            || args.updater_bin.is_some()
            || args.proxy_bin.is_some()
            || args.infer_bin.is_some()
            || args.server.is_some())
    {
        return Err(DaemonError::InitFailed(
            "Protected profile prohibits CLI binary, server, or endpoint overrides".to_string(),
        ));
    }
    let cli_pinned_keys =
        pinned_keys::parse_cli_pinned_keys(&args.pinned_key).map_err(DaemonError::InitFailed)?;

    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(|| default_data_dir(profile, brand));
    let state_dir = args
        .state_dir
        .clone()
        .unwrap_or_else(|| data_dir.join("state"));
    let state = DaemonState::initialize(data_dir.clone(), state_dir.clone(), install_profile)
        .map_err(DaemonError::InitFailed)?;
    report_scm_state(ScmState::StartPending, 0)
        .map_err(|err| DaemonError::InitFailed(err.to_string()))?;
    let uplink_settings = resolve_effective_uplink_settings(
        &data_dir,
        profile,
        args.server.as_deref(),
        args.deployment_id.as_deref(),
        &args.spki_pin,
        &cli_pinned_keys,
    )
    .map_err(DaemonError::InitFailed)?;
    pinned_keys::pin_at_start(
        &state,
        &cli_pinned_keys,
        uplink_settings.server_url.is_some(),
    )
    .map_err(DaemonError::InitFailed)?;
    let uplink_pins =
        uplink_config::paired_pinned_keys(&state, uplink_settings.deployment_id.is_some());
    {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| DaemonError::InitFailed("daemon state lock poisoned".to_string()))?;
        guard.fleet = if uplink_settings.server_url.is_some() {
            FleetEnrollment::Enrolled
        } else {
            FleetEnrollment::Unenrolled
        };
    }
    let is_protected = profile == Profile::Protected;
    let device_id = state.device_id();
    let hostname = state
        .inner
        .lock()
        .map_or_else(|_| brand.short_name.to_owned(), |g| g.hostname.clone());

    let infer_bin = args.infer_bin.clone().or_else(|| {
        is_protected
            .then(|| discover_trusted_sibling("grdr-infer", is_protected))
            .flatten()
    });
    let engine_bin = args.engine_bin.clone().or_else(|| {
        is_protected
            .then(|| discover_trusted_sibling("grdr-engine", is_protected))
            .flatten()
    });
    let uplink_bin = args.uplink_bin.clone().or_else(|| {
        is_protected
            .then(|| discover_trusted_sibling("grdr-uplink", is_protected))
            .flatten()
    });
    let updater_bin = args.updater_bin.clone().or_else(|| {
        is_protected
            .then(|| discover_trusted_sibling("grdr-updater", is_protected))
            .flatten()
    });
    let proxy_bin = args.proxy_bin.clone().or_else(|| {
        is_protected
            .then(|| discover_trusted_sibling("grdr-proxy", is_protected))
            .flatten()
    });

    if let Some(ref engine_path) = engine_bin {
        let spec = RestartSpec {
            role: ChildRole::Engine,
            bin_path: engine_path.clone(),
            extra_args: build_engine_args(&device_id, infer_bin.as_deref(), is_protected),
            work_dir: state_dir.join("engine-work"),
            ladder_path: data_dir.join("engine-ladder.bin"),
            protected_profile: is_protected,
        };
        let mut child = SupervisedChild::spawn(&spec, now_wall())
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
        let partial = child.sandbox_partial_reason.clone();
        initialize_engine_child(&mut child, &state).map_err(DaemonError::InitFailed)?;
        if let Ok(mut guard) = state.inner.lock() {
            guard.sandbox_partial_reason = partial;
        }
        if let Ok(mut slot) = state.engine.lock() {
            slot.spec = Some(spec);
            slot.last_ladder_rung = child.ladder.rung();
            slot.child = Some(child);
        }
    }

    if let Some(ref uplink_path) = uplink_bin {
        let uplink_args = build_uplink_args(
            &state_dir,
            &device_id,
            uplink_settings.server_url.as_deref(),
            args.isolated,
            uplink_settings.deployment_id.as_deref(),
            &uplink_pins,
            &uplink_settings.spki_pins,
        );
        let spec = RestartSpec {
            role: ChildRole::Uplink,
            bin_path: uplink_path.clone(),
            extra_args: uplink_args,
            work_dir: state_dir.clone(),
            ladder_path: data_dir.join("uplink-ladder.bin"),
            protected_profile: is_protected,
        };
        let mut child = SupervisedChild::spawn(&spec, now_wall())
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
        provision_uplink_child_auth(&mut child, uplink_settings.auth_envelope.as_ref())
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
        if let Ok(mut slot) = state.uplink_child.lock() {
            slot.spec = Some(spec);
            slot.last_ladder_rung = child.ladder.rung();
            slot.child = Some(child);
        }
    }

    if let Some(ref updater_path) = updater_bin {
        let spec = RestartSpec {
            role: ChildRole::Updater,
            bin_path: updater_path.clone(),
            extra_args: build_updater_args(&state_dir, &data_dir),
            work_dir: state_dir.clone(),
            ladder_path: data_dir.join("updater-ladder.bin"),
            protected_profile: is_protected,
        };
        let child = SupervisedChild::spawn(&spec, now_wall())
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
        if let Ok(mut slot) = state.updater_child.lock() {
            slot.spec = Some(spec);
            slot.last_ladder_rung = child.ladder.rung();
            slot.child = Some(child);
        }
    }

    let mut proxy_slot = ProxyProcessSlot::empty();
    if let Some(proxy_path) = proxy_bin {
        proxy_slot.spec = Some(ProxyRestartSpec {
            bin_path: proxy_path,
            protected_profile: is_protected,
            decide_endpoint: args.decide_endpoint.clone(),
            local_endpoint: args.local_endpoint.clone(),
            state_dir: state_dir.clone(),
        });
    }

    let stop = Arc::new(AtomicBool::new(false));
    let listeners = start_listeners(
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
    )?;

    proxy_slot.start_or_supervise(now_wall().as_second());

    let mut loop_err = notify_systemd_msg("READY=1\n")
        .and_then(|()| {
            report_scm_state(ScmState::Running, 0)
                .map_err(|err| DaemonError::RuntimeFailed(err.to_string()))
        })
        .err();

    let clock = SystemClock::new();
    let mut sensor = PlatformSensor::initialize(&device_id, &hostname);
    let mut scheduler = SchedulerCadence::new(&device_id);
    let mut hb_seq = 1u64;
    while loop_err.is_none() && !shutdown_requested() && !stop.load(Ordering::SeqCst) {
        if listeners.iter().any(std::thread::JoinHandle::is_finished) {
            stop.store(true, Ordering::SeqCst);
            loop_err = Some(DaemonError::RuntimeFailed(
                "IPC listener thread exited unexpectedly".to_string(),
            ));
            break;
        }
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
        supervise_children(&state, &clock, hb_seq);
        proxy_slot.start_or_supervise(now_wall().as_second());
        poll_and_dispatch_sensors(&state, &mut sensor);
        scheduler.tick(hb_seq, &state, &state_dir);
        if scheduler.handover_requested {
            if let Err(err) = notify_systemd_msg("STOPPING=1\n") {
                tracing::warn!(error = %err, "systemd STOPPING notify failed");
            }
            break;
        }
        hb_seq = hb_seq.saturating_add(1);
        std::thread::sleep(Duration::from_secs(1));
    }

    stop.store(true, Ordering::SeqCst);
    let stopping = report_scm_state(ScmState::StopPending, 0)
        .map_err(|err| DaemonError::RuntimeFailed(err.to_string()));
    proxy_slot.kill_and_wait();
    kill_slot(&state.engine);
    kill_slot(&state.uplink_child);
    kill_slot(&state.updater_child);
    let listener_result = join_listeners(listeners);
    if let Some(err) = loop_err {
        return Err(err);
    }
    listener_result?;
    stopping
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
