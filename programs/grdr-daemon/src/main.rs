// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Privileged Guardrails ADR daemon (`grdr-daemon`): OS peer-authenticated IPC listeners,
//! inherited child supervision (`grdr-engine`/`grdr-uplink`/`grdr-updater`/`grdr-proxy`),
//! live OS sensor telemetry, snapshot sync, and signed binary floor cache (`docs/design/11`).

mod admin_accounts;
mod approval_mutations;
mod approval_ops;
mod approval_streaks;
mod approvals;
mod approver_roster;
mod brand;
mod catalogue_guard;
mod child_loop;
mod data_dir_lock;
mod decision;
mod decision_outcome;
mod dir_guard;
mod engine_bundle;
mod engine_findings;
mod engine_snapshot;
mod enrolment_record;
mod fleet_trust;
mod floor_compiler;
mod grant_ops;
mod grant_signer;
mod intel_packs;
mod ipc_server;
mod ladder_codec;
mod local_dispatch;
#[cfg(target_os = "linux")]
mod node_fronts;
#[cfg(target_os = "linux")]
mod node_sensor;
#[cfg(target_os = "linux")]
mod node_sensor_sync;
#[cfg(target_os = "linux")]
mod node_settings;
mod p8_scrub;
mod peer_lineage;
mod peer_transport;
mod pinned_keys;
mod queued_proofs;
mod receipt_audit;
#[cfg(test)]
mod receipt_ownership_tests;
mod rule_ops;
mod runtime_loops;
mod self_test;
mod sensor_health;
mod sensor_ingest;
mod sensor_loop;
mod server_pins;
mod session_owners;
mod snapshot_custody;
mod state;
mod state_health;
mod state_reset;
mod state_reset_ledger;
mod status_projection;
mod supervisor;
mod types;
#[cfg(unix)]
mod unix_endpoint;
mod uplink;
mod uplink_launch;
mod uplink_transport;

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
use grdr_wire::data_dirs::{DataDirs, data_dirs};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;
use thiserror::Error;

use crate::brand::{BrandIdentity, brand_identity};
use crate::child_loop::{
    build_engine_args, build_updater_spec, kill_slot, reconcile_updater_child, retire_slot,
    supervise_children,
};
use crate::engine_snapshot::initialize_engine_child;
use crate::enrolment_record::UplinkOverrides;
use crate::ipc_server::{join_listeners, start_listeners};
use crate::runtime_loops::{
    ProxyProcessSlot, ProxyRestartSpec, SchedulerCadence, discover_trusted_sibling,
};
use crate::self_test::{run_ephemeral_self_test, run_readonly_self_test};
use crate::sensor_loop::{PlatformSensor, poll_and_dispatch_sensors};
use crate::state::{DaemonState, now_wall};
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild};
use crate::uplink_launch::UplinkLauncher;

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
    /// Ask the daemon to move its saved state aside and seal an empty one at its next start; run
    /// with the service stopped.
    #[arg(long, conflicts_with_all = ["self_test", "enrol_approver"])]
    reset_state: bool,
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
    let args = Args::parse();

    let res = if let Some(path) = &args.enrol_approver {
        let (profile, _) = profiles(args.profile);
        approver_roster::enrol(profile, args.approval_device_id.as_deref(), path)
            .map_err(DaemonError::InitFailed)
    } else if args.self_test {
        run_self_test(&args)
    } else if args.reset_state {
        run_state_reset(&args)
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
    grdr_crypto::startup_crypto_self_test_from_env()
        .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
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

fn run_state_reset(args: &Args) -> Result<(), DaemonError> {
    let (install_profile, profile) = profiles(args.profile);
    let (data_dir, _) = resolve_dirs(args, profile)?;
    let key_scope = crate::dir_guard::key_scope_for_profile(install_profile);
    let backup_dir =
        state_reset::request_state_reset(&data_dir, key_scope).map_err(DaemonError::InitFailed)?;
    println!(
        "Start the daemon service to reset its state. It moves the previous files into {} and starts healthy.",
        backup_dir.display()
    );
    Ok(())
}

const fn profiles(profile: CliProfile) -> (InstallProfile, Profile) {
    match profile {
        CliProfile::Protected => (InstallProfile::Protected, Profile::Protected),
        CliProfile::User => (InstallProfile::User, Profile::User),
    }
}

fn resolve_dirs(args: &Args, profile: Profile) -> Result<(PathBuf, PathBuf), DaemonError> {
    let defaults = data_dirs(profile).ok_or_else(|| {
        DaemonError::InitFailed("brand manifest names no data directory".to_string())
    })?;
    let (data_dir, default_state_dir) = match args.data_dir.clone() {
        Some(dir) => {
            let under = DataDirs::under(dir);
            (under.data_dir, under.state_dir)
        }
        None => (defaults.data_dir, defaults.state_dir),
    };
    let state_dir = args.state_dir.clone().unwrap_or(default_state_dir);
    Ok((data_dir, state_dir))
}

fn has_protected_override(args: &Args) -> bool {
    args.decide_endpoint.is_some()
        || args.local_endpoint.is_some()
        || args.sensor_ingest_endpoint.is_some()
        || args.engine_bin.is_some()
        || args.uplink_bin.is_some()
        || args.updater_bin.is_some()
        || args.proxy_bin.is_some()
        || args.infer_bin.is_some()
        || args.server.is_some()
        || args.deployment_id.is_some()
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
    grdr_crypto::startup_crypto_self_test_from_env()
        .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    install_signal_handlers().map_err(|e| DaemonError::InitFailed(e.to_string()))?;

    let (install_profile, profile) = profiles(args.profile);
    if profile == Profile::Protected && has_protected_override(args) {
        return Err(DaemonError::InitFailed(
            "Protected profile prohibits CLI binary, server, or endpoint overrides".to_string(),
        ));
    }
    let cli_pinned_keys =
        pinned_keys::parse_cli_pinned_keys(&args.pinned_key).map_err(DaemonError::InitFailed)?;

    let (data_dir, state_dir) = resolve_dirs(args, profile)?;
    let key_scope = crate::dir_guard::key_scope_for_profile(install_profile);
    crate::dir_guard::ensure_dir_secure(
        &data_dir,
        false,
        crate::dir_guard::DirTrust::for_profile(install_profile),
    )
    .map_err(DaemonError::InitFailed)?;
    let _data_dir_lock = data_dir_lock::lock_data_dir(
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
    let uplink_bin = args.uplink_bin.clone().or_else(|| {
        is_protected
            .then(|| discover_trusted_sibling("grdr-uplink", is_protected))
            .flatten()
    });
    let mut uplink = UplinkLauncher::new(
        uplink_bin,
        profile,
        args.isolated,
        UplinkOverrides {
            server: args.server.clone(),
            deployment_id: args.deployment_id.clone(),
            spki_pins: args.spki_pin.clone(),
        },
    )
    .map_err(DaemonError::InitFailed)?;
    uplink
        .start(&state, &cli_pinned_keys)
        .map_err(DaemonError::InitFailed)?;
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
            uplink_origin: None,
            bin_path: engine_path.clone(),
            extra_args: build_engine_args(&device_id, infer_bin.as_deref(), is_protected),
            work_dir: state_dir.join("engine-work"),
            ladder_path: data_dir.join("engine-ladder.bin"),
            protected_profile: is_protected,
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

    if let Some(ref updater_path) = updater_bin {
        let updater_dep_id = uplink
            .effective_deployment_id()
            .map_err(DaemonError::InitFailed)?
            .map(ToOwned::to_owned);
        let spec = build_updater_spec(
            updater_path,
            &state_dir,
            &data_dir,
            updater_dep_id.as_deref(),
            is_protected,
        )?;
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
    let mut sensor = PlatformSensor::initialize(&device_id, &hostname, &state);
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
        uplink.follow_record(&state);
        match uplink.effective_deployment_id() {
            Ok(dep_id) => {
                reconcile_updater_child(
                    &state,
                    &state_dir,
                    &data_dir,
                    updater_bin.as_deref(),
                    is_protected,
                    dep_id,
                    now_wall(),
                );
            }
            Err(err) => {
                tracing::warn!(error = %err, "invalid deployment_id; retiring updater");
                retire_slot(&state.updater_child);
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

#[cfg(test)]
mod chart_tests {
    use super::*;

    const NODE_SENSOR_DAEMONSET: &str =
        include_str!("../../../deploy/helm/grdr-node-sensor/templates/daemonset.yaml");

    const RELEASE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /// One arg line of the chart as it renders with a kernel object configured: a `printf`
    /// template gets the release key for its `%s`, any other line is its literal text.
    fn rendered(line: &str) -> String {
        let arg = line.trim_start_matches("- ").trim();
        match arg
            .strip_prefix("{{ printf \"")
            .and_then(|template| template.split_once('"'))
        {
            Some((format, _)) => format.replace("%s", RELEASE_KEY),
            None => arg.trim_matches('"').to_string(),
        }
    }

    /// The `args:` entries of the node sensor container as the chart renders them with a kernel
    /// object set and the given `server.pinnedKeys` list. The `if` and `end` lines are dropped,
    /// while the `range .Values.server.pinnedKeys` block expands once per supplied pin.
    fn chart_args_with_server_pins(server_pins: &[&str]) -> Vec<String> {
        let mut args = Vec::new();
        let mut in_server_pins = false;
        let mut range_body: Vec<&str> = Vec::new();
        for line in NODE_SENSOR_DAEMONSET
            .lines()
            .skip_while(|line| line.trim() != "args:")
            .skip(1)
            .map(str::trim)
            .take_while(|line| line.starts_with("- ") || line.starts_with("{{-"))
        {
            if line.starts_with("{{- range .Values.server.pinnedKeys") {
                in_server_pins = true;
                range_body.clear();
                continue;
            }
            if in_server_pins {
                if line == "{{- end }}" {
                    in_server_pins = false;
                    for pin in server_pins {
                        for body_line in &range_body {
                            let arg = body_line.trim_start_matches("- ").trim();
                            if arg == "{{ . | quote }}" {
                                args.push((*pin).to_string());
                            } else {
                                args.push(rendered(body_line));
                            }
                        }
                    }
                } else if line.starts_with("- ") {
                    range_body.push(line);
                }
                continue;
            }
            if line.starts_with("- ") {
                args.push(rendered(line));
            }
        }
        args
    }

    fn chart_args() -> Vec<String> {
        chart_args_with_server_pins(&[])
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_chart_pins_the_kernel_object_key_for_that_purpose_alone() {
        let mut argv = vec!["grdr-daemon".to_string()];
        argv.extend(chart_args());
        let parsed = Args::try_parse_from(&argv).expect("the chart args parse");
        let keys = pinned_keys::parse_cli_pinned_keys(&parsed.pinned_key)
            .expect("the chart's --pinned-key parses");
        assert_eq!(keys.len(), 1, "{argv:?}");
        assert_eq!(keys[0].key_id, node_settings::KERNEL_OBJECT_KEY_ID);
        assert_eq!(keys[0].public_key_b64, RELEASE_KEY);
        assert_eq!(keys[0].purposes, [grdr_model::KeyPurpose::KernelObject]);

        let server_pin = "checkin-reply:fleet-key=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        let mut with_server = vec!["grdr-daemon".to_string()];
        with_server.extend(chart_args_with_server_pins(&[server_pin]));
        let parsed_with_server =
            Args::try_parse_from(&with_server).expect("chart args with server pins parse");
        let all_keys = pinned_keys::parse_cli_pinned_keys(&parsed_with_server.pinned_key)
            .expect("server and kernel-object --pinned-key values parse");
        assert_eq!(all_keys.len(), 2, "{with_server:?}");
        assert_eq!(all_keys[0].key_id, "fleet-key");
        assert_eq!(all_keys[0].purposes, [grdr_model::KeyPurpose::CheckinReply]);
        assert_eq!(all_keys[1].key_id, node_settings::KERNEL_OBJECT_KEY_ID);
    }

    #[test]
    fn the_node_sensor_chart_args_start_the_daemon_in_the_protected_profile() {
        let mut argv = vec!["grdr-daemon".to_string()];
        argv.extend(chart_args());
        let parsed = Args::try_parse_from(&argv).expect("the chart args parse");
        assert_eq!(parsed.profile, CliProfile::Protected);
        assert!(
            !has_protected_override(&parsed),
            "the protected profile refuses overrides, so the chart must not pass any: {argv:?}"
        );
    }

    #[test]
    fn the_chart_mounts_the_state_directory_the_protected_profile_uses() {
        assert!(NODE_SENSOR_DAEMONSET.contains("mountPath: /var/lib/grdr"));
    }
}
