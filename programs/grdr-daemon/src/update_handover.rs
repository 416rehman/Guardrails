// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Zero-downtime binary handover preparation, single-use startup marker consumption,
//! and OS listener descriptor inheritance (`D-11`).

use std::path::{Path, PathBuf};
use std::process::Stdio;

use grdr_crypto::Sha256Hasher;
use grdr_model::{InstallProfile, UpdateAuthority};
#[cfg(unix)]
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::messages::UpdaterCommandFrame;
use grdr_wire::peer_auth::Profile;
use grdr_wire::update_ipc::UpdateStatusSnapshot;
use serde_json::json;

use crate::DaemonError;
use crate::child_loop::minimal_child_env;
use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
#[cfg(unix)]
use crate::ipc_server::PreservedUnixListeners;
use crate::state::{DaemonState, now_wall};
use crate::supervisor::SupervisedChild;

pub(crate) const HANDOVER_WINDOW_MS: u64 = 1_800;

struct HasherSink<'a>(&'a mut Sha256Hasher);

impl std::io::Write for HasherSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HandoverPlan {
    pub(crate) target_slot: String,
    pub(crate) target_binary_path: PathBuf,
    pub(crate) expected_sha256: String,
    pub(crate) window_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HandoverChildParams {
    pub(crate) profile: Profile,
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) decide_endpoint: Option<String>,
    pub(crate) local_endpoint: Option<String>,
    pub(crate) sensor_ingest_endpoint: Option<String>,
    pub(crate) engine_bin: Option<PathBuf>,
    pub(crate) uplink_bin: Option<PathBuf>,
    pub(crate) updater_bin: Option<PathBuf>,
    pub(crate) proxy_bin: Option<PathBuf>,
    pub(crate) infer_bin: Option<PathBuf>,
    pub(crate) server: Option<String>,
    pub(crate) isolated: bool,
    pub(crate) deployment_id: Option<String>,
    pub(crate) pinned_key: Vec<String>,
    pub(crate) spki_pin: Vec<String>,
}

/// Validates and consumes an active single-use handover marker when `--handover` is passed.
pub(crate) fn consume_handover_if_requested(
    is_handover: bool,
    updater_bin: Option<&Path>,
    state_dir: &Path,
    install_profile: InstallProfile,
) -> Result<bool, DaemonError> {
    if !is_handover {
        return Ok(false);
    }
    let bin_path = updater_bin.ok_or_else(|| {
        DaemonError::InitFailed(
            "--handover requires grdr-updater to validate and consume the handover marker"
                .to_owned(),
        )
    })?;
    let protected = install_profile == InstallProfile::Protected;
    let verified = verify_binary_ancestors_and_file(bin_path, protected)
        .map_err(|e| DaemonError::InitFailed(format!("handover updater trust failed: {e}")))?;
    let mut cmd = verified
        .command()
        .map_err(|e| DaemonError::InitFailed(format!("handover command failed: {e}")))?;
    cmd.env_clear();
    for (k, v) in minimal_child_env() {
        cmd.env(k, v);
    }
    let updater_root = state_dir.join("updater-slots");
    cmd.args([
        "consume-handover",
        "--state-root",
        &updater_root.display().to_string(),
        "--install-profile",
        install_profile.as_str(),
        "--handover-dir",
        &state_dir.display().to_string(),
    ]);
    let out = cmd.output().map_err(|e| {
        DaemonError::InitFailed(format!("execute grdr-updater consume-handover: {e}"))
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(DaemonError::InitFailed(format!(
            "handover marker rejected: {}",
            stderr.trim()
        )));
    }
    Ok(true)
}

/// Runs `--prepare-handover`: asks supervised `grdr-updater` to seal the active slot's marker.
pub(crate) fn run_cli_prepare_handover(
    updater_bin: Option<&Path>,
    state_dir: &Path,
    data_dir: &Path,
    deployment_id: Option<&str>,
    install_profile: InstallProfile,
) -> Result<(), DaemonError> {
    let bin_path = updater_bin.ok_or_else(|| {
        DaemonError::InitFailed("--prepare-handover requires grdr-updater".to_owned())
    })?;
    let is_protected = install_profile == InstallProfile::Protected;
    let authority =
        crate::runtime_loops::resolve_effective_update_authority(is_protected, data_dir, state_dir);
    let spec = crate::child_args::build_updater_spec(
        bin_path,
        crate::child_args::UpdaterSpecConfig {
            state_dir,
            data_dir,
            deployment_id,
            is_protected,
            authority,
        },
    )?;
    let mut child = SupervisedChild::spawn(&spec, now_wall())
        .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    let query = child
        .link()
        .send_updater_command(UpdaterCommandFrame {
            command_id: "cli-prepare-ho-query".to_owned(),
            action: "query_slots".to_owned(),
            security_floor: 0,
            payload: Vec::new(),
        })
        .map_err(|e| {
            child.kill_and_wait();
            DaemonError::InitFailed(e.to_string())
        })?;
    let snap = decode_updater_snapshot_from_frame(&query).map_err(|e| {
        child.kill_and_wait();
        DaemonError::InitFailed(e)
    })?;
    let plan = handover_plan_from_snapshot(&snap).ok_or_else(|| {
        child.kill_and_wait();
        DaemonError::InitFailed(format!(
            "cannot prepare handover for authority `{}` (missing active slot binary)",
            snap.authority.as_str()
        ))
    })?;
    let payload = prepare_handover_payload(&plan)?;
    let reply = child
        .link()
        .send_updater_command(UpdaterCommandFrame {
            command_id: "cli-prepare-ho".to_owned(),
            action: "prepare_handover".to_owned(),
            security_floor: 0,
            payload,
        })
        .map_err(|e| {
            child.kill_and_wait();
            DaemonError::InitFailed(e.to_string())
        })?;
    child.kill_and_wait();
    match reply.payload {
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) if ev.ok => {
            tracing::info!(
                slot = %plan.target_slot,
                version = %snap.installed_version,
                "prepared active slot handover marker"
            );
            Ok(())
        }
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) => Err(DaemonError::InitFailed(
            format!("{}: {}", ev.error_code, ev.detail),
        )),
        _ => Err(DaemonError::InitFailed(
            "unexpected reply while preparing handover".to_owned(),
        )),
    }
}

pub(crate) fn decode_updater_snapshot_from_frame(
    frame: &grdr_wire::frame::WireFrame,
) -> Result<UpdateStatusSnapshot, String> {
    let Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) = &frame.payload else {
        return Err("expected UpdaterEvent frame".to_owned());
    };
    if !ev.ok {
        return Err(format!("{}: {}", ev.error_code, ev.detail));
    }
    serde_json::from_str::<UpdateStatusSnapshot>(&ev.detail)
        .map_err(|e| format!("decode UpdateStatusSnapshot: {e}"))
}

pub(crate) fn handover_plan_from_snapshot(snap: &UpdateStatusSnapshot) -> Option<HandoverPlan> {
    if snap.authority == UpdateAuthority::Image {
        return None;
    }
    let slot = snap.active_slot.as_deref()?.to_owned();
    let bin = snap.active_binary_path.as_deref()?;
    let sha = snap.active_sha256.as_deref()?;
    if bin.trim().is_empty() || sha.trim().is_empty() {
        return None;
    }
    Some(HandoverPlan {
        target_slot: slot,
        target_binary_path: PathBuf::from(bin),
        expected_sha256: sha.to_owned(),
        window_ms: HANDOVER_WINDOW_MS,
    })
}

pub(crate) fn prepare_handover_payload(plan: &HandoverPlan) -> Result<Vec<u8>, DaemonError> {
    serde_json::to_vec(&json!({
        "slot": plan.target_slot,
        "binary_path": plan.target_binary_path,
        "expected_sha256": plan.expected_sha256,
        "window_ms": plan.window_ms,
    }))
    .map_err(|e| DaemonError::InitFailed(format!("encode prepare_handover payload: {e}")))
}

/// Checks if the running daemon executable differs from `snap.active_binary_path` inside `updater-slots`.
pub(crate) fn active_slot_needs_binary_swap(snap: &UpdateStatusSnapshot) -> bool {
    let Some(plan) = handover_plan_from_snapshot(snap) else {
        return false;
    };
    let Ok(target_canon) = std::fs::canonicalize(&plan.target_binary_path) else {
        return false;
    };
    let Ok(current_exe) = std::env::current_exe() else {
        return false;
    };
    let current_canon = std::fs::canonicalize(&current_exe).unwrap_or(current_exe);
    if target_canon == current_canon {
        return false;
    }
    if let Ok(current_sha) = file_sha256_bounded(&current_canon)
        && current_sha == plan.expected_sha256
    {
        return false;
    }
    true
}

pub(crate) fn store_pending_handover_if_needed(
    state: &DaemonState,
    snap: &UpdateStatusSnapshot,
) -> Result<Option<HandoverPlan>, String> {
    if !active_slot_needs_binary_swap(snap) {
        return Ok(None);
    }
    let Some(plan) = handover_plan_from_snapshot(snap) else {
        return Ok(None);
    };
    let payload = prepare_handover_payload(&plan).map_err(|e| e.to_string())?;
    let Some(link) = crate::child_loop::live_link(&state.updater_child) else {
        return Err("updater worker unavailable for handover preparation".to_owned());
    };
    let reply = link
        .send_updater_command(UpdaterCommandFrame {
            command_id: "sched-prepare-ho".to_owned(),
            action: "prepare_handover".to_owned(),
            security_floor: 0,
            payload,
        })
        .map_err(|e| e.to_string())?;
    match reply.payload {
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) if ev.ok && ev.handover_active => {
            if let Ok(mut slot) = state.pending_handover.lock() {
                *slot = Some(plan.clone());
            }
            Ok(Some(plan))
        }
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) => {
            Err(format!("{}: {}", ev.error_code, ev.detail))
        }
        _ => Err("unexpected prepare_handover reply".to_owned()),
    }
}

/// Constructs arguments for the replacement `grdr-daemon --handover` invocation.
#[must_use]
pub(crate) fn build_handover_child_args(params: &HandoverChildParams) -> Vec<String> {
    let mut out = vec![
        "--profile".to_owned(),
        match params.profile {
            Profile::Protected => "protected".to_owned(),
            Profile::User | Profile::Inherited => "user".to_owned(),
        },
    ];
    if let Some(ref d) = params.data_dir {
        out.push("--data-dir".to_owned());
        out.push(d.display().to_string());
    }
    if let Some(ref s) = params.state_dir {
        out.push("--state-dir".to_owned());
        out.push(s.display().to_string());
    }
    if params.isolated {
        out.push("--isolated".to_owned());
    }
    for k in &params.pinned_key {
        out.push("--pinned-key".to_owned());
        out.push(k.clone());
    }
    for pin in &params.spki_pin {
        out.push("--spki-pin".to_owned());
        out.push(pin.clone());
    }
    if params.profile != Profile::Protected {
        let opt_pairs = [
            ("--decide-endpoint", params.decide_endpoint.as_deref()),
            ("--local-endpoint", params.local_endpoint.as_deref()),
            (
                "--sensor-ingest-endpoint",
                params.sensor_ingest_endpoint.as_deref(),
            ),
            ("--server", params.server.as_deref()),
            ("--deployment-id", params.deployment_id.as_deref()),
        ];
        for (flag, val) in opt_pairs {
            if let Some(v) = val {
                out.push(flag.to_owned());
                out.push(v.to_owned());
            }
        }
        let path_pairs = [
            ("--engine-bin", params.engine_bin.as_deref()),
            ("--uplink-bin", params.uplink_bin.as_deref()),
            ("--updater-bin", params.updater_bin.as_deref()),
            ("--proxy-bin", params.proxy_bin.as_deref()),
            ("--infer-bin", params.infer_bin.as_deref()),
        ];
        for (flag, val) in path_pairs {
            if let Some(p) = val {
                out.push(flag.to_owned());
                out.push(p.display().to_string());
            }
        }
    }
    out.push("--handover".to_owned());
    out
}

#[cfg(unix)]
const fn systemd_name_for_service(service: EndpointServiceKind) -> &'static str {
    match service {
        EndpointServiceKind::Decide => "decide",
        EndpointServiceKind::Local => "local",
        EndpointServiceKind::SensorIngest => "sensor_ingest",
        _ => "unknown",
    }
}

/// Replaces or spawns the verified slot binary across the prepared handover window.
#[cfg(unix)]
pub(crate) fn execute_handover_swap(
    plan: &HandoverPlan,
    params: &HandoverChildParams,
    preserved_listeners: PreservedUnixListeners,
) -> Result<(), DaemonError> {
    use std::os::unix::process::CommandExt as _;

    let protected = params.profile == Profile::Protected;
    let verified = verify_binary_ancestors_and_file(&plan.target_binary_path, protected)
        .map_err(|e| DaemonError::RuntimeFailed(format!("handover binary trust check: {e}")))?;
    let actual_sha = file_sha256_bounded(&plan.target_binary_path)?;
    if actual_sha != plan.expected_sha256 {
        return Err(DaemonError::RuntimeFailed(format!(
            "handover target digest drifted before exec (expected {}, got {actual_sha})",
            plan.expected_sha256
        )));
    }
    let named: Vec<(String, std::os::unix::net::UnixListener)> = preserved_listeners
        .into_iter()
        .map(|(svc, listener)| (systemd_name_for_service(svc).to_owned(), listener))
        .collect();
    let (kept_fds, fdnames) = grdr_peer_os::prepare_listeners_for_exec(named)
        .map_err(|e| DaemonError::RuntimeFailed(format!("prepare handover sockets: {e}")))?;

    let mut cmd = verified
        .command()
        .map_err(|e| DaemonError::RuntimeFailed(format!("prepare handover command: {e}")))?;
    cmd.env_clear();
    for (k, v) in minimal_child_env() {
        cmd.env(k, v);
    }
    if !kept_fds.is_empty() {
        cmd.env("LISTEN_PID", std::process::id().to_string());
        cmd.env("LISTEN_FDS", kept_fds.len().to_string());
        cmd.env("LISTEN_FDNAMES", fdnames);
    }
    cmd.args(build_handover_child_args(params));
    cmd.stdin(Stdio::null());
    let exec_err = cmd.exec();
    drop(kept_fds);
    Err(DaemonError::RuntimeFailed(format!(
        "handover exec `{}` failed: {exec_err}",
        plan.target_binary_path.display()
    )))
}

#[cfg(windows)]
pub(crate) fn execute_handover_swap(
    plan: &HandoverPlan,
    params: &HandoverChildParams,
) -> Result<(), DaemonError> {
    let protected = params.profile == Profile::Protected;
    let verified = verify_binary_ancestors_and_file(&plan.target_binary_path, protected)
        .map_err(|e| DaemonError::RuntimeFailed(format!("handover binary trust check: {e}")))?;
    let actual_sha = file_sha256_bounded(&plan.target_binary_path)?;
    if actual_sha != plan.expected_sha256 {
        return Err(DaemonError::RuntimeFailed(format!(
            "handover target digest drifted before spawn (expected {}, got {actual_sha})",
            plan.expected_sha256
        )));
    }
    let mut cmd = verified
        .command()
        .map_err(|e| DaemonError::RuntimeFailed(format!("prepare handover command: {e}")))?;
    cmd.env_clear();
    for (k, v) in minimal_child_env() {
        cmd.env(k, v);
    }
    cmd.args(build_handover_child_args(params));
    cmd.stdin(Stdio::null());
    let _child = verified
        .spawn(&mut cmd)
        .map_err(|e| DaemonError::RuntimeFailed(format!("handover spawn failed: {e}")))?;
    Ok(())
}

fn file_sha256_bounded(path: &Path) -> Result<String, DaemonError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| DaemonError::RuntimeFailed(format!("stat `{}`: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(DaemonError::RuntimeFailed(format!(
            "refusing non-regular or symlinked `{}`",
            path.display()
        )));
    }
    let mut f = std::fs::File::open(path)
        .map_err(|e| DaemonError::RuntimeFailed(format!("open `{}`: {e}", path.display())))?;
    let mut hasher = Sha256Hasher::new();
    let mut sink = HasherSink(&mut hasher);
    std::io::copy(&mut f, &mut sink)
        .map_err(|e| DaemonError::RuntimeFailed(format!("read `{}`: {e}", path.display())))?;
    Ok(hasher.finalize_hex())
}

#[cfg(test)]
#[path = "update_handover_tests.rs"]
mod tests;
