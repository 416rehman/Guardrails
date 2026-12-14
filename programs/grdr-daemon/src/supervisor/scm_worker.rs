// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected Windows SCM worker launch, single-instance private named-pipe authentication,
//! `GetNamedPipeClientProcessId` binding, and clean SCM shutdown.

use std::io;
use std::path::Path;
use std::process::ExitStatus;

use jiff::Timestamp;

use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
use crate::supervisor::child_link::LinkBudget;
use crate::supervisor::{ChildRole, MemoryRungs, RestartSpec, SupervisedChild, SupervisorError};

#[cfg(windows)]
use grdr_ipc_os::proto_io::ProtoIpcStream;
#[cfg(windows)]
use grdr_ipc_os::windows_pipe_server::{WindowsNamedPipeAcceptor, WindowsServerPipeStream};
#[cfg(windows)]
use grdr_os_service::pipe_dacl::build_declared_private_worker_pipe_dacl;
#[cfg(windows)]
use grdr_os_service::rss::handle_rss_bytes;
#[cfg(windows)]
use grdr_os_service::win_scm::{
    demand_start_service_with_args, query_service_process, stop_service,
};
#[cfg(windows)]
use grdr_peer_os::win_job::KillOnCloseJob;
#[cfg(windows)]
use grdr_peer_os::win_peer::{
    current_filetime_100ns, ensure_service_readable_private_file,
    ensure_service_writable_private_dir, read_windows_pipe_client_pre,
    verify_windows_pipe_client_post_read,
};
#[cfg(windows)]
use grdr_peer_os::win_worker_containment::{
    open_worker_process_for_job, process_handle_has_exited, worker_server_identity_policy,
};
#[cfg(windows)]
use grdr_wire::frame::embedded_max_frame_bytes;
#[cfg(windows)]
use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
#[cfg(windows)]
use grdr_wire::peer_auth::{
    AuthenticatedChannel, Evidence, OsPeerClaims, Profile, Refusal, ServerIdentityPolicy,
    accept_deferred_windows,
};
#[cfg(windows)]
use grdr_wire::windows_identity::DeclaredWindowsIdentities;
use grdr_wire::windows_identity::WindowsServiceRole;

#[cfg(test)]
#[path = "scm_worker_tests.rs"]
mod tests;

#[cfg(windows)]
const SERVICE_STOPPED_RAW: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerLivenessProbe {
    ScmService,
    #[cfg(all(test, windows))]
    ProcessHandleOnly,
}

/// Live Windows SCM-backed worker service handle tracked by `grdr-daemon`.
pub(crate) struct ScmWorkerProcess {
    service_name: String,
    pid: u32,
    stop_timeout_ms: u64,
    liveness: WorkerLivenessProbe,
    #[cfg(windows)]
    process_handle: Option<std::os::windows::io::OwnedHandle>,
    #[cfg(windows)]
    job: Option<KillOnCloseJob>,
}

#[cfg(windows)]
struct StopServiceOnErr {
    service_name: String,
    timeout_ms: u64,
    armed: bool,
}

#[cfg(windows)]
impl Drop for StopServiceOnErr {
    fn drop(&mut self) {
        if self.armed {
            let _ = stop_service(&self.service_name, self.timeout_ms);
        }
    }
}

impl Drop for ScmWorkerProcess {
    fn drop(&mut self) {
        self.stop_and_wait();
    }
}

impl ScmWorkerProcess {
    #[cfg(all(test, windows))]
    pub(crate) fn new_for_test(
        service_name: &str,
        pid: u32,
        stop_timeout_ms: u64,
        process_handle: Option<std::os::windows::io::OwnedHandle>,
    ) -> Self {
        Self {
            service_name: service_name.to_owned(),
            pid,
            stop_timeout_ms,
            liveness: WorkerLivenessProbe::ProcessHandleOnly,
            process_handle,
            job: None,
        }
    }

    #[must_use]
    pub(crate) const fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            use std::os::windows::process::ExitStatusExt as _;

            if let Some(ref handle) = self.process_handle
                && let Some(code) = process_handle_has_exited(handle.as_handle())
            {
                return Ok(Some(ExitStatus::from_raw(code.cast_unsigned())));
            }
            if self.liveness == WorkerLivenessProbe::ScmService
                && let Ok(probe) = query_service_process(&self.service_name)
            {
                match probe {
                    None => return Ok(Some(ExitStatus::from_raw(1))),
                    Some(info) if info.state_code == SERVICE_STOPPED_RAW => {
                        return Ok(Some(ExitStatus::from_raw(0)));
                    }
                    Some(info) if info.pid != Some(self.pid) => {
                        return Ok(Some(ExitStatus::from_raw(1)));
                    }
                    Some(_) => {}
                }
            }
            Ok(None)
        }
        #[cfg(not(windows))]
        {
            Ok(None)
        }
    }

    #[must_use]
    pub(crate) fn rss_bytes(&self) -> Option<u64> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            self.process_handle
                .as_ref()
                .and_then(|handle| handle_rss_bytes(handle.as_handle()))
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    pub(crate) fn stop_and_wait(&mut self) {
        #[cfg(windows)]
        {
            if self.liveness == WorkerLivenessProbe::ScmService
                && let Err(err) = stop_service(&self.service_name, self.stop_timeout_ms)
                && let Some(ref job) = self.job
            {
                tracing::warn!(
                    service = %self.service_name,
                    %err,
                    "SCM stop failed; terminating worker job"
                );
                let _ = job.terminate(1);
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (&self.service_name, self.pid, self.stop_timeout_ms);
        }
    }
}

/// Returns `true` when `role` is managed through Windows SCM on a Protected install.
/// `ChildRole::Updater` remains an on-demand daemon child.
#[must_use]
pub(crate) const fn use_windows_protected_scm(role: ChildRole, protected_profile: bool) -> bool {
    cfg!(windows) && protected_profile && matches!(role, ChildRole::Engine | ChildRole::Uplink)
}

/// Pre-creates `state_dir\uplink-staging` with `NT SERVICE\grdr-uplink` full access while keeping
/// `StateDir` read-only to the uplink service.
pub(crate) fn prepare_uplink_staging_dir(state_dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let ids = DeclaredWindowsIdentities::embedded()?;
        let uplink_sid = ids
            .service(WindowsServiceRole::Uplink)
            .map(|svc| svc.service_sid.as_str())
            .ok_or_else(|| "missing declared Windows uplink service identity".to_owned())?;
        ensure_service_writable_private_dir(&state_dir.join("uplink-staging"), uplink_sid)
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = state_dir;
        Ok(())
    }
}

/// Grants `NT SERVICE\grdr-uplink` read access to staged fleet CA PEM files inside `StateDir`.
pub(crate) fn grant_uplink_tls_anchors_read(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let ids = DeclaredWindowsIdentities::embedded()?;
        let uplink_sid = ids
            .service(WindowsServiceRole::Uplink)
            .map(|svc| svc.service_sid.as_str())
            .ok_or_else(|| "missing declared Windows uplink service identity".to_owned())?;
        ensure_service_readable_private_file(path, uplink_sid).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) fn spawn_scm_supervised_child(
    spec: &RestartSpec,
    now: Timestamp,
) -> Result<SupervisedChild, SupervisorError> {
    let win_role = match spec.role {
        ChildRole::Engine => WindowsServiceRole::Engine,
        ChildRole::Uplink => WindowsServiceRole::Uplink,
        ChildRole::Updater => {
            return Err(SupervisorError::ChildError(
                "grdr-updater is never an SCM service".to_owned(),
            ));
        }
    };
    let _verified = verify_binary_ancestors_and_file(&spec.bin_path, true)
        .map_err(SupervisorError::ChildError)?;
    if spec.role == ChildRole::Uplink {
        prepare_uplink_staging_dir(&spec.work_dir).map_err(SupervisorError::ChildError)?;
    }
    let budget = LinkBudget::from_limits()?;
    let memory_rungs = MemoryRungs::for_role(spec.role);
    let job_bytes = (spec.role == ChildRole::Engine).then(|| memory_rungs.hard_bytes());
    let start_args = prepare_scm_start_args(win_role, &spec.extra_args);
    let (mut channel, scm_process) = launch_scm_worker_channel(
        win_role,
        spec.role.service_kind(),
        &start_args,
        &budget,
        job_bytes,
    )?;
    channel
        .stream_mut()
        .set_timeouts(budget.frame_io, budget.frame_io)
        .map_err(|err| SupervisorError::ChildError(format!("{}: {err}", spec.role.name())))?;
    SupervisedChild::from_scm_channel(spec, scm_process, channel, budget, now)
}

#[cfg(not(windows))]
pub(crate) fn spawn_scm_supervised_child(
    spec: &RestartSpec,
    _now: Timestamp,
) -> Result<SupervisedChild, SupervisorError> {
    Err(SupervisorError::ChildError(format!(
        "{}: Windows SCM worker launch unavailable on non-Windows host",
        spec.role.name()
    )))
}

fn prepare_scm_start_args(role: WindowsServiceRole, extra_args: &[String]) -> Vec<String> {
    let tail = if role == WindowsServiceRole::Uplink {
        match extra_args.first().map(String::as_str) {
            Some("daemon-worker") => extra_args.get(1..).unwrap_or(&[]),
            _ => extra_args,
        }
    } else {
        extra_args
    };
    tail.to_vec()
}

#[cfg(windows)]
fn random_worker_pipe_name(role: WindowsServiceRole) -> Result<String, SupervisorError> {
    let mut nonce = [0u8; 16];
    grdr_wire::fill_random_bytes(&mut nonce)
        .map_err(|err| SupervisorError::ChildError(format!("pipe nonce RNG: {err}")))?;
    let slug = match role {
        WindowsServiceRole::Daemon => "daemon",
        WindowsServiceRole::Engine => "engine",
        WindowsServiceRole::Uplink => "uplink",
        WindowsServiceRole::Proxy => "proxy",
    };
    let mut hex = String::with_capacity(32);
    for b in nonce {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(format!(r"\\.\pipe\grdr-svc-{slug}-{hex}"))
}

#[cfg(windows)]
pub(crate) fn launch_scm_worker_channel(
    role: WindowsServiceRole,
    service_kind: EndpointServiceKind,
    role_args: &[String],
    budget: &LinkBudget,
    engine_job_memory_limit: Option<u64>,
) -> Result<
    (
        AuthenticatedChannel<ProtoIpcStream<WindowsServerPipeStream>>,
        ScmWorkerProcess,
    ),
    SupervisorError,
> {
    let identities = DeclaredWindowsIdentities::embedded()
        .map_err(|e| SupervisorError::ChildError(format!("declared Windows identities: {e}")))?;
    let worker = identities.service(role).ok_or_else(|| {
        SupervisorError::ChildError(format!("missing declared Windows service for {role:?}"))
    })?;
    let service_name = worker.service_name.clone();
    let expected_worker_sid = worker.account_sid.clone();
    let pipe_name = random_worker_pipe_name(role)?;
    let dacl = build_declared_private_worker_pipe_dacl(&pipe_name, role, &[], identities).map_err(
        |e| SupervisorError::ChildError(format!("{service_name}: private pipe DACL: {e}")),
    )?;
    let mut acceptor = WindowsNamedPipeAcceptor::bind_single_instance(&pipe_name, &dacl.sddl)
        .map_err(|e| SupervisorError::ChildError(format!("{service_name}: bind pipe: {e}")))?;

    let timeout_ms = u64::try_from(budget.startup_handshake.as_millis()).unwrap_or(15_000);
    if let Ok(Some(probe)) = query_service_process(&service_name)
        && probe.state_code != SERVICE_STOPPED_RAW
    {
        stop_service(&service_name, timeout_ms).map_err(|e| {
            SupervisorError::ChildError(format!("{service_name}: stop stale worker: {e}"))
        })?;
    }

    let mut owned_args = Vec::with_capacity(role_args.len().saturating_add(2));
    owned_args.push("--ipc-pipe".to_owned());
    owned_args.push(pipe_name);
    owned_args.extend(role_args.iter().cloned());
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();

    let started_pid = demand_start_service_with_args(&service_name, &arg_refs, timeout_ms)
        .map_err(|e| SupervisorError::ChildError(format!("{service_name}: SCM start: {e}")))?;
    let mut rollback = StopServiceOnErr {
        service_name: service_name.clone(),
        timeout_ms,
        armed: true,
    };

    let server_policy = worker_server_identity_policy(Profile::Protected, role)
        .map_err(|e| SupervisorError::ChildError(format!("{service_name}: peer policy: {e}")))?;
    let channel = accept_verified_private_pipe_worker(
        &mut acceptor,
        service_kind,
        started_pid,
        &server_policy,
        &expected_worker_sid,
        budget,
    )?;

    let proc_handle = open_worker_process_for_job(started_pid, None).map_err(|e| {
        SupervisorError::ChildError(format!("{service_name}: open worker handle: {e}"))
    })?;
    let job = if let Some(limit_bytes) = engine_job_memory_limit {
        use std::os::windows::io::AsHandle as _;
        let job = KillOnCloseJob::create_worker_job(Some(limit_bytes), true)
            .map_err(|e| SupervisorError::ChildError(format!("{service_name}: create job: {e}")))?;
        job.assign(proc_handle.as_handle())
            .map_err(|e| SupervisorError::ChildError(format!("{service_name}: assign job: {e}")))?;
        Some(job)
    } else {
        None
    };

    rollback.armed = false;
    Ok((
        channel,
        ScmWorkerProcess {
            service_name,
            pid: started_pid,
            stop_timeout_ms: timeout_ms,
            liveness: WorkerLivenessProbe::ScmService,
            process_handle: Some(proc_handle),
            job,
        },
    ))
}

#[cfg(windows)]
pub(crate) fn accept_verified_private_pipe_worker(
    acceptor: &mut WindowsNamedPipeAcceptor,
    service_kind: EndpointServiceKind,
    expected_pid: u32,
    server_policy: &ServerIdentityPolicy,
    expected_worker_sid: &str,
    budget: &LinkBudget,
) -> Result<AuthenticatedChannel<ProtoIpcStream<WindowsServerPipeStream>>, SupervisorError> {
    let stream = acceptor
        .accept(budget.startup_handshake)
        .map_err(|err| SupervisorError::ChildError(format!("accept private pipe: {err}")))?;
    let max_bytes = embedded_max_frame_bytes()
        .map_err(|err| SupervisorError::ChildError(format!("embedded limits failed: {err}")))?;
    let ipc_stream =
        ProtoIpcStream::with_timeouts(stream, budget.startup_handshake, budget.startup_handshake);
    let connected_ticks = current_filetime_100ns();
    let pending = accept_deferred_windows(ipc_stream, connected_ticks, server_policy)
        .map_err(|err| SupervisorError::ChildError(format!("peer policy init: {err}")))?;
    let expected_sid = expected_worker_sid.to_owned();
    let (channel, _hello) = pending
        .first_frame_with_claims(
            service_kind,
            "",
            0,
            HandoverStage::Normal,
            max_bytes,
            Some(
                move |stream_ref: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                    verify_private_pipe_peer(
                        stream_ref.get_ref().borrowed_handle(),
                        expected_pid,
                        &expected_sid,
                    )
                },
            ),
        )
        .map_err(|err| SupervisorError::ChildError(format!("private pipe handshake: {err}")))?;
    Ok(channel)
}

#[cfg(windows)]
fn verify_private_pipe_peer(
    pipe_handle: std::os::windows::io::BorrowedHandle<'_>,
    expected_pid: u32,
    expected_worker_sid: &str,
) -> Result<OsPeerClaims, Refusal> {
    let (pre_claims, proc_handle) = read_windows_pipe_client_pre(pipe_handle).map_err(|err| {
        Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
            detail: err.to_string(),
        })
    })?;
    if pre_claims.pid != expected_pid {
        return Err(Refusal::PidReuseSuspected(
            Evidence::WindowsServerPidMismatch {
                actual_pid: Some(pre_claims.pid),
                expected_scm_pids: vec![expected_pid],
            },
        ));
    }
    let post_claims = verify_windows_pipe_client_post_read(
        pipe_handle,
        &proc_handle,
        expected_pid,
        expected_worker_sid,
    )
    .map_err(|err| {
        Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
            detail: err.to_string(),
        })
    })?;
    Ok(OsPeerClaims::Windows(post_claims))
}
