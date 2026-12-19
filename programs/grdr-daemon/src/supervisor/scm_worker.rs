// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected Windows SCM worker launch, single-instance private named-pipe authentication,
//! `GetNamedPipeClientProcessId` binding, and clean SCM shutdown.

use std::path::Path;

use jiff::Timestamp;

#[cfg(windows)]
use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
#[cfg(windows)]
use crate::supervisor::MemoryRungs;
#[cfg(windows)]
use crate::supervisor::child_link::LinkBudget;
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild, SupervisorError};

#[cfg(windows)]
use grdr_ipc_os::proto_io::ProtoIpcStream;
#[cfg(windows)]
use grdr_ipc_os::windows_pipe_server::{WindowsNamedPipeAcceptor, WindowsServerPipeStream};
#[cfg(windows)]
use grdr_os_service::pipe_dacl::build_declared_private_worker_pipe_dacl;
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
    open_worker_process_for_job, terminate_process_handle, worker_server_identity_policy,
};
#[cfg(windows)]
use grdr_sandbox_engine::spawn::ENGINE_SANDBOX_PARTIAL;
#[cfg(windows)]
use grdr_wire::frame::embedded_max_frame_bytes;
#[cfg(windows)]
use grdr_wire::limits::embedded_limits;
#[cfg(windows)]
use grdr_wire::messages::{EndpointServiceKind, HandoverStage, HelloFrame};
#[cfg(windows)]
use grdr_wire::peer_auth::{
    AuthenticatedChannel, Evidence, OsPeerClaims, Profile, Refusal, ServerIdentityPolicy,
    VerifiedPeer, accept_deferred_windows,
};
#[cfg(windows)]
use grdr_wire::windows_identity::DeclaredWindowsIdentities;
#[cfg(any(windows, test))]
use grdr_wire::windows_identity::WindowsServiceRole;

#[cfg(windows)]
#[path = "scm_worker_process.rs"]
mod worker_process;

#[cfg(windows)]
pub(crate) use worker_process::ScmWorkerProcess;
#[cfg(windows)]
use worker_process::{FORCE_TERMINATE_WAIT_MS, StopServiceOnErr, WorkerLivenessProbe};

#[cfg(windows)]
const SERVICE_STOPPED_RAW: u32 = 1;

#[cfg(windows)]
#[derive(Clone, Copy)]
pub(crate) struct ScmWorkerJobSpec {
    pub(crate) memory_limit_bytes: u64,
    pub(crate) active_process_limit: Option<u32>,
}

#[cfg(windows)]
pub(crate) struct WindowsScmLaunchRequest<'a> {
    pub(crate) role: WindowsServiceRole,
    pub(crate) service_kind: EndpointServiceKind,
    pub(crate) role_args: &'a [String],
    pub(crate) budget: &'a LinkBudget,
    pub(crate) engine_job: Option<ScmWorkerJobSpec>,
}

#[cfg(windows)]
pub(crate) struct AcceptedScmWorker {
    pub(crate) channel: AuthenticatedChannel<ProtoIpcStream<WindowsServerPipeStream>>,
    pub(crate) scm_process: ScmWorkerProcess,
    pub(crate) hello_capabilities: Vec<String>,
}

#[cfg(windows)]
pub(crate) struct AcceptedPrivatePipe {
    pub(crate) channel: AuthenticatedChannel<ProtoIpcStream<WindowsServerPipeStream>>,
    pub(crate) hello_capabilities: Vec<String>,
    pub(crate) peer_started_at_100ns: u64,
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
        ChildRole::Proxy => WindowsServiceRole::Proxy,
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
    let memory_rungs = MemoryRungs::for_role(spec.role)?;
    let single_process = spec.helper_bins.is_empty();
    let job_spec = (spec.role == ChildRole::Engine).then_some(ScmWorkerJobSpec {
        memory_limit_bytes: memory_rungs.hard_bytes(),
        active_process_limit: single_process.then_some(1),
    });
    let start_args = prepare_scm_start_args(win_role, &spec.extra_args);
    let mut accepted = launch_scm_worker_channel(
        WindowsScmLaunchRequest {
            role: win_role,
            service_kind: spec.role.service_kind(),
            role_args: &start_args,
            budget: &budget,
            engine_job: job_spec,
        },
        None::<fn(&VerifiedPeer, &HelloFrame) -> Result<(), Refusal>>,
        None,
    )?;
    accepted
        .channel
        .stream_mut()
        .set_timeouts(budget.frame_io, budget.frame_io)
        .map_err(|err| SupervisorError::ChildError(format!("{}: {err}", spec.role.name())))?;
    let partial_reason = if spec.role == ChildRole::Engine {
        compose_engine_partial_reason(&spec.helper_bins, &accepted.hello_capabilities)
    } else {
        None
    };
    SupervisedChild::from_scm_channel(
        spec,
        accepted.scm_process,
        accepted.channel,
        budget,
        partial_reason,
        now,
    )
}

#[cfg(windows)]
fn compose_engine_partial_reason(
    helper_bins: &[std::path::PathBuf],
    capabilities: &[String],
) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if !helper_bins.is_empty() {
        parts.push("active-process-cap-relaxed-for-helpers".to_owned());
    }
    for cap in capabilities {
        if let Some(detail) = cap.strip_prefix("sandbox-partial:")
            && !detail.is_empty()
        {
            parts.push(detail.to_owned());
        }
    }
    (!parts.is_empty()).then(|| format!("{ENGINE_SANDBOX_PARTIAL}: {}", parts.join(";")))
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

#[cfg(any(windows, test))]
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
pub(crate) fn launch_scm_worker_channel<R>(
    req: WindowsScmLaunchRequest<'_>,
    before_ready: Option<R>,
    on_rollback: Option<Box<dyn FnOnce()>>,
) -> Result<AcceptedScmWorker, SupervisorError>
where
    R: FnOnce(&VerifiedPeer, &HelloFrame) -> Result<(), Refusal>,
{
    let identities = DeclaredWindowsIdentities::embedded()
        .map_err(|e| SupervisorError::ChildError(format!("declared Windows identities: {e}")))?;
    let worker = identities.service(req.role).ok_or_else(|| {
        SupervisorError::ChildError(format!(
            "missing declared Windows service for {:?}",
            req.role
        ))
    })?;
    let limits =
        embedded_limits().map_err(|e| SupervisorError::LimitsUnavailable(e.to_string()))?;
    let service_name = worker.service_name.clone();
    let expected_worker_sid = worker.account_sid.clone();
    let pipe_name = random_worker_pipe_name(req.role)?;
    let dacl = build_declared_private_worker_pipe_dacl(&pipe_name, req.role, &[], identities)
        .map_err(|e| {
            SupervisorError::ChildError(format!("{service_name}: private pipe DACL: {e}"))
        })?;
    let mut acceptor = WindowsNamedPipeAcceptor::bind_single_instance(&pipe_name, &dacl.sddl)
        .map_err(|e| SupervisorError::ChildError(format!("{service_name}: bind pipe: {e}")))?;

    let timeout_ms = limits.child_startup_timeout_ms;
    if let Ok(Some(probe)) = query_service_process(&service_name)
        && probe.state_code != SERVICE_STOPPED_RAW
        && let Err(stop_err) = stop_service(&service_name, timeout_ms)
    {
        tracing::warn!(service = %service_name, %stop_err, "stale worker ignored SCM stop; terminating");
        terminate_stale_worker(probe.pid).map_err(|e| {
            SupervisorError::ChildError(format!(
                "{service_name}: stop stale worker: {stop_err}; terminate: {e}"
            ))
        })?;
    }

    let mut owned_args = Vec::with_capacity(req.role_args.len().saturating_add(2));
    owned_args.push("--ipc-pipe".to_owned());
    owned_args.push(pipe_name);
    owned_args.extend(req.role_args.iter().cloned());
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();

    let started_pid = demand_start_service_with_args(&service_name, &arg_refs, timeout_ms)
        .map_err(|e| SupervisorError::ChildError(format!("{service_name}: SCM start: {e}")))?;
    let mut rollback = StopServiceOnErr {
        service_name: service_name.clone(),
        timeout_ms,
        armed: true,
        on_rollback,
    };

    let server_policy = worker_server_identity_policy(Profile::Protected, req.role)
        .map_err(|e| SupervisorError::ChildError(format!("{service_name}: peer policy: {e}")))?;
    let accepted = accept_verified_private_pipe_worker(
        &mut acceptor,
        req.service_kind,
        started_pid,
        &server_policy,
        &expected_worker_sid,
        req.budget,
        before_ready,
    )?;

    let proc_handle =
        open_worker_process_for_job(started_pid, Some(accepted.peer_started_at_100ns)).map_err(
            |e| SupervisorError::ChildError(format!("{service_name}: open worker handle: {e}")),
        )?;
    let job = if let Some(job_spec) = req.engine_job {
        use std::os::windows::io::AsHandle as _;
        let job = KillOnCloseJob::create_worker_job(
            Some(job_spec.memory_limit_bytes),
            true,
            job_spec.active_process_limit,
        )
        .map_err(|e| SupervisorError::ChildError(format!("{service_name}: create job: {e}")))?;
        job.assign(proc_handle.as_handle())
            .map_err(|e| SupervisorError::ChildError(format!("{service_name}: assign job: {e}")))?;
        Some(job)
    } else {
        None
    };

    rollback.armed = false;
    rollback.on_rollback = None;
    Ok(AcceptedScmWorker {
        channel: accepted.channel,
        hello_capabilities: accepted.hello_capabilities,
        scm_process: ScmWorkerProcess {
            service_name,
            pid: started_pid,
            started_at_100ns: accepted.peer_started_at_100ns,
            stop_timeout_ms: timeout_ms,
            liveness: WorkerLivenessProbe::ScmService,
            cached_exit: None,
            process_handle: Some(proc_handle),
            job,
        },
    })
}

#[cfg(windows)]
pub(crate) fn accept_verified_private_pipe_worker<R>(
    acceptor: &mut WindowsNamedPipeAcceptor,
    service_kind: EndpointServiceKind,
    expected_pid: u32,
    server_policy: &ServerIdentityPolicy,
    expected_worker_sid: &str,
    budget: &LinkBudget,
    before_ready: Option<R>,
) -> Result<AcceptedPrivatePipe, SupervisorError>
where
    R: FnOnce(&VerifiedPeer, &HelloFrame) -> Result<(), Refusal>,
{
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
    let (channel, hello) = pending
        .first_frame_with_hooks(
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
            before_ready,
        )
        .map_err(|err| SupervisorError::ChildError(format!("private pipe handshake: {err}")))?;
    let peer_started_at_100ns = channel
        .peer()
        .started_at_ticks()
        .filter(|t| *t != 0)
        .ok_or_else(|| {
            SupervisorError::ChildError(
                "private pipe handshake missing verified worker start time".to_owned(),
            )
        })?;
    Ok(AcceptedPrivatePipe {
        channel,
        hello_capabilities: hello.capabilities,
        peer_started_at_100ns,
    })
}

/// Force-kills the process SCM reports for a stale worker service that ignored the stop control.
#[cfg(windows)]
fn terminate_stale_worker(pid: Option<u32>) -> Result<(), String> {
    use std::os::windows::io::AsHandle as _;

    let pid = pid.ok_or_else(|| "service reports no process id".to_owned())?;
    let handle = open_worker_process_for_job(pid, None).map_err(|e| e.to_string())?;
    terminate_process_handle(handle.as_handle(), 1, FORCE_TERMINATE_WAIT_MS)
        .map_err(|e| e.to_string())?
        .map(|_| ())
        .ok_or_else(|| "process still running after TerminateProcess".to_owned())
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
    if post_claims.peer_started_at_100ns.is_none_or(|t| t == 0) {
        return Err(Refusal::UnauthenticatedPeer(Evidence::StartTimeMissing));
    }
    Ok(OsPeerClaims::Windows(post_claims))
}

#[cfg(test)]
#[path = "scm_worker_tests.rs"]
mod tests;
