// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Verified named-pipe connection and SCM service dispatch helpers for `grdr-engine`.

use std::path::PathBuf;

#[cfg(windows)]
use clap::Parser;
use grdr_model::{InstallProfile, Mode};
#[cfg(windows)]
use grdr_os_service::win_scm::{ScmState, report_scm_state, try_dispatch_service_with_args};
#[cfg(windows)]
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsServiceRole};

use crate::types::{Args, EngineError};
#[cfg(windows)]
use crate::types::{parse_install_profile, resolve_default_detect_mode};

pub(crate) struct ResolvedEngineConfig {
    pub(crate) device_id: String,
    pub(crate) max_sessions: usize,
    pub(crate) profile: InstallProfile,
    pub(crate) detect_mode: Mode,
    pub(crate) infer_bin: Option<PathBuf>,
    pub(crate) ipc_pipe: Option<String>,
    pub(crate) notify_scm_running: bool,
}

#[cfg(windows)]
struct SystemTimestampSource;

#[cfg(windows)]
impl grdr_ipc_os::transport::TimestampSource for SystemTimestampSource {
    fn now_utc(&self) -> jiff::Timestamp {
        jiff::Timestamp::now()
    }
}

#[cfg(windows)]
pub(crate) fn try_run_as_scm_service(
    base_args: &Args,
    base_profile: InstallProfile,
    base_detect: Mode,
) -> Result<Option<Result<(), EngineError>>, EngineError> {
    use grdr_peer_os::win_worker_containment::should_dispatch_as_scm_worker;

    if !should_dispatch_as_scm_worker(
        WindowsServiceRole::Engine,
        base_args.service,
        base_args.ipc_pipe.as_deref(),
    ) {
        return Ok(None);
    }
    let service_name = DeclaredWindowsIdentities::embedded()
        .map_err(EngineError::PeerRejected)?
        .service(WindowsServiceRole::Engine)
        .map(|svc| svc.service_name.clone())
        .ok_or_else(|| EngineError::PeerRejected("missing declared engine SCM name".to_owned()))?;
    let fallback_device_id = base_args.device_id.clone();
    let fallback_infer = base_args.infer_bin.clone();
    let fallback_max_sessions = base_args.max_sessions;
    let defaults = grdr_wire::defaults::load_effective_defaults()
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    let fallback_detect_arg = base_args.detect_mode.clone();
    let service_label = service_name.clone();

    let outcome = try_dispatch_service_with_args(&service_name, move |scm_args| {
        let argv = std::iter::once("grdr-engine".to_owned()).chain(scm_args);
        let parsed = Args::try_parse_from(argv).map_err(|err| {
            grdr_os_service::ServiceError::NotifyFailed(format!(
                "invalid SCM start arguments for {service_label}: {err}"
            ))
        })?;
        let Some(pipe_name) = parsed.ipc_pipe.clone() else {
            return Err(grdr_os_service::ServiceError::NotifyFailed(format!(
                "{service_label} started by SCM without --ipc-pipe"
            )));
        };
        let eff_profile = match parsed.profile.as_deref() {
            Some(raw) => parse_install_profile(Some(raw), &defaults)
                .map_err(|e| grdr_os_service::ServiceError::NotifyFailed(e.to_string()))?,
            None => base_profile,
        };
        let eff_detect = if parsed.detect_mode.is_some() {
            resolve_default_detect_mode(eff_profile, parsed.detect_mode.as_deref(), &defaults)
                .map_err(|e| grdr_os_service::ServiceError::NotifyFailed(e.to_string()))?
        } else if fallback_detect_arg.is_some() || parsed.profile.is_some() {
            resolve_default_detect_mode(eff_profile, fallback_detect_arg.as_deref(), &defaults)
                .map_err(|e| grdr_os_service::ServiceError::NotifyFailed(e.to_string()))?
        } else {
            base_detect
        };
        let device_id =
            if parsed.device_id == "local-endpoint" && fallback_device_id != "local-endpoint" {
                fallback_device_id
            } else {
                parsed.device_id
            };
        let cfg = ResolvedEngineConfig {
            device_id,
            max_sessions: if parsed.max_sessions == crate::types::DEFAULT_MAX_ENGINE_SESSIONS {
                fallback_max_sessions
            } else {
                parsed.max_sessions
            },
            profile: eff_profile,
            detect_mode: eff_detect,
            infer_bin: parsed.infer_bin.or(fallback_infer),
            ipc_pipe: Some(pipe_name),
            notify_scm_running: true,
        };
        run_resolved_pipe_loop(cfg)
            .map_err(|err| grdr_os_service::ServiceError::NotifyFailed(err.to_string()))
    });
    match outcome {
        Ok(grdr_os_service::win_scm::ScmDispatchOutcome::NotStartedByScm) => Ok(None),
        Ok(grdr_os_service::win_scm::ScmDispatchOutcome::Dispatched) => Ok(Some(Ok(()))),
        Err(err) => Ok(Some(Err(EngineError::PeerRejected(err.to_string())))),
    }
}

pub(crate) fn run_resolved_pipe_loop(cfg: ResolvedEngineConfig) -> Result<(), EngineError> {
    let pipe_name = cfg
        .ipc_pipe
        .as_deref()
        .ok_or_else(|| EngineError::PeerRejected("missing --ipc-pipe".to_owned()))?;
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let watchdog_ms = limits.daemon_heartbeat_watchdog_ms();
    let read_timeout = std::time::Duration::from_millis(
        limits
            .read_timeout_ms
            .clamp(limits.scm_min_wait_ms, watchdog_ms),
    );
    let mut chan = open_verified_named_pipe(
        pipe_name,
        cfg.profile,
        cfg.notify_scm_running,
        cfg.infer_bin.is_some(),
        read_timeout,
        &limits,
    )?;
    crate::run_authenticated_engine_loop(
        &mut chan,
        &cfg.device_id,
        cfg.max_sessions,
        cfg.profile,
        cfg.detect_mode,
        cfg.infer_bin,
        limits.max_frame_bytes,
    )
}

#[cfg(not(windows))]
pub(crate) fn try_run_as_scm_service(
    _base_args: &Args,
    _base_profile: InstallProfile,
    _base_detect: Mode,
) -> Result<Option<Result<(), EngineError>>, EngineError> {
    Ok(None)
}

#[cfg(windows)]
pub(crate) fn open_verified_named_pipe(
    pipe_name: &str,
    profile: InstallProfile,
    notify_scm_running: bool,
    allow_child_processes: bool,
    read_timeout: std::time::Duration,
    limits: &grdr_wire::limits::EmbeddedLimits,
) -> Result<
    grdr_wire::peer_auth::AuthenticatedChannel<
        grdr_ipc_os::proto_io::ProtoIpcStream<grdr_ipc_os::WindowsNamedPipeLink>,
    >,
    EngineError,
> {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::proto_io::ProtoIpcStream;
    use grdr_ipc_os::transport::{Connector, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, probe_scm_services, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::{
        apply_engine_mitigations, daemon_client_identity_policy, lower_engine_to_low_integrity,
    };
    use grdr_wire::frame::IPC_WIRE_VERSION;
    use grdr_wire::messages::{ChannelProfileKind, EndpointServiceKind, HelloFrame};
    use grdr_wire::peer_auth::{OsPeerClaims, Profile, open};

    let containment = apply_engine_mitigations(allow_child_processes)
        .map_err(|err| EngineError::PeerRejected(format!("engine mitigations: {err}")))?;

    let auth_profile = if profile == InstallProfile::Protected {
        Profile::Protected
    } else {
        Profile::User
    };
    let (daemon_names, client_policy) = daemon_client_identity_policy(auth_profile)
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    let daemon_name_refs: Vec<&str> = daemon_names.iter().map(String::as_str).collect();
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: pipe_name.to_owned(),
    };
    let pre_scm = probe_scm_services(&daemon_name_refs);
    let connect_deadline =
        IpcDeadline::from_millis_capped(limits.child_startup_timeout_ms, limits.scm_max_wait_ms);
    let link = WindowsNamedPipeConnector::with_policy(WindowsPipeOpenPolicy::default())
        .connect(&addr, connect_deadline, &SystemTimestampSource)
        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let claims = read_windows_pipe_server(
        link.borrowed_handle(),
        auth_profile,
        &daemon_name_refs,
        &pre_scm,
    )
    .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    let connected_ticks = current_filetime_100ns();
    if notify_scm_running {
        report_scm_state(ScmState::Running, 0)
            .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    }
    let mut nonce = [0u8; 32];
    grdr_wire::fill_random_bytes(&mut nonce)
        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let stream = ProtoIpcStream::with_timeouts(link, read_timeout, read_timeout);
    let mut capabilities = vec!["grdr-engine".to_owned()];
    if let Some(partial) = containment.joined_reason() {
        capabilities.push(format!("sandbox-partial:{partial}"));
    }
    let (channel, _ready) = open(
        stream,
        &OsPeerClaims::Windows(claims),
        connected_ticks,
        &client_policy,
        HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: EndpointServiceKind::ProviderEngine as i32,
            profile: if auth_profile == Profile::Protected {
                ChannelProfileKind::Protected as i32
            } else {
                ChannelProfileKind::User as i32
            },
            client_nonce: nonce.to_vec(),
            pid: std::process::id(),
            capabilities,
        },
        limits.max_frame_bytes,
    )
    .map_err(|err| EngineError::PeerRejected(err.to_string()))?;

    lower_engine_to_low_integrity()
        .map_err(|err| EngineError::PeerRejected(format!("engine low integrity: {err}")))?;
    Ok(channel)
}

#[cfg(not(windows))]
pub(crate) fn open_verified_named_pipe(
    _pipe_name: &str,
    _profile: InstallProfile,
    _notify_scm_running: bool,
    _allow_child_processes: bool,
    _read_timeout: std::time::Duration,
    _limits: &grdr_wire::limits::EmbeddedLimits,
) -> Result<
    grdr_wire::peer_auth::AuthenticatedChannel<
        grdr_ipc_os::proto_io::ProtoIpcStream<
            grdr_ipc_os::proto_io::DuplexPipe<std::fs::File, std::fs::File>,
        >,
    >,
    EngineError,
> {
    Err(EngineError::PeerRejected(
        "Windows named pipe mode unavailable on non-Windows host".to_owned(),
    ))
}
