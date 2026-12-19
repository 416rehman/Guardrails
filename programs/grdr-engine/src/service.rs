// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `--service` mode: the engine as a Windows service. It merges the service control manager's
//! start arguments into the image path's, connects to the daemon's pipe and runs the engine loop.

#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use grdr_ipc_os::proto_io::ProtoIpcStream;
#[cfg(windows)]
use grdr_model::InstallProfile;
#[cfg(windows)]
use grdr_os_clock::{Clock, SystemClock};
#[cfg(windows)]
use grdr_wire::peer_auth::Profile;

#[cfg(any(windows, test))]
use clap::Parser as _;

#[cfg(any(windows, test))]
use crate::types::Args;
#[cfg(windows)]
use crate::types::DAEMON_HEARTBEAT_TIMEOUT_MS;
use crate::types::EngineError;

#[cfg(any(windows, test))]
pub(crate) fn merge_service_args(
    cli_argv: &[String],
    scm_args: &[String],
) -> Result<Args, EngineError> {
    let mut combined: Vec<String> = if cli_argv.is_empty() {
        vec!["grdr-engine".to_owned()]
    } else {
        cli_argv.to_vec()
    };
    combined.extend(scm_args.iter().skip(1).cloned());
    Args::try_parse_from(&combined).map_err(|err| EngineError::ProtocolError(err.to_string()))
}

#[cfg(windows)]
pub(crate) fn run_windows_service(cli_argv: &[String]) -> Result<(), EngineError> {
    use grdr_os_service::win_scm::{ScmState, dispatch_service_with_args, report_scm_state};
    use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsServiceRole};

    let identities = DeclaredWindowsIdentities::embedded().map_err(EngineError::ProtocolError)?;
    let engine_svc = identities
        .service(WindowsServiceRole::Engine)
        .ok_or_else(|| {
            EngineError::ProtocolError("missing Windows engine service declaration".to_owned())
        })?
        .service_name
        .clone();
    let daemon_account_sid = identities
        .daemon()
        .ok_or_else(|| {
            EngineError::ProtocolError("missing Windows daemon service declaration".to_owned())
        })?
        .account_sid
        .clone();
    let base_argv = cli_argv.to_vec();

    dispatch_service_with_args(&engine_svc, move |scm_args| {
        run_windows_service_inner(&base_argv, &scm_args, &daemon_account_sid)
            .map_err(|err| grdr_os_service::ServiceError::NotifyFailed(err.to_string()))?;
        Ok(())
    })
    .map_err(|err| EngineError::ProtocolError(err.to_string()))?;
    let _ = report_scm_state(ScmState::Stopped, 0);
    Ok(())
}

#[cfg(windows)]
fn run_windows_service_inner(
    cli_argv: &[String],
    scm_args: &[String],
    daemon_account_sid: &str,
) -> Result<(), EngineError> {
    use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
    use grdr_ipc_os::{LocalEndpointAddress, WindowsNamedPipeConnector};
    use grdr_os_service::win_scm::{ScmState, report_scm_state};
    use grdr_wire::endpoint::validate_windows_pipe_name;

    let merged = merge_service_args(cli_argv, scm_args)?;
    let (profile, detect_mode) = crate::resolve_profile_and_mode(&merged)?;
    if profile != InstallProfile::Protected {
        return Err(EngineError::PeerRejected(
            "Windows --service mode requires Protected profile".to_owned(),
        ));
    }
    let pipe_name = merged.pipe.as_deref().ok_or_else(|| {
        EngineError::ProtocolError("Windows --service launch requires --pipe".to_owned())
    })?;
    validate_windows_pipe_name(pipe_name)
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    let work_dir = merged.work_dir.as_deref().ok_or_else(|| {
        EngineError::ProtocolError("Windows --service launch requires --work-dir".to_owned())
    })?;

    grdr_sensor_windows::lower_current_process_integrity_to_low()
        .map_err(|err| EngineError::PeerRejected(format!("lower IL failed: {err}")))?;
    std::env::set_current_dir(work_dir).map_err(|err| {
        EngineError::ProtocolError(format!(
            "enter engine work directory `{}` failed: {err}",
            work_dir.display()
        ))
    })?;
    grdr_sensor_windows::apply_engine_process_mitigations(merged.infer_bin.is_some())
        .map_err(|err| EngineError::PeerRejected(format!("mitigations failed: {err}")))?;

    report_scm_state(ScmState::Running, 0)
        .map_err(|err| EngineError::ProtocolError(err.to_string()))?;

    let clock = SystemClock::new();
    let wall_now = clock
        .now_wall()
        .map_err(|err| EngineError::ProtocolError(format!("wall clock failed: {err}")))?;
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: pipe_name.to_owned(),
    };
    let deadline = IpcDeadline::from_millis_capped(5_000, 10_000);
    let link = WindowsNamedPipeConnector::default()
        .connect(&addr, deadline, &FixedTimestampSource::new(wall_now))
        .map_err(|err| {
            EngineError::IpcFrame(format!("connect engine pipe `{pipe_name}`: {err}"))
        })?;

    let server_claims = grdr_peer_os::win_peer::read_windows_pipe_server(
        link.borrowed_handle(),
        Profile::Protected,
        &[],
        &[],
    )
    .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    if server_claims.pipe_owner_sid.as_deref() != Some(daemon_account_sid) || server_claims.pid == 0
    {
        return Err(EngineError::PeerRejected(
            "engine pipe server owner SID is not the declared daemon account".to_owned(),
        ));
    }

    let hb_dur = Duration::from_millis(DAEMON_HEARTBEAT_TIMEOUT_MS);
    let stream = ProtoIpcStream::with_timeouts(link, hb_dur, hb_dur);
    crate::run_engine_stream_loop(
        stream,
        &merged.device_id,
        merged.max_sessions,
        profile,
        detect_mode,
        merged.infer_bin,
    )
}

#[cfg(not(windows))]
pub(crate) fn run_windows_service(_cli_argv: &[String]) -> Result<(), EngineError> {
    Err(EngineError::ProtocolError(
        "--service mode is only supported on Windows".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn service_args_merge_overrides_image_path_defaults_from_start_service_vector() {
        let base = vec![
            "C:\\Program Files\\Guardrails ADR\\bin\\grdr-engine.exe".to_owned(),
            "--service".to_owned(),
            "--profile".to_owned(),
            "protected".to_owned(),
            "--device-id".to_owned(),
            "local-endpoint".to_owned(),
        ];
        let scm = vec![
            "grdr-engine".to_owned(),
            "--pipe".to_owned(),
            r"\\.\pipe\grdr-engine-99".to_owned(),
            "--work-dir".to_owned(),
            r"C:\ProgramData\grdr\state\engine-work".to_owned(),
            "--device-id".to_owned(),
            "dev-123".to_owned(),
        ];
        let merged = merge_service_args(&base, &scm).expect("merge service args");
        assert!(merged.service);
        assert_eq!(merged.profile.as_deref(), Some("protected"));
        assert_eq!(merged.device_id, "dev-123");
        assert_eq!(merged.pipe.as_deref(), Some(r"\\.\pipe\grdr-engine-99"));
        assert_eq!(
            merged.work_dir,
            Some(PathBuf::from(r"C:\ProgramData\grdr\state\engine-work"))
        );
    }
}
