// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Starts and monitors the Windows Protected rule engine service (`NT SERVICE\grdr-engine`).

use std::path::Path;
use std::time::Duration;

use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_ipc_os::windows_pipe_server::WindowsSingleInstancePipe;
use grdr_os_service::pipe_dacl::validate_windows_sid;
use grdr_os_service::win_scm::{
    demand_start_service_with_args, query_service_process, stop_service,
};
use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_peer_os::win_peer::{
    apply_service_workdir_acl, read_process_image_path_by_pid, read_windows_pipe_client_pre,
};
use grdr_sandbox_engine::spawn::ENGINE_SANDBOX_PARTIAL;
use grdr_sensor_windows::{
    JobObjectPlan, WinJobObjectHandle, apply_wfp_sublayer_plan, plan_service_wfp_filters,
};
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsServiceRole};
use jiff::Timestamp;

use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
use crate::supervisor::child_link::LinkBudget;
use crate::supervisor::link_fault::LinkFault;
use crate::supervisor::{
    ChildRole, MemoryRungs, RestartSpec, SupervisedChild, SupervisorError, open_child_channel,
};

const LOW_INTEGRITY_RID: u32 = 0x1000;
const SERVICE_WAIT_MS: u64 = 15_000;
const SERVICE_STOP_WAIT_MS: u64 = 10_000;
/// Client pipe rights without WRITE_DAC, WRITE_OWNER, or FILE_CREATE_PIPE_INSTANCE.
const ENGINE_PIPE_CLIENT_RIGHTS: &str = "0x0012019b";

pub(crate) struct WindowsServiceEngineHandle {
    service_name: String,
    pid: u32,
    _job: WinJobObjectHandle,
}

impl WindowsServiceEngineHandle {
    #[must_use]
    pub(crate) const fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn check_exited(&self) -> Option<LinkFault> {
        match query_service_process(&self.service_name) {
            Ok(Some(probe)) if probe.running && probe.pid == Some(self.pid) => None,
            Ok(_) | Err(_) => Some(LinkFault::Unresponsive),
        }
    }

    pub(crate) fn stop_and_wait(&self) {
        if let Err(err) = stop_service(&self.service_name, SERVICE_STOP_WAIT_MS) {
            tracing::warn!(
                service = self.service_name.as_str(),
                error = %err,
                "failed stopping engine Windows service"
            );
        }
    }
}

pub(crate) fn is_installed_protected_service(spec: &RestartSpec) -> bool {
    if spec.role != ChildRole::Engine || !spec.protected_profile {
        return false;
    }
    let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
        return false;
    };
    let Some(svc) = identities.service(WindowsServiceRole::Engine) else {
        return false;
    };
    matches!(query_service_process(&svc.service_name), Ok(Some(_)))
}

pub(crate) fn build_engine_pipe_sddl(engine_account_sid: &str) -> Result<String, SupervisorError> {
    let sid = validate_windows_sid(engine_account_sid)
        .map_err(|err| SupervisorError::ChildError(format!("engine SID invalid: {err}")))?;
    if !sid.starts_with("S-1-5-80-") {
        return Err(SupervisorError::ChildError(format!(
            "engine service SID must be a virtual service SID, got `{sid}`"
        )));
    }
    Ok(format!(
        "D:P(A;;FA;;;SY)(A;;{ENGINE_PIPE_CLIENT_RIGHTS};;;{sid})S:(ML;;NW;;;LW)"
    ))
}

fn build_start_service_args(
    pipe_name: &str,
    work_dir: &Path,
    extra_args: &[String],
) -> Vec<String> {
    let mut out = vec![
        "--pipe".to_owned(),
        pipe_name.to_owned(),
        "--work-dir".to_owned(),
        work_dir.display().to_string(),
    ];
    out.extend(extra_args.iter().cloned());
    out
}

fn paths_match_canonical(observed: &Path, expected: &Path) -> bool {
    let Ok(left) = std::fs::canonicalize(observed) else {
        return false;
    };
    let Ok(right) = std::fs::canonicalize(expected) else {
        return false;
    };
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

pub(crate) fn start_windows_engine_service(
    spec: &RestartSpec,
    now: Timestamp,
) -> Result<SupervisedChild, SupervisorError> {
    let identities = DeclaredWindowsIdentities::embedded()
        .map_err(|err| SupervisorError::ChildError(format!("Windows identities: {err}")))?;
    let engine_svc = identities
        .service(WindowsServiceRole::Engine)
        .ok_or_else(|| {
            SupervisorError::ChildError("missing Windows engine service declaration".to_owned())
        })?;

    stop_service(&engine_svc.service_name, SERVICE_STOP_WAIT_MS)
        .map_err(|err| SupervisorError::ChildError(format!("stop stale engine service: {err}")))?;

    verify_binary_ancestors_and_file(&spec.bin_path, true).map_err(SupervisorError::ChildError)?;
    create_private_dir_all(&spec.work_dir).map_err(|err| {
        SupervisorError::ChildError(format!(
            "create engine workdir {}: {err}",
            redact_path_label(&spec.work_dir)
        ))
    })?;
    apply_service_workdir_acl(&spec.work_dir, &engine_svc.service_sid, true).map_err(|err| {
        SupervisorError::ChildError(format!(
            "secure engine workdir {}: {err}",
            redact_path_label(&spec.work_dir)
        ))
    })?;

    let wfp_plan = plan_service_wfp_filters(std::slice::from_ref(&engine_svc.service_sid))
        .map_err(|err| SupervisorError::ChildError(format!("engine WFP plan: {err}")))?;
    let wfp_applied = apply_wfp_sublayer_plan(&wfp_plan)
        .map_err(|err| SupervisorError::ChildError(format!("engine WFP apply: {err}")))?;
    let partial_reason = (!wfp_applied.applied).then(|| {
        format!(
            "{ENGINE_SANDBOX_PARTIAL}: engine service WFP fence inactive: {}",
            wfp_applied.detail
        )
    });

    let pipe_name = format!(r"\\.\pipe\grdr-engine-{}", uuid::Uuid::now_v7().simple());
    let pipe_sddl = build_engine_pipe_sddl(&engine_svc.account_sid)?;
    let pipe = WindowsSingleInstancePipe::bind(&pipe_name, &pipe_sddl).map_err(|err| {
        SupervisorError::ChildError(format!("bind engine service pipe `{pipe_name}`: {err}"))
    })?;

    let start_args = build_start_service_args(&pipe_name, &spec.work_dir, &spec.extra_args);
    let arg_refs: Vec<&str> = start_args.iter().map(String::as_str).collect();
    let service_pid =
        demand_start_service_with_args(&engine_svc.service_name, &arg_refs, SERVICE_WAIT_MS)
            .map_err(|err| {
                SupervisorError::ChildError(format!("start engine Windows service: {err}"))
            })?;

    match connect_and_open_service(
        spec,
        pipe,
        &engine_svc.service_name,
        &engine_svc.account_sid,
        service_pid,
        partial_reason,
        now,
    ) {
        Ok(child) => Ok(child),
        Err(err) => {
            let _ = stop_service(&engine_svc.service_name, SERVICE_STOP_WAIT_MS);
            Err(err)
        }
    }
}

fn connect_and_open_service(
    spec: &RestartSpec,
    pipe: WindowsSingleInstancePipe,
    service_name: &str,
    expected_account_sid: &str,
    service_pid: u32,
    partial_reason: Option<String>,
    now: Timestamp,
) -> Result<SupervisedChild, SupervisorError> {
    let budget = LinkBudget::from_limits()?;
    let accept_timeout = budget.startup_handshake.max(Duration::from_secs(10));
    let stream = pipe
        .accept(accept_timeout)
        .map_err(|err| SupervisorError::ChildError(format!("accept engine service pipe: {err}")))?;

    let (claims, _proc_hold) = read_windows_pipe_client_pre(stream.borrowed_handle())
        .map_err(|err| SupervisorError::ChildError(format!("verify engine pipe peer: {err}")))?;
    if claims.pid != service_pid {
        return Err(SupervisorError::ChildError(format!(
            "engine pipe client pid {} disagrees with SCM pid {service_pid}",
            claims.pid
        )));
    }
    if claims.peer_sid != expected_account_sid {
        return Err(SupervisorError::ChildError(format!(
            "engine pipe client SID `{}` does not match `{expected_account_sid}`",
            claims.peer_sid
        )));
    }
    if claims.integrity_rid > LOW_INTEGRITY_RID {
        return Err(SupervisorError::ChildError(format!(
            "engine service connected at integrity 0x{:x} instead of Low IL",
            claims.integrity_rid
        )));
    }
    let image_path = read_process_image_path_by_pid(claims.pid)
        .map_err(|err| SupervisorError::ChildError(format!("engine image check: {err}")))?;
    if !paths_match_canonical(&image_path, &spec.bin_path) {
        return Err(SupervisorError::ChildError(
            "engine service image path does not match pinned binary".to_owned(),
        ));
    }

    let job = WinJobObjectHandle::from_plan(&JobObjectPlan {
        job_name: String::new(),
        kill_on_close: true,
        no_breakaway: true,
        active_process_limit: Some(grdr_sandbox_engine::worker::engine_process_cap(
            spec.helper_bins.len(),
        )),
        memory_limit_bytes: MemoryRungs::for_role(ChildRole::Engine).hard_bytes(),
    })
    .map_err(|err| SupervisorError::ChildError(format!("engine job object: {err}")))?;
    job.apply_ui_restrictions()
        .map_err(|err| SupervisorError::ChildError(format!("engine job UI limit: {err}")))?;
    job.assign_process(service_pid)
        .map_err(|err| SupervisorError::ChildError(format!("engine job assign: {err}")))?;

    let proto =
        ProtoIpcStream::with_timeouts(stream, budget.startup_handshake, budget.startup_handshake);
    let mut channel = open_child_channel(spec.role, proto)?;
    channel
        .stream_mut()
        .set_timeouts(budget.frame_io, budget.frame_io)
        .map_err(|err| SupervisorError::ChildError(format!("{}: {err}", spec.role.name())))?;

    let handle = WindowsServiceEngineHandle {
        service_name: service_name.to_owned(),
        pid: service_pid,
        _job: job,
    };
    SupervisedChild::from_windows_service(spec, handle, channel, budget, now, partial_reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_pipe_sddl_restricts_access_to_system_and_engine_service_at_low_il() {
        let engine_sid = "S-1-5-80-1234-5678-90";
        let sddl = build_engine_pipe_sddl(engine_sid).expect("valid pipe SDDL");
        assert!(sddl.starts_with("D:P(A;;FA;;;SY)"));
        assert!(sddl.contains(&format!("(A;;{ENGINE_PIPE_CLIENT_RIGHTS};;;{engine_sid})")));
        assert!(sddl.ends_with("S:(ML;;NW;;;LW)"));
        assert!(!sddl.contains("BU") && !sddl.contains("WD") && !sddl.contains("AU"));
        assert!(build_engine_pipe_sddl("S-1-1-0").is_err());
        assert!(build_engine_pipe_sddl("S-1-5-18").is_err());
    }

    #[test]
    fn start_service_args_pass_pipe_and_work_dir_before_engine_flags() {
        let args = build_start_service_args(
            r"\\.\pipe\grdr-engine-1",
            Path::new(r"C:\ProgramData\grdr\state\engine-work"),
            &["--device-id".to_owned(), "dev-9".to_owned()],
        );
        assert_eq!(
            args,
            vec![
                "--pipe",
                r"\\.\pipe\grdr-engine-1",
                "--work-dir",
                r"C:\ProgramData\grdr\state\engine-work",
                "--device-id",
                "dev-9",
            ]
        );
    }
}
