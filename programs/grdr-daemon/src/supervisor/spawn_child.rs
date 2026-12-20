// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Platform child launch step for [`super::SupervisedChild::spawn`].

use grdr_sandbox_engine::spawn::{ContainedProcess, ENGINE_SANDBOX_PARTIAL};

use super::{RestartSpec, SupervisorError};

pub(super) struct SpawnedPlatformChild {
    pub(super) process: ContainedProcess,
    pub(super) sandbox_partial_reason: Option<String>,
    #[cfg(windows)]
    pub(super) egress_lease: Option<crate::win_egress::ChildEgressLease>,
}

#[cfg(windows)]
pub(super) fn spawn_platform_child(
    spec: &RestartSpec,
) -> Result<SpawnedPlatformChild, SupervisorError> {
    use super::{ChildRole, MemoryRungs};

    let win_role = crate::win_egress::windows_child_role(spec.role);
    let memory_limit = MemoryRungs::for_role(spec.role).hard_bytes();
    let has_helpers = !spec.helper_bins.is_empty() || spec.role == ChildRole::Updater;
    let active_limit = if has_helpers { 0 } else { 1 };
    let sandbox = match spec.role {
        ChildRole::Engine => {
            grdr_peer_os::fs_open::create_private_dir_all(&spec.work_dir).map_err(|e| {
                SupervisorError::ChildError(format!(
                    "create engine workdir {}: {e}",
                    grdr_store_local::fs_hardening::redact_path_label(&spec.work_dir)
                ))
            })?;
            let mut s = grdr_sandbox_engine::worker::engine_worker_spec(
                spec.work_dir.clone(),
                crate::child_loop::install_dirs(spec),
            )
            .map_err(|err| SupervisorError::ChildError(format!("engine sandbox spec: {err}")))?;
            s.memory_limit_bytes = memory_limit;
            s.active_process_limit = active_limit;
            s
        }
        ChildRole::Uplink => crate::win_egress::daemon_worker_sandbox_spec(
            "daemon-uplink",
            spec.work_dir.is_dir().then(|| spec.work_dir.clone()),
            memory_limit,
            active_limit,
            grdr_sandbox_engine::policy::PrivilegePolicy::DropAll,
            false,
        ),
        ChildRole::Updater => crate::win_egress::daemon_worker_sandbox_spec(
            "daemon-updater",
            spec.work_dir.is_dir().then(|| spec.work_dir.clone()),
            memory_limit,
            active_limit,
            grdr_sandbox_engine::policy::PrivilegePolicy::Preserve,
            true,
        ),
    };
    let spawned = crate::win_egress::spawn_windows_child(
        win_role,
        &spec.bin_path,
        &spec.extra_args,
        spec.protected_profile,
        has_helpers,
        &sandbox,
        spec.windows_egress.as_ref(),
    )
    .map_err(|err| SupervisorError::ChildError(format!("{}: {err}", spec.role.name())))?;
    let sandbox_partial_reason = spawned
        .process
        .launch
        .sandbox_report
        .partial_reason
        .as_deref()
        .map(|reason| format!("{ENGINE_SANDBOX_PARTIAL}: {reason}"));
    Ok(SpawnedPlatformChild {
        process: spawned.process,
        sandbox_partial_reason,
        egress_lease: spawned.egress_lease,
    })
}

#[cfg(not(windows))]
pub(super) fn spawn_platform_child(
    spec: &RestartSpec,
) -> Result<SpawnedPlatformChild, SupervisorError> {
    use std::process::Stdio;

    use crate::child_loop::{PreparedChild, build_child_command};

    let PreparedChild {
        mut command,
        containment,
        binary,
    } = build_child_command(spec)?;
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut std_child = binary
        .spawn(&mut command)
        .map_err(|err| SupervisorError::ChildError(format!("{}: {err}", spec.role.name())))?;
    drop(binary);
    if let Some(launch) = &containment
        && let Err(err) = launch.attach(&std_child)
    {
        let _ = std_child.kill();
        let _ = std_child.wait();
        return Err(SupervisorError::ChildError(format!(
            "{}: sandbox attach failed: {err}",
            spec.role.name()
        )));
    }
    let sandbox_partial_reason = containment
        .as_ref()
        .and_then(|launch| launch.sandbox_report.partial_reason.as_deref())
        .map(|reason| format!("{ENGINE_SANDBOX_PARTIAL}: {reason}"));
    let mut process = ContainedProcess::from_std_child(std_child);
    if let Some(std_inner) = process.as_std_child_mut() {
        process.stdout = std_inner
            .stdout
            .take()
            .map(|p| std::fs::File::from(std::os::fd::OwnedFd::from(p)));
        process.stdin = std_inner
            .stdin
            .take()
            .map(|p| std::fs::File::from(std::os::fd::OwnedFd::from(p)));
    }
    if let Some(launch) = containment {
        process.launch = launch;
    }
    Ok(SpawnedPlatformChild {
        process,
        sandbox_partial_reason,
    })
}
