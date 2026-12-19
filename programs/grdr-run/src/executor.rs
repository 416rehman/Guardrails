// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::fs;
use std::path::{Path, PathBuf};

use grdr_model::InstallProfile;
use grdr_sandbox_engine::policy::{
    CgroupScopePolicy, LandlockScopePolicy, LinuxExecutionOptions, LinuxNamespaceMode,
    NetworkFencePolicy, OsContainmentSpec, PrivilegePolicy, SandboxExecutionReport,
    WindowsTokenMode,
};
use grdr_sandbox_engine::{ContainmentMode, execute_contained_command_with_options};

use crate::RunError;
#[cfg(target_os = "linux")]
pub use crate::connect_supervisor::ConnectOutcome;
#[cfg(target_os = "linux")]
use crate::connect_supervisor::{ConnectSupervisor, proxy_only_policy};
use crate::planner::{
    ContainmentStrategy, LaunchRequestSpec, PlatformContainmentPlan, PreparedLaunchPlan,
    sandbox_default_limits,
};

fn is_dir_writable(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    grdr_sandbox_engine::linux::path_writable_os(dir)
}

fn resolve_session_cgroup_dir(
    session_id: &str,
    mode: ContainmentMode,
    profile: InstallProfile,
) -> Option<PathBuf> {
    if mode == ContainmentMode::ObserveOnly {
        return None;
    }
    if profile != InstallProfile::Protected
        && let Ok(explicit) = std::env::var("GRDR_CGROUP_DIR")
    {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if let Some(parent) = candidate.parent()
                && let Some(leaf) = candidate.file_name()
                && let Ok(canon_parent) = fs::canonicalize(parent)
            {
                return Some(canon_parent.join(leaf));
            }
            return Some(candidate);
        }
    }
    let clean_session: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if clean_session.is_empty() {
        return None;
    }
    let parent = Path::new("/sys/fs/cgroup/grdr-run");
    if is_dir_writable(parent) {
        return Some(parent.join(clean_session));
    }
    None
}

pub fn build_os_containment_spec(
    req: &LaunchRequestSpec,
    plan: &PreparedLaunchPlan,
) -> Result<OsContainmentSpec, RunError> {
    let (default_mem, default_pids, max_seccomp_rules) = sandbox_default_limits()?;
    let workdir_path = PathBuf::from(&req.workspace_root);
    let mut writable_paths = Vec::new();
    for state_dir in &req.state_dirs {
        let p = PathBuf::from(state_dir);
        if p != workdir_path && !writable_paths.contains(&p) {
            writable_paths.push(p);
        }
    }

    let deny_paths: Vec<PathBuf> = req.protected_paths.iter().map(PathBuf::from).collect();

    let (
        memory_limit_bytes,
        active_process_limit,
        seccomp_denied_syscalls,
        linux_namespace,
        unshare_network,
        macos_seatbelt_sbpl,
        windows_sandbox_sid,
    ) = match &plan.platform {
        PlatformContainmentPlan::Linux { plan: linux_plan } => (
            linux_plan.cgroup_memory_bytes,
            linux_plan.cgroup_pids_max,
            linux_plan
                .seccomp_denied_syscalls
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            if linux_plan.unshare_network_except_proxy
                && plan.strategy == ContainmentStrategy::WrapAgent
            {
                LinuxNamespaceMode::Bubblewrap
            } else {
                LinuxNamespaceMode::Direct
            },
            linux_plan.unshare_network_except_proxy,
            None,
            None,
        ),
        PlatformContainmentPlan::MacOs { launch, .. } => (
            default_mem,
            default_pids,
            Vec::new(),
            LinuxNamespaceMode::Direct,
            false,
            launch.profile_sbpl.clone(),
            None,
        ),
        PlatformContainmentPlan::Windows { containment, .. } => (
            containment.job.memory_limit_bytes,
            containment.job.active_process_limit.unwrap_or(default_pids),
            Vec::new(),
            LinuxNamespaceMode::Direct,
            false,
            None,
            Some(containment.token.sandbox_sid.clone()),
        ),
    };

    let extra_env: Vec<(String, String)> = plan
        .proxy_env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let windows_token = if plan.strategy == ContainmentStrategy::RequestOnly {
        WindowsTokenMode::StandardJobOnly
    } else {
        WindowsTokenMode::Restricted
    };

    Ok(OsContainmentSpec {
        session_id: req.session_id.clone(),
        agent_name: req.agent_name.clone(),
        mode: plan.sandbox_mode,
        workdir: Some(PathBuf::from(&req.workspace_root)),
        writable_paths,
        read_only_paths: req
            .trust_bundle
            .iter()
            .map(|grant| PathBuf::from(&grant.path))
            .collect(),
        deny_paths,
        extra_allow_env: req.extra_allow_env.clone(),
        strip_secret_env: true,
        extra_env,
        memory_limit_bytes,
        active_process_limit,
        privilege: PrivilegePolicy::DropAll,
        linux_namespace,
        cgroup_dir: resolve_session_cgroup_dir(&req.session_id, plan.sandbox_mode, req.profile),
        seccomp_denied_syscalls,
        max_seccomp_rules,
        unshare_network,
        macos_seatbelt_sbpl,
        windows_sandbox_sid,
        windows_token,
    })
}

#[must_use]
pub fn build_linux_execution_options(
    req: &LaunchRequestSpec,
    plan: &PreparedLaunchPlan,
) -> LinuxExecutionOptions {
    let mut allowed_tcp_ports = Vec::new();
    let network_fence = match &plan.platform {
        PlatformContainmentPlan::Linux { plan: linux_plan } => {
            if let Some(port) = linux_plan.allowed_proxy_port {
                allowed_tcp_ports.push(port);
            } else if req.proxy_port > 0 {
                allowed_tcp_ports.push(req.proxy_port);
            }
            if linux_plan.unshare_network_except_proxy
                && plan.strategy == ContainmentStrategy::WrapAgent
                && req.profile == InstallProfile::Protected
            {
                NetworkFencePolicy::Strict
            } else {
                NetworkFencePolicy::BestEffort
            }
        }
        PlatformContainmentPlan::MacOs { .. } | PlatformContainmentPlan::Windows { .. } => {
            NetworkFencePolicy::BestEffort
        }
    };
    LinuxExecutionOptions {
        seccomp_notify: None,
        allowed_tcp_ports,
        network_fence,
        cgroup_scope: CgroupScopePolicy::AllowSystemdTransient,
        landlock_scope: LandlockScopePolicy::FullAbi6Scope,
    }
}

pub fn execute_prepared_launch(
    req: &LaunchRequestSpec,
    plan: &PreparedLaunchPlan,
    inherited_env: &[(String, String)],
) -> Result<SandboxExecutionReport, RunError> {
    #[cfg(target_os = "linux")]
    {
        execute_prepared_launch_supervised(req, plan, inherited_env).map(|(report, _)| report)
    }
    #[cfg(not(target_os = "linux"))]
    {
        run_contained(
            req,
            plan,
            inherited_env,
            &build_linux_execution_options(req, plan),
        )
    }
}

fn run_contained(
    req: &LaunchRequestSpec,
    plan: &PreparedLaunchPlan,
    inherited_env: &[(String, String)],
    options: &LinuxExecutionOptions,
) -> Result<SandboxExecutionReport, RunError> {
    let os_spec = build_os_containment_spec(req, plan)?;
    execute_contained_command_with_options(
        &req.program,
        &req.args,
        &os_spec,
        inherited_env,
        options,
    )
    .map_err(|err| RunError::SpawnFailed(err.to_string()))
}

/// Runs a contained Protected launch that has a proxy under a supervisor that answers every
/// `connect` of the tree, and reports what the supervisor decided. Other launches run without one.
#[cfg(target_os = "linux")]
pub fn execute_prepared_launch_supervised(
    req: &LaunchRequestSpec,
    plan: &PreparedLaunchPlan,
    inherited_env: &[(String, String)],
) -> Result<(SandboxExecutionReport, Option<ConnectOutcome>), RunError> {
    let mut options = build_linux_execution_options(req, plan);
    let wanted = req.profile == InstallProfile::Protected
        && plan.sandbox_mode != ContainmentMode::ObserveOnly
        && matches!(plan.platform, PlatformContainmentPlan::Linux { .. })
        && !options.allowed_tcp_ports.is_empty();
    let supervisor = if wanted {
        let supervisor = ConnectSupervisor::start(proxy_only_policy(&options.allowed_tcp_ports))?;
        options.cgroup_scope = CgroupScopePolicy::DirectCgroupOnly;
        options.seccomp_notify = Some(supervisor.request());
        Some(supervisor)
    } else {
        None
    };
    let report = run_contained(req, plan, inherited_env, &options);
    let outcome = supervisor.map(ConnectSupervisor::finish);
    if let Some(failure) = outcome
        .as_ref()
        .and_then(|outcome| outcome.failure.as_ref())
    {
        if wanted {
            return Err(RunError::SpawnFailed(format!(
                "connect supervisor failed: {failure}"
            )));
        }
        tracing::warn!(error = %failure, "connect supervisor stopped with an error");
    }
    let report = report?;
    if wanted
        && !report
            .enforced_mechanisms
            .contains(&grdr_sandbox_engine::policy::EnforcedMechanism::SeccompUnotifyBroker)
    {
        return Err(RunError::SpawnFailed(
            "connect supervisor requested but SeccompUnotifyBroker was not enforced".into(),
        ));
    }
    Ok((report, outcome))
}
