// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Linux sandbox for supervised gRPC plugin children: Landlock path rules, a seccomp denylist and
//! cgroup v2 memory and process caps.

#[cfg(any(target_os = "linux", test))]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(any(target_os = "linux", test))]
use grdr_integrations::IntegrationError;
#[cfg(target_os = "linux")]
use grdr_schema::limits::load_embedded_limits;

#[cfg(any(target_os = "linux", test))]
pub(crate) fn plan_plugin_linux_landlock(
    bin_path: &Path,
    ipc_endpoint: &str,
) -> Result<
    (
        Option<u32>,
        Vec<grdr_sandbox_engine::linux_landlock::LandlockEntry>,
    ),
    IntegrationError,
> {
    use grdr_sandbox_engine::ContainmentMode;
    use grdr_sandbox_engine::linux_landlock::{collect_landlock_c_paths, probe_landlock_abi};
    use grdr_sandbox_engine::policy::{
        LinuxNamespaceMode, OsContainmentSpec, PrivilegePolicy, WindowsTokenMode,
    };

    let Some(abi) = probe_landlock_abi() else {
        return Ok((None, Vec::new()));
    };
    let mut read_only_paths = Vec::new();
    if let Some(bin_dir) = bin_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        read_only_paths.push(bin_dir.to_path_buf());
    }
    let mut writable_paths = Vec::new();
    let ipc_dir = Path::new(ipc_endpoint)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    if let Some(dir) = &ipc_dir {
        writable_paths.push(dir.clone());
    }
    let spec = OsContainmentSpec {
        session_id: "plugin-supervisor".to_owned(),
        agent_name: "grpc-plugin".to_owned(),
        mode: ContainmentMode::WorkspaceContained,
        workdir: None,
        writable_paths,
        read_only_paths,
        deny_paths: Vec::new(),
        extra_allow_env: Vec::new(),
        strip_secret_env: true,
        extra_env: Vec::new(),
        memory_limit_bytes: 0,
        active_process_limit: 0,
        privilege: PrivilegePolicy::DropAll,
        linux_namespace: LinuxNamespaceMode::Direct,
        cgroup_dir: None,
        seccomp_denied_syscalls: Vec::new(),
        max_seccomp_rules: 0,
        unshare_network: false,
        macos_seatbelt_sbpl: None,
        windows_sandbox_sid: None,
        windows_token: WindowsTokenMode::Restricted,
    };
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut entries = collect_landlock_c_paths(&spec)
        .map_err(|e| IntegrationError::PluginSupervisor(format!("landlock rules: {e}")))?;
    #[cfg(target_os = "linux")]
    if let Some(dir) = &ipc_dir {
        use grdr_sandbox_engine::linux_landlock::{
            LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_WRITE_FILE,
        };
        use std::os::unix::ffi::OsStrExt as _;

        let ipc_bytes = dir.as_os_str().as_bytes();
        for entry in &mut entries {
            if entry.required
                && entry.c_path.as_bytes() == ipc_bytes
                && (entry.access & LANDLOCK_ACCESS_FS_WRITE_FILE) != 0
            {
                entry.access |= LANDLOCK_ACCESS_FS_MAKE_SOCK;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ipc_dir;
    Ok((Some(abi), entries))
}

#[cfg(target_os = "linux")]
pub(crate) fn install_linux_sandbox_pre_exec(
    cmd: &mut Command,
    bin_path: &Path,
    ipc_endpoint: &str,
) -> Result<(), IntegrationError> {
    use grdr_sandbox_engine::linux_seccomp::{SeccompTargetArch, build_seccomp_denylist_bpf};
    use grdr_sandbox_engine::linux_sys::{ChildPrivilegeStep, install_linux_pre_exec};
    use grdr_sandbox_engine::seccomp_catalogue::SeccompCatalogue;

    let catalogue = SeccompCatalogue::embedded()
        .map_err(|e| IntegrationError::PluginSupervisor(format!("seccomp catalogue: {e}")))?;
    let denied: Vec<String> = catalogue.default_denied().map(str::to_owned).collect();
    let arch = SeccompTargetArch::current()
        .ok_or_else(|| IntegrationError::PluginSupervisor("unsupported CPU for seccomp".into()))?;
    let max_rules = load_embedded_limits()
        .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?
        .endpoint
        .sandbox
        .seccomp_denied_rules_max;
    let seccomp = build_seccomp_denylist_bpf(&denied, arch, max_rules)
        .map_err(|e| IntegrationError::PluginSupervisor(format!("seccomp BPF: {e}")))?;
    let (landlock_abi, landlock_entries) = plan_plugin_linux_landlock(bin_path, ipc_endpoint)?;
    install_linux_pre_exec(
        cmd,
        ChildPrivilegeStep::DropCapabilities,
        landlock_abi,
        landlock_entries,
        Vec::new(),
        false,
        landlock_abi.is_some_and(|ver| ver >= 6),
        Some(seccomp),
        None,
        None,
    )
    .map_err(|e| IntegrationError::PluginSupervisor(format!("linux sandbox pre_exec: {e}")))
}

/// A cgroup v2 directory holding one plugin child under the `contracts/limits.toml` memory and
/// process caps. Dropping it removes the directory once the child has exited.
#[cfg(target_os = "linux")]
pub(crate) struct PluginCgroup {
    dir: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl Drop for PluginCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

#[cfg(target_os = "linux")]
const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// Puts the spawned plugin `pid` under cgroup v2 `memory.max` and `pids.max`. A server that is
/// not delegated a writable cgroup tree runs the plugin without the caps and says so in the log.
#[cfg(target_os = "linux")]
pub(crate) fn confine_plugin_cgroup(
    pid: u32,
    limits: &grdr_schema::limits::ServerIntegrationsLimits,
) -> Option<PluginCgroup> {
    use grdr_sandbox_engine::linux_bwrap::{
        CgroupV2Plan, attach_pid_to_cgroup_v2, prepare_cgroup_v2_dir,
    };

    let plan = CgroupV2Plan {
        dir: Path::new(CGROUP_V2_ROOT).join(format!("grdr-plugin-{pid}")),
        memory_max_bytes: Some(limits.plugin_memory_max_bytes),
        pids_max: Some(u32::try_from(limits.plugin_process_max).unwrap_or(u32::MAX)),
    };
    let result = prepare_cgroup_v2_dir(&plan, Path::new(CGROUP_V2_ROOT));
    let cgroup = PluginCgroup {
        dir: plan.dir.clone(),
    };
    match result.and_then(|()| attach_pid_to_cgroup_v2(&plan.dir, pid)) {
        Ok(()) => Some(cgroup),
        Err(err) => {
            tracing::warn!(pid, error = %err, "plugin memory and process caps not applied: no writable cgroup v2 tree");
            None
        }
    }
}
