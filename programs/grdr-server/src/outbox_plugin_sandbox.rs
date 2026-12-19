// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Linux sandbox for supervised gRPC plugin children: Landlock path rules and a seccomp denylist.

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
