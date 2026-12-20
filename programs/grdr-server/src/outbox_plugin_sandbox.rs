// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OS sandbox, private working directory, and process-tree teardown for gRPC plugin children.

use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use grdr_integrations::IntegrationError;
#[cfg(target_os = "linux")]
use grdr_schema::limits::load_embedded_limits;

/// Private empty per-plugin working directory created on Windows so a plugin never inherits the
/// server's cwd or shares `bin_path.parent()`. Removed on drop.
pub(crate) struct PrivatePluginCwd {
    pub(crate) path: PathBuf,
    remove_on_drop: bool,
}

impl Drop for PrivatePluginCwd {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(unix)]
pub(crate) fn verify_plugin_ipc_dir_and_cwd(
    bin_path: &Path,
    ipc_endpoint: &str,
) -> Result<PrivatePluginCwd, IntegrationError> {
    use grdr_peer_os::fs_open::{open_nofollow_dir, verify_open_dir_trust};
    use grdr_peer_os::unix_path::current_effective_ids;
    use grdr_peer_os::unix_socket_dir::verify_private_plugin_ipc_dir;
    use std::os::fd::AsFd as _;

    let sock_path = Path::new(ipc_endpoint);
    let ipc_dir = sock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            IntegrationError::PluginTransport(
                "plugin Unix endpoint missing parent directory".into(),
            )
        })?;
    let leaf = sock_path.file_name().ok_or_else(|| {
        IntegrationError::PluginTransport("plugin Unix endpoint missing socket filename".into())
    })?;
    if bin_path.parent().is_some_and(|bp| bp == ipc_dir) {
        return Err(IntegrationError::PluginSupervisor(
            "plugin ipc_endpoint directory must be dedicated and separate from binary_path parent"
                .into(),
        ));
    }
    let (my_uid, _) = current_effective_ids().ok_or_else(|| {
        IntegrationError::PluginTransport("current effective uid unavailable".into())
    })?;
    let dir_handle = open_nofollow_dir(ipc_dir)
        .map_err(|e| IntegrationError::PluginTransport(format!("open endpoint dir: {e}")))?;
    verify_open_dir_trust(&dir_handle, ipc_dir, false)
        .map_err(|e| IntegrationError::PluginTransport(format!("untrusted endpoint dir: {e}")))?;
    verify_private_plugin_ipc_dir(dir_handle.as_fd(), ipc_dir, my_uid, leaf)
        .map_err(|e| IntegrationError::PluginTransport(format!("plugin IPC dir isolation: {e}")))?;
    Ok(PrivatePluginCwd {
        path: ipc_dir.to_path_buf(),
        remove_on_drop: false,
    })
}

#[cfg(windows)]
pub(crate) fn create_private_plugin_cwd(
    _plugin_id: &str,
) -> Result<PrivatePluginCwd, IntegrationError> {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    create_private_plugin_cwd_in(base.as_deref())
}

#[cfg(windows)]
pub(crate) fn create_private_plugin_cwd_in(
    local_app_data: Option<&Path>,
) -> Result<PrivatePluginCwd, IntegrationError> {
    let Some(base_root) = local_app_data.filter(|p| p.is_absolute()) else {
        return Err(IntegrationError::PluginSupervisor(
            "LOCALAPPDATA must be set to an absolute path for private plugin cwd".into(),
        ));
    };
    let rand = grdr_crypto::random_bytes_16()
        .map_err(|e| IntegrationError::PluginSupervisor(format!("plugin cwd entropy: {e}")))?;
    let leaf = grdr_crypto::encode_lower_hex(&rand);
    let dir = base_root.join("grdr").join("plugin-cwd").join(leaf);
    if std::fs::symlink_metadata(&dir).is_ok() {
        return Err(IntegrationError::PluginSupervisor(
            "generated private plugin cwd path already exists".into(),
        ));
    }
    let handle = grdr_peer_os::fs_open::create_private_dir_all(&dir).map_err(|e| {
        IntegrationError::PluginSupervisor(format!("create private plugin cwd: {e}"))
    })?;
    let meta = handle.metadata().map_err(|e| {
        let _ = std::fs::remove_dir_all(&dir);
        IntegrationError::PluginSupervisor(format!("stat private plugin cwd: {e}"))
    })?;
    if !meta.is_dir() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(IntegrationError::PluginSupervisor(
            "private plugin cwd handle is not a directory".into(),
        ));
    }
    let mut entries = std::fs::read_dir(&dir).map_err(|e| {
        let _ = std::fs::remove_dir_all(&dir);
        IntegrationError::PluginSupervisor(format!("read private plugin cwd: {e}"))
    })?;
    if entries.next().is_some() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(IntegrationError::PluginSupervisor(
            "private plugin cwd must start empty".into(),
        ));
    }
    Ok(PrivatePluginCwd {
        path: dir,
        remove_on_drop: true,
    })
}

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
    let read_only_paths = vec![bin_path.to_path_buf()];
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
        // Triggers ETC_ESSENTIALS restriction in linux_landlock_plan instead of exposing all of /etc.
        deny_paths: vec![PathBuf::from("/etc/shadow")],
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
    allow_partial_containment: bool,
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
    if landlock_abi.is_none() && !allow_partial_containment {
        return Err(IntegrationError::PluginSupervisor(
            "Landlock filesystem isolation unavailable; refusing plugin launch without explicit allow_partial_containment".into(),
        ));
    }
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
    dir: PathBuf,
}

#[cfg(target_os = "linux")]
impl PluginCgroup {
    pub(crate) fn kill_all(&self) {
        let _ = std::fs::write(self.dir.join("cgroup.kill"), b"1");
    }
}

#[cfg(target_os = "linux")]
impl Drop for PluginCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

#[cfg(target_os = "linux")]
const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// Puts spawned plugin `pid` under cgroup v2 `memory.max` and `pids.max`, failing closed unless
/// `allow_partial_containment` is explicitly set.
#[cfg(target_os = "linux")]
pub(crate) fn confine_plugin_cgroup(
    pid: u32,
    limits: &grdr_schema::limits::ServerIntegrationsLimits,
    allow_partial_containment: bool,
) -> Result<Option<PluginCgroup>, IntegrationError> {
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
        Ok(()) => Ok(Some(cgroup)),
        Err(err) if allow_partial_containment => {
            tracing::warn!(pid, error = %err, "plugin memory and process caps not applied: allow_partial_containment enabled");
            Ok(None)
        }
        Err(err) => Err(IntegrationError::PluginSupervisor(format!(
            "cgroup v2 memory and process containment failed: {err}"
        ))),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn kill_plugin_tree(pid: u32, cgroup: Option<&PluginCgroup>) {
    if let Some(cg) = cgroup {
        cg.kill_all();
    }
    let _ = grdr_peer_os::unix_parent_death::kill_unix_process_group(pid);
}

pub(crate) fn verify_platform_attested_binary(
    path: &Path,
    pinned_file: &mut std::fs::File,
    pgp_keyring_path: Option<&Path>,
    att_pin: &grdr_integrations::plugin_host::PlatformAttestationPin,
) -> Result<String, IntegrationError> {
    use grdr_integrations::plugin_host::PlatformAttestationPin;
    use grdr_peer_os::binary_sig::{
        BinarySignatureOutcome, BinarySignaturePin, verify_platform_binary_signature_pinned,
    };

    let outcome = match att_pin {
        PlatformAttestationPin::LinuxOpenPgp { .. } => {
            #[cfg(not(any(windows, target_os = "macos")))]
            {
                use grdr_peer_os::binary_sig::{
                    MAX_OPENPGP_KEYRING_BYTES, read_trusted_openpgp_sig,
                    resolve_trusted_openpgp_keyring, verify_linux_openpgp_binary_pinned,
                };
                let sig_bytes = read_trusted_openpgp_sig(path)
                    .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
                let keyring = resolve_trusted_openpgp_keyring(
                    path,
                    pgp_keyring_path,
                    MAX_OPENPGP_KEYRING_BYTES,
                )
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
                verify_linux_openpgp_binary_pinned(
                    pinned_file,
                    path,
                    sig_bytes.as_deref(),
                    keyring.as_deref(),
                )
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?
            }
            #[cfg(any(windows, target_os = "macos"))]
            {
                let _ = (pinned_file, pgp_keyring_path);
                return Err(IntegrationError::PluginBinaryUntrusted(
                    "openpgp signing_identity is only supported on Linux hosts".into(),
                ));
            }
        }
        PlatformAttestationPin::WindowsAuthenticode {
            sha256_thumbprint,
            subject,
        } => {
            let thumbs = [sha256_thumbprint.as_str()];
            let subjects = subject.as_deref().map_or_else(Vec::new, |s| vec![s]);
            let sig_pin = BinarySignaturePin {
                windows_sha256_thumbprints: &thumbs,
                windows_subjects: &subjects,
                macos_team_id: None,
                macos_signing_id_prefix: None,
                linux_pgp_keyring: None,
            };
            verify_platform_binary_signature_pinned(path, Some(pinned_file), None, &sig_pin)
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?
        }
        PlatformAttestationPin::MacOsCodeSign {
            team_id,
            signing_id_prefix,
        } => {
            let sig_pin = BinarySignaturePin {
                windows_sha256_thumbprints: &[],
                windows_subjects: &[],
                macos_team_id: Some(team_id.as_str()),
                macos_signing_id_prefix: signing_id_prefix.as_deref(),
                linux_pgp_keyring: None,
            };
            verify_platform_binary_signature_pinned(path, Some(pinned_file), None, &sig_pin)
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?
        }
    };
    match outcome {
        BinarySignatureOutcome::Verified { signer, .. } => Ok(signer),
        BinarySignatureOutcome::MissingSignature(why)
        | BinarySignatureOutcome::UntrustedChain(why)
        | BinarySignatureOutcome::InvalidSignature(why) => {
            Err(IntegrationError::PluginBinaryUntrusted(why))
        }
    }
}
