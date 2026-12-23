// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OS-backed binary verification and process containment for out-of-process gRPC plugins in `grdr-server`.

use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use grdr_integrations::IntegrationError;
use grdr_integrations::adapter::AdapterFuture;
use grdr_integrations::plugin_host::{
    PinnedPluginBinary, PluginBinaryPolicy, PluginPlatform, PluginProcessHandle,
    SpawnedPluginProcess, detached_sig_path, parse_binary_policy, verify_plugin_binary_file,
};
#[cfg(not(target_os = "linux"))]
use grdr_peer_os::fs_open::verify_same_open_file_identity;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_trusted_nofollow_file};
use grdr_peer_os::unix_parent_death::{ChildProcessLimits, install_child_containment};
use grdr_schema::limits::{ServerIntegrationsLimits, load_embedded_limits};

#[cfg(unix)]
use super::plugin_ipc::cleanup_trusted_unix_socket;
use super::plugin_ipc::{build_and_validate_endpoint, connect_peer_verified_ipc};

#[cfg(unix)]
const ALLOWED_PLUGIN_ENV_VARS: &[&str] = &["PATH", "LANG", "LC_ALL", "TZ"];
#[cfg(windows)]
const ALLOWED_PLUGIN_ENV_VARS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SystemRoot",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
];

#[cfg(windows)]
const CREATE_SUSPENDED: u32 = 0x0000_0004;

pub struct ServerOsPluginPlatform {
    pub plugin_id: String,
    #[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
    pub pgp_keyring_path: Option<PathBuf>,
    /// Permits launch when full OS containment is unavailable (e.g. macOS or non-delegated Linux CI).
    pub allow_partial_containment: bool,
}

struct ServerChildProcess {
    child: Child,
    pid: u32,
    #[cfg(target_os = "linux")]
    _cgroup: Option<super::plugin_sandbox::PluginCgroup>,
    _cwd: super::plugin_sandbox::PrivatePluginCwd,
    _pinned_file: Option<Arc<File>>,
    #[cfg(windows)]
    _job: grdr_peer_os::win_job::KillOnCloseJob,
}

pub(crate) struct SpawnedChildGuard {
    child: Option<Child>,
    #[cfg(target_os = "linux")]
    cgroup: Option<super::plugin_sandbox::PluginCgroup>,
    cwd: Option<super::plugin_sandbox::PrivatePluginCwd>,
    #[cfg(windows)]
    job: Option<grdr_peer_os::win_job::KillOnCloseJob>,
}

impl SpawnedChildGuard {
    pub(crate) fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            #[cfg(target_os = "linux")]
            cgroup: None,
            cwd: None,
            #[cfg(windows)]
            job: None,
        }
    }

    pub(crate) fn child_mut(&mut self) -> Result<&mut Child, IntegrationError> {
        self.child
            .as_mut()
            .ok_or_else(|| IntegrationError::PluginSupervisor("spawned child missing".into()))
    }

    #[cfg(windows)]
    fn disarm(
        mut self,
    ) -> Result<
        (
            Child,
            grdr_peer_os::win_job::KillOnCloseJob,
            super::plugin_sandbox::PrivatePluginCwd,
        ),
        IntegrationError,
    > {
        let child = self
            .child
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("spawned child missing".into()))?;
        let job = self
            .job
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("windows job missing".into()))?;
        let cwd = self
            .cwd
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("plugin cwd missing".into()))?;
        Ok((child, job, cwd))
    }

    #[cfg(target_os = "linux")]
    fn disarm(
        mut self,
    ) -> Result<
        (
            Child,
            Option<super::plugin_sandbox::PluginCgroup>,
            super::plugin_sandbox::PrivatePluginCwd,
        ),
        IntegrationError,
    > {
        let child = self
            .child
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("spawned child missing".into()))?;
        let cgroup = self.cgroup.take();
        let cwd = self
            .cwd
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("plugin cwd missing".into()))?;
        Ok((child, cgroup, cwd))
    }

    #[cfg(all(not(windows), not(target_os = "linux")))]
    fn disarm(
        mut self,
    ) -> Result<(Child, super::plugin_sandbox::PrivatePluginCwd), IntegrationError> {
        let child = self
            .child
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("spawned child missing".into()))?;
        let cwd = self
            .cwd
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("plugin cwd missing".into()))?;
        Ok((child, cwd))
    }
}

impl Drop for SpawnedChildGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            let _ = job.terminate(1);
        }
        if let Some(mut child) = self.child.take() {
            terminate_child_tree(
                &mut child,
                #[cfg(target_os = "linux")]
                self.cgroup.as_ref(),
            );
        }
    }
}

impl Drop for ServerChildProcess {
    fn drop(&mut self) {
        #[cfg(windows)]
        let _ = self._job.terminate(1);
        terminate_child_tree(
            &mut self.child,
            #[cfg(target_os = "linux")]
            self._cgroup.as_ref(),
        );
    }
}

fn terminate_child_tree(
    child: &mut Child,
    #[cfg(target_os = "linux")] cgroup: Option<&super::plugin_sandbox::PluginCgroup>,
) {
    #[cfg(target_os = "linux")]
    super::plugin_sandbox::kill_plugin_tree(child.id(), cgroup);
    #[cfg(all(unix, not(target_os = "linux")))]
    let _ = grdr_peer_os::unix_parent_death::kill_unix_process_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

impl PluginProcessHandle for ServerChildProcess {
    fn child_pid(&self) -> u32 {
        self.pid
    }

    fn is_running(&mut self) -> Result<bool, IntegrationError> {
        match self.child.try_wait() {
            Ok(None) => Ok(true),
            Ok(Some(_)) => Ok(false),
            Err(e) => Err(IntegrationError::PluginSupervisor(e.to_string())),
        }
    }

    fn kill(&mut self) -> Result<(), IntegrationError> {
        #[cfg(windows)]
        let _ = self._job.terminate(1);
        terminate_child_tree(
            &mut self.child,
            #[cfg(target_os = "linux")]
            self._cgroup.as_ref(),
        );
        Ok(())
    }
}

impl PluginPlatform for ServerOsPluginPlatform {
    fn verify_binary(
        &self,
        path: &Path,
        expected_sha256: &str,
        expected_signing_identity: &str,
    ) -> Result<PinnedPluginBinary, IntegrationError> {
        let mut file = open_trusted_nofollow_file(path, OpenNofollowAccess::ExecuteImage, 0, false)
            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;

        let policy = parse_binary_policy(expected_signing_identity)?;
        let observed_signer = match &policy {
            PluginBinaryPolicy::PlatformAttested(att_pin) => {
                Some(super::plugin_sandbox::verify_platform_attested_binary(
                    path,
                    &mut file,
                    self.pgp_keyring_path.as_deref(),
                    att_pin,
                )?)
            }
            PluginBinaryPolicy::DetachedEd25519 { .. } => None,
        };
        let mut sig_file = if matches!(policy, PluginBinaryPolicy::DetachedEd25519 { .. }) {
            let sig_path = detached_sig_path(path);
            let opened =
                open_trusted_nofollow_file(&sig_path, OpenNofollowAccess::ReadOnly, 0, false)
                    .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
            Some(opened)
        } else {
            None
        };

        let digest_hex = verify_plugin_binary_file(
            &mut file,
            path,
            expected_sha256,
            observed_signer.as_deref(),
            sig_file.as_mut(),
            expected_signing_identity,
        )?;
        Ok(PinnedPluginBinary {
            path: path.to_path_buf(),
            sha256_hex: digest_hex,
            signing_identity: expected_signing_identity.to_owned(),
            pinned_file: Some(Arc::new(file)),
        })
    }

    fn spawn_and_connect(
        &self,
        binary: &PinnedPluginBinary,
        ipc_endpoint: &str,
        startup_timeout: Duration,
    ) -> AdapterFuture<'_, SpawnedPluginProcess> {
        let bin_path = binary.path.clone();
        let pinned_file = binary.pinned_file.clone();
        let endpoint = ipc_endpoint.to_owned();
        let plugin_id = self.plugin_id.clone();
        let allow_partial = self.allow_partial_containment;
        Box::pin(async move {
            #[cfg(target_os = "macos")]
            if !allow_partial {
                return Err(IntegrationError::PluginSupervisor(
                    "macOS lacks plugin filesystem/memory containment; set allow_partial_containment explicitly or run on Linux".into(),
                ));
            }
            let limits = load_embedded_limits()
                .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?
                .server
                .integrations;
            let addr = build_and_validate_endpoint(&endpoint)?;
            #[cfg(unix)]
            let cwd = super::plugin_sandbox::verify_plugin_ipc_dir_and_cwd(&bin_path, &endpoint)?;
            #[cfg(windows)]
            let cwd = super::plugin_sandbox::create_private_plugin_cwd(&plugin_id)?;
            #[cfg(unix)]
            cleanup_trusted_unix_socket(&endpoint)?;

            let mut cmd = build_pinned_command(&bin_path, pinned_file.as_deref())?;
            cmd.arg("--endpoint")
                .arg(&endpoint)
                .arg("--plugin-id")
                .arg(&plugin_id)
                .current_dir(&cwd.path)
                .env_clear()
                .envs(collect_minimal_plugin_env())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt as _;
                cmd.process_group(0);
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt as _;
                cmd.creation_flags(CREATE_SUSPENDED);
            }

            apply_os_child_containment(&mut cmd, &limits, &bin_path, &endpoint, allow_partial)?;

            let child = cmd.spawn().map_err(|e| {
                IntegrationError::PluginTransport(format!("spawn {}: {e}", bin_path.display()))
            })?;
            let pid = child.id();
            let mut child_guard = SpawnedChildGuard::new(child);
            child_guard.cwd = Some(cwd);
            #[cfg(target_os = "linux")]
            {
                child_guard.cgroup =
                    super::plugin_sandbox::confine_plugin_cgroup(pid, &limits, allow_partial)?;
            }

            #[cfg(windows)]
            {
                use std::os::windows::io::AsHandle as _;
                let proc_limit = u32::try_from(limits.plugin_process_max).unwrap_or(32);
                let job = grdr_peer_os::win_job::KillOnCloseJob::create_with_limits(
                    limits.plugin_memory_max_bytes,
                    proc_limit,
                )
                .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?;
                job.assign(child_guard.child_mut()?.as_handle())
                    .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?;
                child_guard.job = Some(job);
                grdr_peer_os::win_job::resume_suspended_process_main_thread(pid).map_err(|e| {
                    IntegrationError::PluginSupervisor(format!("resume plugin: {e}"))
                })?;
            };

            let stream = connect_peer_verified_ipc(
                child_guard.child_mut()?,
                pid,
                &addr,
                startup_timeout,
                &limits,
            )
            .await?;
            #[cfg(windows)]
            let (child, job, cwd) = child_guard.disarm()?;
            #[cfg(target_os = "linux")]
            let (child, cgroup_keep, cwd) = child_guard.disarm()?;
            #[cfg(all(not(windows), not(target_os = "linux")))]
            let (child, cwd) = child_guard.disarm()?;
            Ok(SpawnedPluginProcess {
                process: Box::new(ServerChildProcess {
                    child,
                    pid,
                    #[cfg(target_os = "linux")]
                    _cgroup: cgroup_keep,
                    _cwd: cwd,
                    _pinned_file: pinned_file,
                    #[cfg(windows)]
                    _job: job,
                }),
                stream,
            })
        })
    }
}

fn collect_minimal_plugin_env() -> Vec<(String, OsString)> {
    let mut vars = Vec::new();
    for &key in ALLOWED_PLUGIN_ENV_VARS {
        if let Some(val) = std::env::var_os(key) {
            vars.push((key.to_owned(), val));
        }
    }
    vars
}

pub(crate) fn build_pinned_command(
    bin_path: &Path,
    pinned_file: Option<&File>,
) -> Result<Command, IntegrationError> {
    let pinned = pinned_file.ok_or_else(|| {
        IntegrationError::PluginBinaryUntrusted(
            "plugin binary must be verified and pinned before spawn".into(),
        )
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::process::CommandExt as _;
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", pinned.as_raw_fd()));
        if !fd_path.exists() {
            return Err(IntegrationError::PluginBinaryUntrusted(
                "pinned /proc/self/fd binary descriptor unavailable for execve".into(),
            ));
        }
        let mut cmd = Command::new(&fd_path);
        cmd.arg0(bin_path);
        Ok(cmd)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let reopened =
            open_trusted_nofollow_file(bin_path, OpenNofollowAccess::ExecuteImage, 0, false)
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
        verify_same_open_file_identity(pinned, &reopened)
            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
        Ok(Command::new(bin_path))
    }
}

fn apply_os_child_containment(
    cmd: &mut Command,
    limits: &ServerIntegrationsLimits,
    bin_path: &Path,
    ipc_endpoint: &str,
    allow_partial_containment: bool,
) -> Result<(), IntegrationError> {
    install_child_containment(
        cmd,
        ChildProcessLimits {
            nofile: limits.plugin_rlimit_nofile,
            // Netns + Landlock TCP port restriction activate together once INT-8 supplies an egress proxy.
            unshare_network: false,
        },
    )
    .map_err(|e| IntegrationError::PluginSupervisor(format!("child containment: {e}")))?;
    #[cfg(target_os = "linux")]
    super::plugin_sandbox::install_linux_sandbox_pre_exec(
        cmd,
        bin_path,
        ipc_endpoint,
        allow_partial_containment,
    )?;
    #[cfg(not(target_os = "linux"))]
    let _ = (bin_path, ipc_endpoint, allow_partial_containment);
    Ok(())
}
