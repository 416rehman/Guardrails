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
    PinnedPluginBinary, PlatformAttestationPin, PluginBinaryPolicy, PluginPlatform,
    PluginProcessHandle, SpawnedPluginProcess, detached_sig_path, parse_binary_policy,
    verify_plugin_binary_file,
};
use grdr_peer_os::binary_sig::{
    BinarySignatureOutcome, BinarySignaturePin, verify_platform_binary_signature,
};
#[cfg(not(any(windows, target_os = "macos")))]
use grdr_peer_os::binary_sig::{
    MAX_OPENPGP_KEYRING_BYTES, read_trusted_openpgp_sig, resolve_trusted_openpgp_keyring,
    verify_linux_openpgp_binary_pinned,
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

pub struct ServerOsPluginPlatform {
    pub plugin_id: String,
    #[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
    pub pgp_keyring_path: Option<PathBuf>,
}

struct ServerChildProcess {
    child: Child,
    pid: u32,
    #[cfg(target_os = "linux")]
    _cgroup: Option<super::plugin_sandbox::PluginCgroup>,
    _pinned_file: Option<Arc<File>>,
    #[cfg(windows)]
    _job: grdr_peer_os::win_job::KillOnCloseJob,
}

pub(crate) struct SpawnedChildGuard {
    child: Option<Child>,
    #[cfg(windows)]
    job: Option<grdr_peer_os::win_job::KillOnCloseJob>,
}

impl SpawnedChildGuard {
    pub(crate) fn new(child: Child) -> Self {
        Self {
            child: Some(child),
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
    ) -> Result<(Child, grdr_peer_os::win_job::KillOnCloseJob), IntegrationError> {
        let child = self
            .child
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("spawned child missing".into()))?;
        let job = self
            .job
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("windows job missing".into()))?;
        Ok((child, job))
    }

    #[cfg(not(windows))]
    fn disarm(mut self) -> Result<Child, IntegrationError> {
        self.child
            .take()
            .ok_or_else(|| IntegrationError::PluginSupervisor("spawned child missing".into()))
    }
}

impl Drop for SpawnedChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ServerChildProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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
        let _ = self.child.kill();
        let _ = self.child.wait();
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
            PluginBinaryPolicy::PlatformAttested(att_pin) => Some(verify_platform_attested_binary(
                path,
                &mut file,
                self.pgp_keyring_path.as_deref(),
                att_pin,
            )?),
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
        Box::pin(async move {
            let limits = load_embedded_limits()
                .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?
                .server
                .integrations;
            let addr = build_and_validate_endpoint(&endpoint)?;
            #[cfg(unix)]
            cleanup_trusted_unix_socket(&endpoint)?;

            let mut cmd = build_pinned_command(&bin_path, pinned_file.as_deref())?;
            cmd.arg("--endpoint")
                .arg(&endpoint)
                .arg("--plugin-id")
                .arg(&plugin_id)
                .env_clear()
                .envs(collect_minimal_plugin_env())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

            apply_os_child_containment(&mut cmd, &limits, &bin_path, &endpoint)?;

            let child = cmd.spawn().map_err(|e| {
                IntegrationError::PluginTransport(format!("spawn {}: {e}", bin_path.display()))
            })?;
            let pid = child.id();
            #[cfg(target_os = "linux")]
            let cgroup = super::plugin_sandbox::confine_plugin_cgroup(pid, &limits);
            let mut child_guard = SpawnedChildGuard::new(child);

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
            let (child, job) = child_guard.disarm()?;
            #[cfg(not(windows))]
            let child = child_guard.disarm()?;
            Ok(SpawnedPluginProcess {
                process: Box::new(ServerChildProcess {
                    child,
                    pid,
                    #[cfg(target_os = "linux")]
                    _cgroup: cgroup,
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

fn verify_platform_attested_binary(
    path: &Path,
    pinned_file: &mut File,
    pgp_keyring_path: Option<&Path>,
    att_pin: &PlatformAttestationPin,
) -> Result<String, IntegrationError> {
    let outcome = match att_pin {
        PlatformAttestationPin::LinuxOpenPgp { .. } => {
            #[cfg(not(any(windows, target_os = "macos")))]
            {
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
            let _ = pinned_file;
            let thumbs = [sha256_thumbprint.as_str()];
            let subjects = subject.as_deref().map_or_else(Vec::new, |s| vec![s]);
            let sig_pin = BinarySignaturePin {
                windows_sha256_thumbprints: &thumbs,
                windows_subjects: &subjects,
                macos_team_id: None,
                macos_signing_id_prefix: None,
                linux_pgp_keyring: None,
            };
            verify_platform_binary_signature(path, None, &sig_pin)
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?
        }
        PlatformAttestationPin::MacOsCodeSign {
            team_id,
            signing_id_prefix,
        } => {
            let _ = pinned_file;
            let sig_pin = BinarySignaturePin {
                windows_sha256_thumbprints: &[],
                windows_subjects: &[],
                macos_team_id: Some(team_id.as_str()),
                macos_signing_id_prefix: signing_id_prefix.as_deref(),
                linux_pgp_keyring: None,
            };
            verify_platform_binary_signature(path, None, &sig_pin)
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

fn apply_os_child_containment(
    cmd: &mut Command,
    limits: &ServerIntegrationsLimits,
    bin_path: &Path,
    ipc_endpoint: &str,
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
    super::plugin_sandbox::install_linux_sandbox_pre_exec(cmd, bin_path, ipc_endpoint)?;
    #[cfg(not(target_os = "linux"))]
    let _ = (bin_path, ipc_endpoint);
    Ok(())
}
