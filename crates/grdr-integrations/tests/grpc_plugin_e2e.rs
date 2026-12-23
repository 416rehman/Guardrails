// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! End-to-end integration tests for `grdr.plugin.v1alpha1.PluginService`, binary verification,
//! short-lived credential exchange, crash/backoff recovery, and `IntegrationAdapter`.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Query;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{Sha256Hasher, SigningKeypair, sha256_hex};
use grdr_egress::{EgressPolicy, OrgEgressSettings};
use grdr_integrations::IntegrationError;
use grdr_integrations::adapter::{
    AdapterActRequest, AdapterDeliverRequest, AdapterDeliveryItem, AdapterKind, AdapterPollRequest,
    IntegrationAdapter, ManifestSinkAdapter, WasmComponentAdapter,
};
use grdr_integrations::manifest::{
    AuthScheme, CaptureCeiling, CodecKind, ConfigFieldSpec, ConfigFieldType, ConnectorDirection,
    ConnectorHealth, ConnectorKind, ConnectorManifest, IntegrationInstance, StabilityClass,
    SupportTier, VendorApiCompat,
};
use grdr_integrations::plugin_creds::{
    PluginCredentialKind, PluginRegistration, PluginRootCredential,
    exchange_short_lived_plugin_credential,
};
use grdr_integrations::plugin_host::{
    AsyncReadWrite, GrpcPluginConfig, GrpcPluginHost, PinnedPluginBinary, PlatformAttestationPin,
    PluginBinaryPolicy, PluginLifecycleState, PluginPlatform, PluginProcessHandle,
    SpawnedPluginProcess, detached_sig_path, parse_binary_policy, verify_plugin_binary_file,
};
use grdr_integrations::wasm_runtime::{
    CONNECTOR_WORLD, WasmComponentArtifact, WasmComponentManifest, WasmComponentRuntime,
    WasmComponentSignature, WasmExportKind, WasmHostContext,
};
use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::endpoint::{TargetOsKind, validate_endpoint_address};
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
use grdr_model::{KeyPurpose, SigningKeypairExt};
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
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir,
    open_nofollow_file, open_trusted_nofollow_file, verify_open_dir_trust,
};
use grdr_peer_os::unix_parent_death::{ChildProcessLimits, install_child_containment};
use grdr_ports::Clock;
use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::canonical::telemetry::export::{ExportCursor, ExportRecord};
use grdr_proto::common::ExportDialect;
use grdr_schema::limits::{ServerIntegrationsLimits, load_embedded_limits};
#[cfg(windows)]
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;
use serde_json::json;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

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

type TestRes<T = ()> = Result<T, Box<dyn Error>>;

fn check(cond: bool, msg: &str) -> TestRes {
    if !cond {
        return Err(msg.into());
    }
    Ok(())
}

static PIPE_SEQ: AtomicU32 = AtomicU32::new(1);

struct TestTempDir(PathBuf);

fn private_test_base_dir() -> PathBuf {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(any(unix, windows))]
    for key in keys {
        if let Some(val) = std::env::var_os(key) {
            let candidate = PathBuf::from(val);
            if candidate.is_absolute()
                && check_no_ancestor_symlinks(&candidate).is_ok()
                && open_nofollow_dir(&candidate)
                    .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                    .is_ok()
            {
                return candidate;
            }
        }
    }
    std::env::temp_dir()
}

impl TestTempDir {
    fn new(label: &str) -> TestRes<Self> {
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            private_test_base_dir().join(format!("gpe_{label}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        create_private_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn loopback_policy() -> TestRes<EgressPolicy> {
    Ok(EgressPolicy::for_org(&OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    })?)
}

struct ChildProcessWrapper {
    child: Child,
    pid: u32,
    _pinned_file: Option<Arc<File>>,
    #[cfg(windows)]
    _job: grdr_peer_os::win_job::KillOnCloseJob,
}

impl Drop for ChildProcessWrapper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl PluginProcessHandle for ChildProcessWrapper {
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

struct SpawnedChildGuard {
    child: Option<Child>,
    #[cfg(windows)]
    job: Option<grdr_peer_os::win_job::KillOnCloseJob>,
}

impl SpawnedChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            #[cfg(windows)]
            job: None,
        }
    }

    fn child_mut(&mut self) -> Result<&mut Child, IntegrationError> {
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

struct TestOsPlatform {
    plugin_id: String,
    state_file: Option<PathBuf>,
    pgp_keyring_path: Option<PathBuf>,
    last_pid: Mutex<Option<u32>>,
}

impl TestOsPlatform {
    fn new(plugin_id: &str, state_file: Option<PathBuf>) -> Self {
        Self {
            plugin_id: plugin_id.to_owned(),
            state_file,
            pgp_keyring_path: None,
            last_pid: Mutex::new(None),
        }
    }

    #[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
    fn with_pgp_keyring(mut self, path: PathBuf) -> Self {
        self.pgp_keyring_path = Some(path);
        self
    }
}

impl PluginPlatform for TestOsPlatform {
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
                let outcome = match att_pin {
                    PlatformAttestationPin::LinuxOpenPgp { .. } => {
                        #[cfg(not(any(windows, target_os = "macos")))]
                        {
                            let sig_bytes = read_trusted_openpgp_sig(path).map_err(|e| {
                                IntegrationError::PluginBinaryUntrusted(e.to_string())
                            })?;
                            let keyring = resolve_trusted_openpgp_keyring(
                                path,
                                self.pgp_keyring_path.as_deref(),
                                MAX_OPENPGP_KEYRING_BYTES,
                            )
                            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
                            verify_linux_openpgp_binary_pinned(
                                &mut file,
                                path,
                                sig_bytes.as_deref(),
                                keyring.as_deref(),
                            )
                            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?
                        }
                        #[cfg(any(windows, target_os = "macos"))]
                        {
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
                        verify_platform_binary_signature(path, None, &sig_pin)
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
                        verify_platform_binary_signature(path, None, &sig_pin)
                            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?
                    }
                };
                match outcome {
                    BinarySignatureOutcome::Verified { signer, .. } => Some(signer),
                    BinarySignatureOutcome::MissingSignature(why)
                    | BinarySignatureOutcome::UntrustedChain(why)
                    | BinarySignatureOutcome::InvalidSignature(why) => {
                        return Err(IntegrationError::PluginBinaryUntrusted(why));
                    }
                }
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
    ) -> grdr_integrations::adapter::AdapterFuture<'_, SpawnedPluginProcess> {
        let bin_path = binary.path.clone();
        let pinned_file = binary.pinned_file.clone();
        let endpoint = ipc_endpoint.to_owned();
        let plugin_id = self.plugin_id.clone();
        let state_file = self.state_file.clone();
        Box::pin(async move {
            let limits = load_embedded_limits()
                .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?
                .server
                .integrations;
            let addr = build_and_validate_endpoint(&endpoint)?;
            #[cfg(unix)]
            cleanup_trusted_unix_socket(&endpoint)?;

            let mut cmd = build_pinned_command(&bin_path, pinned_file.as_deref())?;
            cmd.arg("--serve-plugin")
                .arg("--endpoint")
                .arg(&endpoint)
                .arg("--plugin-id")
                .arg(&plugin_id)
                .env_clear()
                .envs(collect_minimal_plugin_env())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit());
            if let Some(ref sf) = state_file {
                cmd.arg("--state-file").arg(sf);
            }
            install_child_containment(
                &mut cmd,
                ChildProcessLimits {
                    nofile: limits.plugin_rlimit_nofile,
                    unshare_network: false,
                },
            )
            .map_err(|e| IntegrationError::PluginSupervisor(format!("child containment: {e}")))?;

            let child = cmd.spawn().map_err(|e| {
                IntegrationError::PluginTransport(format!("spawn {}: {e}", bin_path.display()))
            })?;
            let pid = child.id();
            let mut child_guard = SpawnedChildGuard::new(child);
            if let Ok(mut guard) = self.last_pid.lock() {
                *guard = Some(pid);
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
            };

            let stream: Box<dyn AsyncReadWrite> = connect_peer_verified_ipc(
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
                process: Box::new(ChildProcessWrapper {
                    child,
                    pid,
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

fn build_pinned_command(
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

fn build_and_validate_endpoint(endpoint: &str) -> Result<LocalEndpointAddress, IntegrationError> {
    #[cfg(unix)]
    let addr = LocalEndpointAddress::UnixSocket {
        path: PathBuf::from(endpoint),
    };
    #[cfg(windows)]
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: endpoint.to_owned(),
    };
    validate_endpoint_address(TargetOsKind::current(), &addr)
        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
    Ok(addr)
}

#[cfg(unix)]
fn cleanup_trusted_unix_socket(endpoint: &str) -> Result<(), IntegrationError> {
    use std::os::unix::fs::FileTypeExt as _;
    let sock_path = Path::new(endpoint);
    let parent = sock_path.parent().ok_or_else(|| {
        IntegrationError::PluginTransport("plugin Unix endpoint missing parent directory".into())
    })?;
    check_no_ancestor_symlinks(parent).map_err(|e| {
        IntegrationError::PluginTransport(format!("untrusted endpoint parent: {e}"))
    })?;
    let dir_handle = open_nofollow_dir(parent)
        .map_err(|e| IntegrationError::PluginTransport(format!("open endpoint dir: {e}")))?;
    verify_open_dir_trust(&dir_handle, parent, false)
        .map_err(|e| IntegrationError::PluginTransport(format!("untrusted endpoint dir: {e}")))?;
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() || meta.is_dir() || !meta.file_type().is_socket() {
            return Err(IntegrationError::PluginTransport(format!(
                "refusing non-socket path at {}",
                sock_path.display()
            )));
        }
        std::fs::remove_file(sock_path).map_err(|e| {
            IntegrationError::PluginTransport(format!(
                "unlink stale plugin socket {}: {e}",
                sock_path.display()
            ))
        })?;
    }
    Ok(())
}

async fn connect_peer_verified_ipc(
    child: &mut Child,
    expected_pid: u32,
    addr: &LocalEndpointAddress,
    startup_timeout: Duration,
    limits: &ServerIntegrationsLimits,
) -> Result<Box<dyn AsyncReadWrite>, IntegrationError> {
    let deadline = Instant::now() + startup_timeout;
    let clock = FixedTimestampSource::new(Timestamp::now());
    let poll_interval = Duration::from_millis(limits.plugin_ipc_poll_interval_ms.max(1));
    let call_dl = IpcDeadline::from_millis_capped(
        limits.plugin_ipc_connect_attempt_timeout_ms,
        limits.plugin_startup_timeout_ms,
    );
    let max_attempts = usize::try_from(
        startup_timeout
            .as_millis()
            .div_ceil(poll_interval.as_millis().max(1)),
    )
    .unwrap_or(usize::MAX)
    .saturating_add(1);

    for _attempt in 0..max_attempts {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(IntegrationError::PluginTransport(format!(
                "plugin exited during startup with status {status}"
            )));
        }
        #[cfg(unix)]
        {
            use grdr_ipc_os::unix_domain::UnixDomainConnector;
            match UnixDomainConnector.connect(addr, call_dl, &clock) {
                Ok(link) => {
                    let my_uid = grdr_peer_os::unix_path::current_effective_ids()
                        .map(|(u, _)| u)
                        .ok_or_else(|| {
                            IntegrationError::PluginTransport("current uid unavailable".into())
                        })?;
                    let stamp = unix_connect_stamp()?;
                    let peer_hold =
                        grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
                            .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
                    if peer_hold.claims.uid != my_uid {
                        return Err(IntegrationError::PluginTransport(
                            "unix peer uid mismatch".into(),
                        ));
                    }
                    if let Some(pid) = peer_hold.claims.pid
                        && pid != expected_pid
                    {
                        return Err(IntegrationError::PluginTransport(format!(
                            "unix peer pid mismatch: {pid} != {expected_pid}"
                        )));
                    }
                    let std_stream = link
                        .try_clone_stream()
                        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
                    std_stream
                        .set_nonblocking(true)
                        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
                    let tokio_stream = tokio::net::UnixStream::from_std(std_stream)
                        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
                    return Ok(Box::new(tokio_stream));
                }
                Err(_) if Instant::now() < deadline => {}
                Err(e) => return Err(IntegrationError::PluginTransport(e.to_string())),
            }
        }
        #[cfg(windows)]
        {
            use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
            let connector = WindowsNamedPipeConnector::default();
            match connector.connect(addr, call_dl, &clock) {
                Ok(link) => {
                    let my_sid = grdr_peer_os::win_peer::current_process_sid()
                        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
                    let server_claims = grdr_peer_os::win_peer::read_windows_pipe_server(
                        link.borrowed_handle(),
                        Profile::User,
                        &[],
                        &[],
                    )
                    .map_err(|e| {
                        if matches!(e, grdr_peer_os::PeerError::ServerForeign) {
                            IntegrationError::PluginTransport(format!(
                                "named pipe owner SID does not match process user SID for plugin pid {expected_pid}: \
                                 explicitly pin SDDL owner `O:<user_sid>` when creating the pipe \
                                 (elevated Windows tokens otherwise default pipe owner to BUILTIN\\Administrators): {e}"
                            ))
                        } else {
                            IntegrationError::PluginTransport(e.to_string())
                        }
                    })?;
                    if server_claims.pid != expected_pid || server_claims.peer_sid != my_sid {
                        return Err(IntegrationError::PluginTransport(format!(
                            "named pipe peer mismatch: pid={} expected={expected_pid} (plugin pipe must pin `O:<user_sid>`)",
                            server_claims.pid
                        )));
                    }
                    return support::bridge_windows_pipe_async(Arc::new(link));
                }
                Err(_) if Instant::now() < deadline => {}
                Err(e) => return Err(IntegrationError::PluginTransport(e.to_string())),
            }
        }
        tokio::time::sleep(poll_interval).await;
    }
    Err(IntegrationError::PluginTransport(
        "plugin IPC connect timed out".into(),
    ))
}

#[cfg(unix)]
fn unix_connect_stamp()
-> Result<grdr_peer_os::unix_peer::UnixConnectStamp, grdr_integrations::IntegrationError> {
    use grdr_os_clock::{Clock as _, SystemClock};

    let clock = SystemClock::new();
    let boot_uptime = clock
        .boot_uptime()
        .map_err(|e| grdr_integrations::IntegrationError::PluginTransport(e.to_string()))?;
    let boot_uptime_ms = u64::try_from(boot_uptime.as_millis())
        .map_err(|e| grdr_integrations::IntegrationError::PluginTransport(e.to_string()))?;
    let wall_now = clock
        .now_wall()
        .map_err(|e| grdr_integrations::IntegrationError::PluginTransport(e.to_string()))?;
    let wall_unix_us = u64::try_from(wall_now.as_microsecond())
        .map_err(|e| grdr_integrations::IntegrationError::PluginTransport(e.to_string()))?;
    Ok(grdr_peer_os::unix_peer::UnixConnectStamp {
        boot_uptime_ms,
        wall_unix_us,
    })
}

fn prepare_signed_test_binary(dir: &Path) -> TestRes<(PathBuf, String, SigningKeypair, String)> {
    use std::io::Write as _;

    let src = std::env::current_exe()?;
    let file_name = src.file_name().ok_or("missing binary file name")?;
    let dst = dir.join(file_name);
    let bytes = std::fs::read(&src)?;
    {
        let mut out = open_nofollow_file(&dst, OpenNofollowAccess::TruncateCreate, 0o700)?;
        out.write_all(&bytes)?;
        out.flush()?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            grdr_peer_os::win_peer::restrict_windows_file_handle_dacl(out.as_handle())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            out.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
        out.sync_all()?;
    }
    let mut hasher = Sha256Hasher::new();
    hasher.update(&bytes);
    let sha_hex = hasher.finalize_hex();
    let kp = SigningKeypair::generate()?;
    let msg = format!("grdr.plugin.binary.v1:{sha_hex}");
    let sig = kp.sign_ed25519_raw(msg.as_bytes());
    std::fs::write(detached_sig_path(&dst), STANDARD.encode(sig))?;
    let pub_identity = format!("ed25519:{}", kp.public_key_b64());
    Ok((dst, sha_hex, kp, pub_identity))
}

fn test_endpoint(_dir: &Path, label: &str) -> String {
    #[cfg(unix)]
    {
        _dir.join(format!("{label}.sock")).display().to_string()
    }
    #[cfg(windows)]
    {
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(
            r"\\.\pipe\grdr-plugin-test-{label}-{}-{seq}",
            std::process::id()
        )
    }
}

async fn prelaunch_refuses_mismatched_digest_and_signing_identity_with_coded_error() -> TestRes {
    let dir = TestTempDir::new("reject")?;
    let (bin_path, sha_hex, _kp, signing_identity) = prepare_signed_test_binary(dir.path())?;
    let platform = Arc::new(TestOsPlatform::new("reference-siem", None));
    let endpoint = test_endpoint(dir.path(), "reject");

    let bad_digest_host = GrpcPluginHost::new(
        GrpcPluginConfig {
            instance_id: "inst-bad-sha".to_owned(),
            organisation_id: "org-1".to_owned(),
            registration: PluginRegistration {
                plugin_id: "reference-siem".to_owned(),
                unix_socket_path: endpoint.clone(),
                binary_sha256: "00".repeat(32),
                signing_identity: signing_identity.clone(),
                credential_kind: PluginCredentialKind::OAuthAccessToken,
                allowed_egress_hosts: vec![],
            },
            binary_path: bin_path.clone(),
            settings: BTreeMap::new(),
            capture_ceiling: CaptureCeiling::Metadata,
            root_credential: None,
            credential_ttl_secs: 120,
            egress: loopback_policy()?,
        },
        Arc::clone(&platform) as Arc<dyn PluginPlatform>,
    )?;
    let err = bad_digest_host
        .start_or_recover()
        .await
        .err()
        .ok_or("expected digest mismatch error")?;
    check(
        err.to_string().contains("GRDR-INTEG-0002") && err.to_string().contains("SHA-256"),
        &format!("expected coded digest mismatch GRDR-INTEG-0002, got: {err}"),
    )?;
    check(
        matches!(
            bad_digest_host.lifecycle_state().await,
            PluginLifecycleState::Misconfigured { .. }
        ),
        "expected Misconfigured state on digest mismatch",
    )?;

    let wrong_kp = SigningKeypair::generate()?;
    let wrong_identity = format!("ed25519:{}", wrong_kp.public_key_b64());
    let bad_sig_host = GrpcPluginHost::new(
        GrpcPluginConfig {
            instance_id: "inst-bad-sig".to_owned(),
            organisation_id: "org-1".to_owned(),
            registration: PluginRegistration {
                plugin_id: "reference-siem".to_owned(),
                unix_socket_path: endpoint,
                binary_sha256: sha_hex,
                signing_identity: wrong_identity,
                credential_kind: PluginCredentialKind::OAuthAccessToken,
                allowed_egress_hosts: vec![],
            },
            binary_path: bin_path,
            settings: BTreeMap::new(),
            capture_ceiling: CaptureCeiling::Metadata,
            root_credential: None,
            credential_ttl_secs: 120,
            egress: loopback_policy()?,
        },
        platform,
    )?;
    let sig_err = bad_sig_host
        .start_or_recover()
        .await
        .err()
        .ok_or("expected sig mismatch error")?;
    check(
        sig_err.to_string().contains("GRDR-INTEG-0002")
            && sig_err.to_string().contains("signature"),
        &format!("expected coded signature mismatch GRDR-INTEG-0002, got: {sig_err}"),
    )?;
    Ok(())
}

async fn credential_exchanges_mint_short_lived_tokens_over_egress_and_cap_ttl() -> TestRes {
    let seen_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bodies_oauth = Arc::clone(&seen_bodies);
    let seen_sts_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_sts_auth_inner = Arc::clone(&seen_sts_auth);

    let app = Router::new()
        .route(
            "/oauth/token",
            post(move |body: String| {
                let captured = Arc::clone(&seen_bodies_oauth);
                async move {
                    if let Ok(mut g) = captured.lock() {
                        g.push(body);
                    }
                    axum::Json(json!({
                        "access_token": "ephemeral-oauth-jwt-001",
                        "token_type": "Bearer",
                        "expires_in": 86400,
                        "scope": "logs.write"
                    }))
                }
            }),
        )
        .route(
            "/sts",
            post(move |headers: axum::http::HeaderMap, _body: String| {
                let auth_cap = Arc::clone(&seen_sts_auth_inner);
                async move {
                    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
                        && let Ok(mut g) = auth_cap.lock()
                    {
                        *g = Some(auth.to_owned());
                    }
                    r#"<AssumeRoleResponse><AssumeRoleResult><Credentials>
                        <AccessKeyId>ASIAEXAMPLE123</AccessKeyId>
                        <SecretAccessKey>temp-sts-secret-key</SecretAccessKey>
                        <SessionToken>FwoGZXIvYXdzEBYaDH</SessionToken>
                        <Expiration>2026-12-07T02:00:00Z</Expiration>
                    </Credentials></AssumeRoleResult></AssumeRoleResponse>"#
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let policy = loopback_policy()?;
    let now = "2026-12-07T00:00:00Z".parse::<Timestamp>()?;

    let oauth_reg = PluginRegistration {
        plugin_id: "oauth-plug".to_owned(),
        unix_socket_path: "/tmp/oauth.sock".to_owned(),
        binary_sha256: "ab".repeat(32),
        signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        credential_kind: PluginCredentialKind::KafkaSaslOAuthBearer,
        allowed_egress_hosts: vec!["127.0.0.1".to_owned()],
    };
    let kafka_cred = exchange_short_lived_plugin_credential(
        &oauth_reg,
        &PluginRootCredential::KafkaOAuthBearer {
            token_endpoint: format!("{base}/oauth/token"),
            client_id: "kafka-client".to_owned(),
            client_secret: Zeroizing::new("root-kafka-secret".to_owned()),
            scope: Some("topics.produce".to_owned()),
            logical_cluster: Some("lkc-123".to_owned()),
            identity_pool_id: Some("pool-abc".to_owned()),
        },
        3600,
        &policy,
        now,
    )
    .await?;
    check(
        kafka_cred.bearer_token == "ephemeral-oauth-jwt-001",
        "unexpected kafka bearer token",
    )?;
    check(
        kafka_cred.expires_at.as_second() <= now.as_second() + 900,
        "kafka credential TTL exceeded limits cap",
    )?;
    check(
        kafka_cred
            .metadata
            .get("sasl_mechanism")
            .map(String::as_str)
            == Some("OAUTHBEARER"),
        "missing sasl_mechanism metadata",
    )?;
    check(
        kafka_cred
            .metadata
            .get("extension_logicalCluster")
            .map(String::as_str)
            == Some("lkc-123"),
        "missing extension_logicalCluster",
    )?;

    let sts_reg = PluginRegistration {
        plugin_id: "sts-plug".to_owned(),
        unix_socket_path: "/tmp/sts.sock".to_owned(),
        binary_sha256: "cd".repeat(32),
        signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        credential_kind: PluginCredentialKind::AwsStsSession,
        allowed_egress_hosts: vec![],
    };
    let sts_cred = exchange_short_lived_plugin_credential(
        &sts_reg,
        &PluginRootCredential::AwsStsAssumeRole {
            sts_endpoint: format!("{base}/sts"),
            region: "us-east-1".to_owned(),
            role_arn: "arn:aws:iam::123456789012:role/GrdrPlugin".to_owned(),
            role_session_name: "grdr-plugin-1".to_owned(),
            external_id: Some("ext-9".to_owned()),
            access_key_id: Zeroizing::new("AKIAIOSFODNN7EXAMPLE".to_owned()),
            secret_access_key: Zeroizing::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            ),
        },
        900,
        &policy,
        now,
    )
    .await?;
    check(
        sts_cred.access_key_id.as_deref() == Some("ASIAEXAMPLE123"),
        "unexpected STS AccessKeyId",
    )?;
    check(
        sts_cred.secret_access_key.as_deref() == Some("temp-sts-secret-key"),
        "unexpected STS SecretAccessKey",
    )?;
    check(
        sts_cred.session_token.as_deref() == Some("FwoGZXIvYXdzEBYaDH"),
        "unexpected STS SessionToken",
    )?;
    check(
        sts_cred.expires_at.as_second() <= now.as_second() + 900,
        "STS TTL exceeded limits cap",
    )?;
    let auth_header = seen_sts_auth
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or("missing SigV4 authorization header")?;
    check(
        auth_header.starts_with("AWS4-HMAC-SHA256 "),
        "STS request missing SigV4 signature header",
    )?;

    let entra_reg = PluginRegistration {
        plugin_id: "entra-plug".to_owned(),
        unix_socket_path: "/tmp/entra.sock".to_owned(),
        binary_sha256: "ef".repeat(32),
        signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        credential_kind: PluginCredentialKind::EntraToken,
        allowed_egress_hosts: vec![],
    };
    let entra_cred = exchange_short_lived_plugin_credential(
        &entra_reg,
        &PluginRootCredential::EntraClientCredentials {
            tenant_id: "contoso.onmicrosoft.com".to_owned(),
            token_endpoint_override: Some(format!("{base}/oauth/token")),
            client_id: "entra-client".to_owned(),
            client_secret: Zeroizing::new("root-entra-secret".to_owned()),
            scope: "https://graph.microsoft.com/.default".to_owned(),
        },
        300,
        &policy,
        now,
    )
    .await?;
    check(
        entra_cred.bearer_token == "ephemeral-oauth-jwt-001",
        "unexpected entra bearer token",
    )?;
    check(
        entra_cred.expires_at.as_second() <= now.as_second() + 300,
        "entra credential TTL exceeded requested cap",
    )?;

    let bad_ttl_err = exchange_short_lived_plugin_credential(
        &entra_reg,
        &PluginRootCredential::EntraClientCredentials {
            tenant_id: "contoso.onmicrosoft.com".to_owned(),
            token_endpoint_override: Some(format!("{base}/oauth/token")),
            client_id: "entra-client".to_owned(),
            client_secret: Zeroizing::new("root-entra-secret".to_owned()),
            scope: "https://graph.microsoft.com/.default".to_owned(),
        },
        59,
        &policy,
        now,
    )
    .await
    .err()
    .ok_or("expected below-minimum TTL error")?;
    check(
        bad_ttl_err.to_string().contains("GRDR-INTEG-0005"),
        &format!("expected GRDR-INTEG-0005 for below-minimum TTL, got: {bad_ttl_err}"),
    )?;
    Ok(())
}

async fn reference_plugin_e2e_all_rpcs_root_secret_isolation_and_crash_recovery() -> TestRes {
    let root_secret = "super-sensitive-root-secret-never-crosses-ipc";
    let app = Router::new().route(
        "/token",
        post(|| async {
            axum::Json(json!({
                "access_token": "ephem-access-token-42",
                "token_type": "Bearer",
                "expires_in": 300
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TestTempDir::new("e2e")?;
    let state_file = dir.path().join("plugin-state.json");
    let (bin_path, sha_hex, _kp, signing_identity) = prepare_signed_test_binary(dir.path())?;
    let endpoint = test_endpoint(dir.path(), "e2e");
    let platform = Arc::new(TestOsPlatform::new(
        "reference-siem",
        Some(state_file.clone()),
    ));

    let host = Arc::new(GrpcPluginHost::new(
        GrpcPluginConfig {
            instance_id: "siem-inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            registration: PluginRegistration {
                plugin_id: "reference-siem".to_owned(),
                unix_socket_path: endpoint,
                binary_sha256: sha_hex,
                signing_identity,
                credential_kind: PluginCredentialKind::OAuthAccessToken,
                allowed_egress_hosts: vec![],
            },
            binary_path: bin_path,
            settings: BTreeMap::from([("index".to_owned(), "sec-logs".to_owned())]),
            capture_ceiling: CaptureCeiling::Metadata,
            root_credential: Some(PluginRootCredential::OAuthClientCredentials {
                token_endpoint: format!("http://{addr}/token"),
                client_id: "grdr-host".to_owned(),
                client_secret: Zeroizing::new(root_secret.to_owned()),
                scope: Some("siem.write".to_owned()),
            }),
            credential_ttl_secs: 300,
            egress: loopback_policy()?,
        },
        Arc::clone(&platform) as Arc<dyn PluginPlatform>,
    )?);

    let ts = ProtoTimestamp {
        seconds: Timestamp::now().as_second(),
        nanos: 0,
    };
    let deliver_res = host
        .deliver(&AdapterDeliverRequest {
            instance_id: "siem-inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            items: vec![AdapterDeliveryItem {
                dedup_key: "dedup-1".to_owned(),
                stream: "decision".to_owned(),
                record_id: "rec-1".to_owned(),
                revision: 1,
                emitted_at: Timestamp::now(),
                payload_json: br#"{"verdict":"allow"}"#.to_vec(),
                export_record: Some(ExportRecord {
                    export_id: "rec-1".to_owned(),
                    cursor: Some(ExportCursor {
                        destination_id: "siem-inst-1".to_owned(),
                        stream_offset: "decision:rec-1".to_owned(),
                        revision: 1,
                    }),
                    dialect: ExportDialect::NativeJson as i32,
                    dialect_other: None,
                    emitted_at: Some(ts),
                    capture_ceiling: "metadata".to_owned(),
                    item: None,
                }),
            }],
        })
        .await?;
    check(
        deliver_res.accepted_count == 1,
        "deliver accepted_count != 1",
    )?;

    let poll_res = host
        .poll(&AdapterPollRequest {
            instance_id: "siem-inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            cursor: String::new(),
            max_events: 5,
        })
        .await?;
    check(poll_res.events.len() == 1, "poll events.len() != 1")?;
    check(
        poll_res.next_cursor == "cursor-1",
        "poll next_cursor mismatch",
    )?;

    let act_res = host
        .act(&AdapterActRequest {
            instance_id: "siem-inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            action_kind: "notify_channel".to_owned(),
            target_ref: "soc-alerts".to_owned(),
            parameters: BTreeMap::new(),
            idempotency_key: "idem-1".to_owned(),
        })
        .await?;
    check(act_res.succeeded, "act did not succeed")?;
    check(
        act_res.external_action_id == "act-idem-1",
        "act external_action_id mismatch",
    )?;

    let health = host.health().await?;
    check(
        health.state == ConnectorHealth::Healthy,
        "initial plugin health not Healthy",
    )?;
    check(health.delivered_total == 1, "health delivered_total != 1")?;

    let observed_text = std::fs::read_to_string(&state_file)?;
    check(
        observed_text.contains("ephem-access-token-42"),
        "plugin must receive minted short-lived token",
    )?;
    check(
        !observed_text.contains(root_secret),
        "stored root secret must never cross IPC boundary",
    )?;
    let observed_json: serde_json::Value = serde_json::from_str(&observed_text)?;
    let env_keys = observed_json
        .get("env_keys")
        .and_then(|v| v.as_array())
        .ok_or("observed state missing env_keys")?;
    for key_val in env_keys {
        if let Some(key) = key_val.as_str() {
            // CoreFoundation synthesizes __CF_USER_TEXT_ENCODING in-process on macOS even after env_clear().
            let macos_runtime_var = cfg!(target_os = "macos") && key == "__CF_USER_TEXT_ENCODING";
            check(
                macos_runtime_var
                    || ALLOWED_PLUGIN_ENV_VARS
                        .iter()
                        .any(|allowed| key.eq_ignore_ascii_case(allowed)),
                &format!("unexpected non-allowlisted child env var `{key}` leaked"),
            )?;
            check(
                !key.starts_with("GRDR_"),
                &format!("GRDR secret/config env var `{key}` leaked into plugin child"),
            )?;
        }
    }

    verify_all_three_adapters(&host).await?;

    let crashed_pid = platform
        .last_pid
        .lock()
        .ok()
        .and_then(|g| *g)
        .ok_or("missing spawned child pid")?;
    kill_pid(crashed_pid);

    let degraded =
        wait_for_health_state(&host, ConnectorHealth::Degraded, Duration::from_secs(3)).await?;
    check(
        degraded.state == ConnectorHealth::Degraded,
        "crashed plugin health must report Degraded",
    )?;

    let recover_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if host.start_or_recover().await.is_ok() {
            break;
        }
        if Instant::now() >= recover_deadline {
            return Err("timed out waiting for plugin backoff recovery".into());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let recovered =
        wait_for_health_state(&host, ConnectorHealth::Healthy, Duration::from_secs(3)).await?;
    check(
        recovered.state == ConnectorHealth::Healthy,
        "recovered plugin health must return to Healthy",
    )?;

    host.stop().await?;
    Ok(())
}

async fn wait_for_health_state(
    host: &GrpcPluginHost,
    expected: ConnectorHealth,
    timeout: Duration,
) -> TestRes<grdr_integrations::adapter::AdapterHealthStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(status) = host.health().await
            && status.state == expected
        {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for plugin health {expected:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn verify_all_three_adapters(grpc_host: &Arc<GrpcPluginHost>) -> TestRes {
    let seen_b64: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_b64_wr = Arc::clone(&seen_b64);
    let seen_cursor: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_cursor_rd = Arc::clone(&seen_cursor);
    let sink_app = Router::new().route(
        "/events",
        post(
            move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                let b64 = body
                    .get("items")
                    .and_then(|items| items.get(0))
                    .and_then(|item| item.get("payload_b64"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                if let Ok(mut guard) = seen_b64_wr.lock() {
                    *guard = b64;
                }
                axum::Json(json!({ "accepted": 1 }))
            },
        )
        .get(
            move |Query(q): Query<BTreeMap<String, String>>| async move {
                if let Ok(mut guard) = seen_cursor_rd.lock() {
                    *guard = q.get("cursor").cloned();
                }
                axum::Json(json!({
                    "events": [{
                        "event_id": "sink-ev-1",
                        "source_kind": "siem_alert",
                        "observed_at": "2026-10-01T00:00:00Z",
                        "payload_json": { "severity": "high" }
                    }],
                    "next_cursor": "next-2",
                    "has_more": true
                }))
            },
        ),
    );
    let sink_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sink_addr = sink_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(sink_listener, sink_app).await;
    });

    let manifest_adapter = build_manifest_adapter(&format!("http://{sink_addr}"))?;
    let wasm_adapter = build_wasm_adapter()?;
    let adapters: Vec<Arc<dyn IntegrationAdapter>> = vec![
        Arc::clone(&manifest_adapter),
        Arc::clone(&wasm_adapter),
        Arc::clone(grpc_host) as Arc<dyn IntegrationAdapter>,
    ];
    check(
        adapters.first().map(|a| a.adapter_kind()) == Some(AdapterKind::ManifestSink),
        "adapter[0] must be ManifestSink",
    )?;
    check(
        adapters.get(1).map(|a| a.adapter_kind()) == Some(AdapterKind::WasmComponent),
        "adapter[1] must be WasmComponent",
    )?;
    check(
        adapters.get(2).map(|a| a.adapter_kind()) == Some(AdapterKind::GrpcPlugin),
        "adapter[2] must be GrpcPlugin",
    )?;

    for adapter in &adapters {
        let inst = adapter.instance_id().to_owned();
        let org_err = adapter
            .deliver(&AdapterDeliverRequest {
                instance_id: inst.clone(),
                organisation_id: "wrong-org".to_owned(),
                items: Vec::new(),
            })
            .await
            .err()
            .ok_or("expected org mismatch rejection")?;
        check(
            matches!(org_err, IntegrationError::ForbiddenScope(_)),
            &format!("expected ForbiddenScope on org mismatch, got: {org_err}"),
        )?;

        let inst_err = adapter
            .poll(&AdapterPollRequest {
                instance_id: "wrong-instance".to_owned(),
                organisation_id: "org-1".to_owned(),
                cursor: String::new(),
                max_events: 1,
            })
            .await
            .err()
            .ok_or("expected instance mismatch rejection")?;
        check(
            matches!(inst_err, IntegrationError::ForbiddenScope(_)),
            &format!("expected ForbiddenScope on instance mismatch, got: {inst_err}"),
        )?;
    }

    let manifest_deliver = manifest_adapter
        .deliver(&AdapterDeliverRequest {
            instance_id: "manifest-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            items: vec![AdapterDeliveryItem {
                dedup_key: "m-1".to_owned(),
                stream: "finding".to_owned(),
                record_id: "f-1".to_owned(),
                revision: 1,
                emitted_at: Timestamp::UNIX_EPOCH,
                payload_json: b"manifest-hello".to_vec(),
                export_record: None,
            }],
        })
        .await?;
    check(
        manifest_deliver.accepted_count == 1,
        "manifest deliver != 1",
    )?;
    let captured_b64 = seen_b64
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or("manifest sink missing payload_b64")?;
    check(
        captured_b64 == STANDARD.encode(b"manifest-hello"),
        "manifest payload_b64 was not base64 encoded",
    )?;

    let manifest_poll = manifest_adapter
        .poll(&AdapterPollRequest {
            instance_id: "manifest-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            cursor: "a+b&x=1".to_owned(),
            max_events: 10,
        })
        .await?;
    check(
        manifest_poll.events.len() == 1,
        "manifest poll missed parsed events",
    )?;
    check(manifest_poll.has_more, "manifest poll has_more mismatch")?;
    let decoded_cursor = seen_cursor
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or("manifest poll missing cursor query")?;
    check(
        decoded_cursor == "a+b&x=1",
        "manifest poll cursor roundtrip mismatch",
    )?;

    let manifest_health = manifest_adapter.health().await?;
    check(
        manifest_health.delivered_total >= 1 && manifest_health.state == ConnectorHealth::Healthy,
        "manifest health tracking mismatch",
    )?;

    let wasm_deliver = wasm_adapter
        .deliver(&AdapterDeliverRequest {
            instance_id: "wasm-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            items: vec![AdapterDeliveryItem {
                dedup_key: "w-1".to_owned(),
                stream: "finding".to_owned(),
                record_id: "f-2".to_owned(),
                revision: 1,
                emitted_at: Timestamp::UNIX_EPOCH,
                payload_json: br#"{"event":"ok"}"#.to_vec(),
                export_record: None,
            }],
        })
        .await?;
    check(wasm_deliver.accepted_count == 1, "wasm deliver != 1")?;
    Ok(())
}

fn kill_pid(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F", "/T"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn build_manifest_adapter(base_url: &str) -> TestRes<Arc<dyn IntegrationAdapter>> {
    let manifest = ConnectorManifest {
        integration: "siem".to_owned(),
        publisher: "acme".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ConnectorKind::Sink,
        family: "siem".to_owned(),
        direction: ConnectorDirection::Both,
        support_tier: SupportTier::Tier1,
        stability: StabilityClass::Stable,
        vendor_api: VendorApiCompat {
            name: "acme-siem".to_owned(),
            tested: "1.0".to_owned(),
            verified: true,
            sunset: None,
        },
        config: vec![ConfigFieldSpec {
            key: "base_url".to_owned(),
            field_type: ConfigFieldType::HttpsUrl,
            required: true,
            host_constraints: vec!["127.0.0.1".to_owned()],
        }],
        auth_scheme: AuthScheme::HeaderToken,
        codec: CodecKind::Json,
        request_path: "/events".to_owned(),
        data_classes_read: vec!["structural".to_owned()],
        capture_max: CaptureCeiling::Metadata,
        required_scopes: vec!["events.write".to_owned()],
        prohibited_commands: vec![],
        prohibited_env_sets: vec![],
    };
    let instance = IntegrationInstance {
        instance_id: "manifest-1".to_owned(),
        org_id: "org-1".to_owned(),
        manifest_key: "acme/siem@1.0.0".to_owned(),
        base_url: base_url.to_owned(),
        secret_refs: BTreeMap::new(),
        health: ConnectorHealth::Healthy,
    };
    Ok(Arc::new(ManifestSinkAdapter::new(
        manifest,
        instance,
        loopback_policy()?,
    )?))
}

struct AdapterTestClock;

impl Clock for AdapterTestClock {
    fn now_timestamp(&self) -> Timestamp {
        Timestamp::UNIX_EPOCH
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

fn build_wasm_adapter() -> TestRes<Arc<dyn IntegrationAdapter>> {
    let kp = SigningKeypair::generate()?;
    let bytes = wat::parse_str(
        r#"(component
            (type $bytes (list u8))
            (core module $memory
                (memory (export "memory") 1)
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 4096)
                (data (i32.const 256) "{\"accepted_count\":1,\"rejected_count\":0,\"rejected_keys\":[],\"retryable\":false,\"error_message\":\"\"}"))
            (core instance $memory-i (instantiate $memory))
            (alias core export $memory-i "memory" (core memory $mem))
            (alias core export $memory-i "realloc" (core func $realloc))
            (core module $logic
                (import "memory" "memory" (memory 1))
                (func (export "entry") (param $ptr i32) (param $len i32) (result i32)
                    i32.const 0 i32.const 256 i32.store
                    i32.const 4 i32.const 95 i32.store
                    i32.const 0))
            (core instance $logic-i
                (instantiate $logic (with "memory" (instance $memory-i))))
            (func $entry (param "input" $bytes) (result $bytes)
                (canon lift (core func $logic-i "entry") (memory $mem) (realloc $realloc)))
            (export "deliver" (func $entry)))"#,
    )?;
    let manifest = WasmComponentManifest {
        world: CONNECTOR_WORLD.to_owned(),
        wasm_sha256: sha256_hex(&bytes),
        grants: BTreeSet::new(),
        allowed_hosts: Vec::new(),
        allowed_secret_refs: BTreeSet::new(),
        exported_entry: WasmExportKind::Deliver,
    };
    let signature = WasmComponentSignature::sign(&manifest, &kp)?;
    let trusted = [kp.public_info_for(&[KeyPurpose::ConnectorPlugin])];
    let limits = load_embedded_limits()?.server.connector_wasm;
    let clock: Arc<dyn Clock> = Arc::new(AdapterTestClock);
    let host = WasmHostContext::new(loopback_policy()?, BTreeMap::new(), clock);
    let rt = WasmComponentRuntime::load(
        WasmComponentArtifact {
            manifest: &manifest,
            bytes: &bytes,
            signature: &signature,
        },
        &trusted,
        limits,
        host,
    )?;
    Ok(Arc::new(WasmComponentAdapter::new(
        "wasm-1".to_owned(),
        "org-1".to_owned(),
        Arc::new(tokio::sync::Mutex::new(rt)),
    )))
}

async fn platform_rejects_untrusted_endpoint_and_platform_attester() -> TestRes {
    let dir = TestTempDir::new("sigcheck")?;
    let (bin_path, sha_hex, _kp, signing_identity) = prepare_signed_test_binary(dir.path())?;
    let platform = TestOsPlatform::new("reference-siem", None);

    let err = platform
        .verify_binary(&bin_path, &sha_hex, "platform-signer:nonexistent-dev")
        .err()
        .ok_or("expected platform attested signer failure")?;
    check(
        matches!(err, IntegrationError::PluginBinaryUntrusted(_)),
        &format!("expected PluginBinaryUntrusted on unsigned platform binary, got: {err}"),
    )?;

    let pinned = platform.verify_binary(&bin_path, &sha_hex, &signing_identity)?;
    verify_positive_platform_attested(dir.path(), &bin_path, &sha_hex)?;

    let bad_endpoint = if cfg!(windows) {
        r"C:\not-a-named-pipe".to_owned()
    } else {
        "/tmp/untrusted-plugin.sock".to_owned()
    };
    let ep_err = platform
        .spawn_and_connect(&pinned, &bad_endpoint, Duration::from_secs(1))
        .await
        .err()
        .ok_or("expected invalid ipc_endpoint refusal")?;
    check(
        matches!(ep_err, IntegrationError::PluginTransport(_)),
        &format!("expected PluginTransport for invalid ipc_endpoint, got: {ep_err}"),
    )?;
    drop(pinned);
    verify_spawn_and_connect_cancel_kills_child().await?;
    Ok(())
}

fn verify_positive_platform_attested(dir: &Path, bin_path: &Path, sha_hex: &str) -> TestRes {
    #[cfg(windows)]
    {
        let _ = (bin_path, sha_hex);
        let candidates = [
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\nodejs\node.exe",
        ];
        if let Some(src) = candidates.iter().map(Path::new).find(|p| p.is_file()) {
            use std::io::Write as _;
            use std::os::windows::io::AsHandle as _;
            let dst = dir.join("signed-host.exe");
            let bytes = std::fs::read(src)?;
            {
                let mut f = open_nofollow_file(&dst, OpenNofollowAccess::TruncateCreate, 0o700)?;
                f.write_all(&bytes)?;
                f.flush()?;
                grdr_peer_os::win_peer::restrict_windows_file_handle_dacl(f.as_handle())?;
                f.sync_all()?;
            }
            let actual_sha = sha256_hex(&bytes);
            let ps = grdr_peer_os::trusted_windows_powershell()?;
            let escaped = dst.display().to_string().replace('\'', "''");
            let ps_out = Command::new(ps)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!(
                        "[Convert]::ToBase64String((Get-AuthenticodeSignature -LiteralPath '{escaped}').SignerCertificate.RawData)"
                    ),
                ])
                .output()?;
            check(
                ps_out.status.success(),
                &format!(
                    "failed reading leaf Authenticode cert DER: {}",
                    String::from_utf8_lossy(&ps_out.stderr)
                ),
            )?;
            let cert_der = STANDARD.decode(String::from_utf8_lossy(&ps_out.stdout).trim())?;
            let cert_thumb = sha256_hex(&cert_der);
            let signing_identity = format!("authenticode:sha256:{cert_thumb}");
            let platform = TestOsPlatform::new("reference-siem", None);
            let pinned = platform.verify_binary(&dst, &actual_sha, &signing_identity)?;
            check(pinned.sha256_hex == actual_sha, "digest mismatch")?;
            let wrong_thumb = format!("authenticode:sha256:{}", "00".repeat(32));
            let wrong_rejected = platform.verify_binary(&dst, &actual_sha, &wrong_thumb);
            check(
                matches!(
                    wrong_rejected,
                    Err(IntegrationError::PluginBinaryUntrusted(_))
                ),
                "mismatched Authenticode thumbprint pin must be rejected",
            )?;
            let path_identity = dst.display().to_string();
            let path_rejected = platform.verify_binary(&dst, &actual_sha, &path_identity);
            check(
                matches!(
                    path_rejected,
                    Err(IntegrationError::PluginBinaryUntrusted(_))
                ),
                "file path passed as signing_identity must be rejected",
            )?;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (bin_path, sha_hex);
        let src = Path::new("/usr/bin/true");
        if src.is_file() {
            use std::io::Write as _;
            use std::os::unix::fs::PermissionsExt as _;
            let dst = dir.join("signed-macos-bin");
            let bytes = std::fs::read(src)?;
            {
                let mut f = open_nofollow_file(&dst, OpenNofollowAccess::TruncateCreate, 0o700)?;
                f.write_all(&bytes)?;
                f.flush()?;
                f.set_permissions(std::fs::Permissions::from_mode(0o700))?;
                f.sync_all()?;
            }
            let actual_sha = sha256_hex(&bytes);
            let platform = TestOsPlatform::new("reference-siem", None);
            let non_devid_rejected =
                platform.verify_binary(&dst, &actual_sha, "apple-team:ABCDE12345");
            check(
                matches!(
                    non_devid_rejected,
                    Err(IntegrationError::PluginBinaryUntrusted(_))
                ),
                "binary without matching pinned Developer ID Team ID must fail closed",
            )?;
            let path_rejected =
                platform.verify_binary(&dst, &actual_sha, &dst.display().to_string());
            check(
                matches!(
                    path_rejected,
                    Err(IntegrationError::PluginBinaryUntrusted(_))
                ),
                "file path passed as signing_identity must be rejected",
            )?;
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let _ = (bin_path, sha_hex);
        let kp = SigningKeypair::generate()?;
        let payload = b"#!/bin/sh\nexit 0\n".to_vec();
        let fixture_sha = sha256_hex(&payload);
        let pub_pkt = build_test_openpgp_pubkey(&kp)?;
        let sig_pkt = build_test_openpgp_detached_sig(&kp, &payload)?;
        let sig_path = dir.join("linux-attested.sig");
        let kr_path = dir.join("linux-attested.pgp");
        let bin_copy = dir.join("linux-attested.bin");
        let bin_sig = detached_sig_path(&bin_copy);
        for (p, data, mode) in [
            (&bin_copy, &payload, 0o700u32),
            (&bin_sig, &sig_pkt, 0o600u32),
            (&sig_path, &sig_pkt, 0o600u32),
            (&kr_path, &pub_pkt, 0o600u32),
        ] {
            let mut f = open_nofollow_file(p, OpenNofollowAccess::TruncateCreate, mode)?;
            f.write_all(data)?;
            f.flush()?;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
            f.sync_all()?;
        }
        let pub_hex: String = kp
            .public_key_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let expected = format!("openpgp:{pub_hex}");
        let platform = TestOsPlatform::new("reference-siem", None).with_pgp_keyring(kr_path);
        let pinned = platform.verify_binary(&bin_copy, &fixture_sha, &expected)?;
        check(pinned.sha256_hex == fixture_sha, "digest mismatch")?;
        let wrong_id =
            platform.verify_binary(&bin_copy, &fixture_sha, &bin_copy.display().to_string());
        check(
            matches!(wrong_id, Err(IntegrationError::PluginBinaryUntrusted(_))),
            "file path passed as signing_identity must be rejected on Linux",
        )?;
        let _ = sig_path;
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn build_test_openpgp_pubkey(kp: &SigningKeypair) -> TestRes<Vec<u8>> {
    let curve_oid: [u8; 9] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
    let oid_len = u8::try_from(curve_oid.len())?;
    let mut body = vec![4, 0x67, 0x00, 0x00, 0x00, 22, oid_len];
    body.extend_from_slice(&curve_oid);
    body.extend_from_slice(&263_u16.to_be_bytes());
    body.push(0x40);
    body.extend_from_slice(&kp.public_key_bytes());
    build_test_new_packet(6, &body)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn build_test_openpgp_detached_sig(kp: &SigningKeypair, payload: &[u8]) -> TestRes<Vec<u8>> {
    let subpackets = [2u8, 2, 0x67, 0x00, 0x00, 0x00];
    let mut hash_input = Vec::with_capacity(
        payload
            .len()
            .saturating_add(12)
            .saturating_add(subpackets.len()),
    );
    hash_input.extend_from_slice(payload);
    hash_input.extend_from_slice(&[4, 0, 22, 10]);
    hash_input.extend_from_slice(&u16::try_from(subpackets.len())?.to_be_bytes());
    hash_input.extend_from_slice(&subpackets);
    let trailer_len = u32::try_from(6usize.saturating_add(subpackets.len()))?;
    hash_input.extend_from_slice(&[4, 0xff]);
    hash_input.extend_from_slice(&trailer_len.to_be_bytes());
    let digest = grdr_crypto::sha512_digest(&hash_input);
    let sig = kp.sign_ed25519_raw(&digest);

    let mut body = vec![4, 0, 22, 10];
    body.extend_from_slice(&u16::try_from(subpackets.len())?.to_be_bytes());
    body.extend_from_slice(&subpackets);
    body.extend_from_slice(&0u16.to_be_bytes());
    let (d0, d1) = match (digest.first(), digest.get(1)) {
        (Some(&a), Some(&b)) => (a, b),
        _ => return Err("sha512 digest unexpectedly short".into()),
    };
    body.push(d0);
    body.push(d1);
    let (sig_r, sig_s) = sig.split_at(32);
    for part in [sig_r, sig_s] {
        let trimmed_start = part.iter().position(|&b| b != 0).unwrap_or(part.len());
        let trimmed = part.get(trimmed_start..).unwrap_or(&[]);
        let bits = if let Some(&first) = trimmed.first() {
            let top = 8usize.saturating_sub(usize::try_from(first.leading_zeros()).unwrap_or(8));
            u16::try_from(
                trimmed
                    .len()
                    .saturating_sub(1)
                    .saturating_mul(8)
                    .saturating_add(top),
            )?
        } else {
            0_u16
        };
        body.extend_from_slice(&bits.to_be_bytes());
        body.extend_from_slice(trimmed);
    }
    build_test_new_packet(2, &body)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn build_test_new_packet(tag: u8, body: &[u8]) -> TestRes<Vec<u8>> {
    let mut out = vec![0xC0 | (tag & 0x3F)];
    if body.len() < 192 {
        out.push(u8::try_from(body.len())?);
    } else {
        out.push(255);
        out.extend_from_slice(&u32::try_from(body.len())?.to_be_bytes());
    }
    out.extend_from_slice(body);
    Ok(out)
}

async fn verify_spawn_and_connect_cancel_kills_child() -> TestRes {
    let dir = TestTempDir::new("cancel-spawn")?;
    let (bin_path, sha_hex, _kp, signing_identity) = prepare_signed_test_binary(dir.path())?;
    let started_marker = dir.path().join("delay-cancel-started.flag");
    let platform = Arc::new(TestOsPlatform::new(
        "delay-cancel",
        Some(started_marker.clone()),
    ));
    let pinned = platform.verify_binary(&bin_path, &sha_hex, &signing_identity)?;
    let endpoint = test_endpoint(dir.path(), "cancel");

    let p_ref = Arc::clone(&platform);
    let ep_clone = endpoint.clone();
    let spawn_task = tokio::spawn(async move {
        p_ref
            .spawn_and_connect(&pinned, &ep_clone, Duration::from_secs(30))
            .await
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !started_marker.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    check(
        started_marker.exists(),
        "delay-cancel child did not reach started marker before cancellation",
    )?;
    spawn_task.abort();
    let _ = spawn_task.await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let pid = platform
        .last_pid
        .lock()
        .ok()
        .and_then(|g| *g)
        .ok_or("missing spawned child PID")?;
    #[cfg(unix)]
    check(
        !grdr_peer_os::unix_parent_death::is_unix_process_alive(pid)?,
        &format!("cancelled spawn_and_connect leaked unix child PID {pid}"),
    )?;
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        check(
            !stdout.contains(&format!("\"{pid}\"")),
            &format!("cancelled spawn_and_connect leaked windows child PID {pid}: {stdout}"),
        )?;
    }
    Ok(())
}

fn main() -> ExitCode {
    if std::env::args().any(|a| a == "--serve-plugin") {
        let mut args = std::env::args().skip(1);
        let mut plugin_id = String::new();
        let mut state_file: Option<String> = None;
        while let Some(arg) = args.next() {
            if arg == "--plugin-id" {
                plugin_id = args.next().unwrap_or_default();
            } else if arg == "--state-file" {
                state_file = args.next();
            }
        }
        if plugin_id == "delay-cancel" {
            if let Some(path) = state_file {
                let _ = std::fs::write(path, b"started");
            }
            std::thread::sleep(Duration::from_secs(30));
            return ExitCode::SUCCESS;
        }
        return support::run_server_from_args();
    }
    let mut filter: Option<String> = None;
    let mut exact = false;
    let mut list_only = false;
    let mut skip_value = false;
    for arg in std::env::args().skip(1) {
        if skip_value {
            skip_value = false;
            continue;
        }
        match arg.as_str() {
            "--list" => list_only = true,
            "--exact" => exact = true,
            "--nocapture" | "--quiet" | "--ignored" | "--include-ignored" | "--show-output" => {}
            "--format" | "--color" | "--test-threads" => skip_value = true,
            other if other.starts_with("--") => {}
            other => filter = Some(other.to_owned()),
        }
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to build tokio test runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    type TestCase = (&'static str, fn(&tokio::runtime::Runtime) -> TestRes);
    let cases: [TestCase; 4] = [
        (
            "prelaunch_refuses_mismatched_digest_and_signing_identity_with_coded_error",
            |rt| {
                rt.block_on(
                    prelaunch_refuses_mismatched_digest_and_signing_identity_with_coded_error(),
                )
            },
        ),
        (
            "credential_exchanges_mint_short_lived_tokens_over_egress_and_cap_ttl",
            |rt| {
                rt.block_on(credential_exchanges_mint_short_lived_tokens_over_egress_and_cap_ttl())
            },
        ),
        (
            "reference_plugin_e2e_all_rpcs_root_secret_isolation_and_crash_recovery",
            |rt| {
                rt.block_on(
                    reference_plugin_e2e_all_rpcs_root_secret_isolation_and_crash_recovery(),
                )
            },
        ),
        (
            "platform_rejects_untrusted_endpoint_and_platform_attester",
            |rt| rt.block_on(platform_rejects_untrusted_endpoint_and_platform_attester()),
        ),
    ];

    let selected: Vec<_> = cases
        .iter()
        .filter(|(name, _)| match filter.as_deref() {
            Some(f) if exact => *name == f,
            Some(f) => name.contains(f),
            None => true,
        })
        .collect();

    if list_only {
        for (name, _) in &selected {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }

    let mut passed = 0usize;
    let mut failed = 0usize;
    for (name, run) in selected {
        match run(&rt) {
            Ok(()) => {
                passed = passed.saturating_add(1);
                println!("test {name} ... ok");
            }
            Err(err) => {
                failed = failed.saturating_add(1);
                eprintln!("test {name} ... FAILED: {err}");
            }
        }
    }
    println!(
        "test result: {}; {passed} passed; {failed} failed",
        if failed == 0 { "ok" } else { "FAILED" }
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
