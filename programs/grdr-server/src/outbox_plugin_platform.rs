// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OS-backed binary verification, process containment, and peer-checked `grdr-ipc-os`
//! transport for out-of-process gRPC plugins in `grdr-server`.

use std::ffi::OsString;
use std::fs::File;
use std::path::Path;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use grdr_integrations::IntegrationError;
use grdr_integrations::adapter::AdapterFuture;
use grdr_integrations::plugin_host::{
    AsyncReadWrite, PinnedPluginBinary, PluginBinaryPolicy, PluginPlatform, PluginProcessHandle,
    SpawnedPluginProcess, detached_sig_path, parse_binary_policy, verify_plugin_binary_file,
};
use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::endpoint::{TargetOsKind, validate_endpoint_address};
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
use grdr_peer_os::binary_sig::{BinarySignatureOutcome, verify_platform_binary_signature};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
use grdr_peer_os::unix_parent_death::{ChildProcessLimits, install_child_containment};
use grdr_schema::limits::{ServerIntegrationsLimits, load_embedded_limits};
#[cfg(windows)]
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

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

pub(crate) struct ServerOsPluginPlatform {
    pub(crate) plugin_id: String,
}

struct ServerChildProcess {
    child: Child,
    pid: u32,
    _pinned_file: Option<Arc<File>>,
    #[cfg(windows)]
    _job: grdr_peer_os::win_job::KillOnCloseJob,
}

struct DuplexStopGuard {
    stream: DuplexStream,
    stop: Arc<AtomicBool>,
    #[cfg(windows)]
    link: Arc<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>,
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

impl Drop for DuplexStopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(windows)]
        self.link.cancel_pending_io();
    }
}

impl AsyncRead for DuplexStopGuard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexStopGuard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.stop.store(true, Ordering::Release);
        #[cfg(windows)]
        self.link.cancel_pending_io();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl PluginPlatform for ServerOsPluginPlatform {
    fn verify_binary(
        &self,
        path: &Path,
        expected_sha256: &str,
        expected_signing_identity: &str,
    ) -> Result<PinnedPluginBinary, IntegrationError> {
        check_no_ancestor_symlinks(path)
            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
        let mut file = open_nofollow_file(path, OpenNofollowAccess::ExecuteImage, 0)
            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
        verify_open_file_trust(&file, false)
            .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;

        let policy = parse_binary_policy(expected_signing_identity)?;
        let observed_signer = match policy {
            PluginBinaryPolicy::PlatformAttested { .. } => {
                match verify_platform_binary_signature(path, None, None)
                    .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?
                {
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
            check_no_ancestor_symlinks(&sig_path)
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
            let opened = open_nofollow_file(&sig_path, OpenNofollowAccess::ReadOnly, 0)
                .map_err(|e| IntegrationError::PluginBinaryUntrusted(e.to_string()))?;
            verify_open_file_trust(&opened, false)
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

            let mut cmd = build_pinned_command(&bin_path, pinned_file.as_deref());
            cmd.arg("--endpoint")
                .arg(&endpoint)
                .arg("--plugin-id")
                .arg(&plugin_id)
                .env_clear()
                .envs(collect_minimal_plugin_env())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

            apply_os_child_containment(&mut cmd, &limits)?;

            let mut child = cmd.spawn().map_err(|e| {
                IntegrationError::PluginTransport(format!("spawn {}: {e}", bin_path.display()))
            })?;
            let pid = child.id();

            #[cfg(windows)]
            let job = {
                use std::os::windows::io::AsHandle as _;
                let proc_limit = u32::try_from(limits.plugin_rlimit_nproc).unwrap_or(32);
                let job = grdr_peer_os::win_job::KillOnCloseJob::create_with_limits(
                    limits.plugin_rlimit_as_bytes,
                    proc_limit,
                )
                .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?;
                if let Err(err) = job.assign(child.as_handle()) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(IntegrationError::PluginSupervisor(err.to_string()));
                }
                job
            };

            let stream =
                match connect_peer_verified_ipc(&mut child, pid, &addr, startup_timeout, &limits)
                    .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(err);
                    }
                };
            Ok(SpawnedPluginProcess {
                process: Box::new(ServerChildProcess {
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

fn build_pinned_command(bin_path: &Path, pinned_file: Option<&File>) -> Command {
    #[cfg(target_os = "linux")]
    if let Some(file) = pinned_file {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::process::CommandExt as _;
        let fd_path = std::path::PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        if fd_path.exists() {
            let mut cmd = Command::new(&fd_path);
            cmd.arg0(bin_path);
            return cmd;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pinned_file;
    Command::new(bin_path)
}

fn apply_os_child_containment(
    cmd: &mut Command,
    limits: &ServerIntegrationsLimits,
) -> Result<(), IntegrationError> {
    install_child_containment(
        cmd,
        ChildProcessLimits {
            memory_bytes: limits.plugin_rlimit_as_bytes,
            cpu_secs: limits.plugin_rlimit_cpu_secs,
            nofile: limits.plugin_rlimit_nofile,
            nproc: limits.plugin_rlimit_nproc,
            unshare_network: true,
        },
    )
    .map_err(|e| IntegrationError::PluginSupervisor(format!("child containment: {e}")))?;
    #[cfg(target_os = "linux")]
    install_linux_sandbox_pre_exec(cmd)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_linux_sandbox_pre_exec(cmd: &mut Command) -> Result<(), IntegrationError> {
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
    install_linux_pre_exec(
        cmd,
        ChildPrivilegeStep::DropCapabilities,
        None,
        Vec::new(),
        Vec::new(),
        false,
        false,
        Some(seccomp),
        None,
        None,
    )
    .map_err(|e| IntegrationError::PluginSupervisor(format!("linux sandbox pre_exec: {e}")))
}

fn build_and_validate_endpoint(endpoint: &str) -> Result<LocalEndpointAddress, IntegrationError> {
    #[cfg(unix)]
    let addr = LocalEndpointAddress::UnixSocket {
        path: std::path::PathBuf::from(endpoint),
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
    use grdr_peer_os::fs_open::{open_nofollow_dir, verify_open_dir_trust};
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
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(IntegrationError::PluginTransport(format!(
                "refusing non-socket path at {}",
                sock_path.display()
            )));
        }
        if !meta.file_type().is_socket() {
            return Err(IntegrationError::PluginTransport(format!(
                "refusing existing non-socket file at {}",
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
                    .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
                    if server_claims.pid != expected_pid || server_claims.peer_sid != my_sid {
                        return Err(IntegrationError::PluginTransport(format!(
                            "named pipe peer mismatch: pid={} expected={expected_pid}",
                            server_claims.pid
                        )));
                    }
                    return Ok(bridge_windows_pipe_async(link, limits));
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
fn unix_connect_stamp() -> Result<grdr_peer_os::unix_peer::UnixConnectStamp, IntegrationError> {
    use grdr_os_clock::{Clock as _, SystemClock};

    let clock = SystemClock::new();
    let boot_uptime = clock
        .boot_uptime()
        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
    let boot_uptime_ms = u64::try_from(boot_uptime.as_millis())
        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
    let wall_now = clock
        .now_wall()
        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
    let wall_unix_us = u64::try_from(wall_now.as_microsecond())
        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?;
    Ok(grdr_peer_os::unix_peer::UnixConnectStamp {
        boot_uptime_ms,
        wall_unix_us,
    })
}

#[cfg(windows)]
fn bridge_windows_pipe_async(
    link: grdr_ipc_os::windows_pipe::WindowsNamedPipeLink,
    limits: &ServerIntegrationsLimits,
) -> Box<dyn AsyncReadWrite> {
    let link = Arc::new(link);
    let (client_end, bridge_end) =
        tokio::io::duplex(limits.plugin_ipc_duplex_buffer_bytes.max(4_096));
    let stop = Arc::new(AtomicBool::new(false));
    let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_end);
    let chunk_bytes = limits.plugin_ipc_io_chunk_bytes.max(1);
    let read_dl = IpcDeadline::from_millis_capped(
        limits.plugin_ipc_connect_attempt_timeout_ms,
        limits.plugin_startup_timeout_ms,
    );
    let write_dl = IpcDeadline::from_millis_capped(
        limits.plugin_ipc_pipe_write_timeout_ms,
        limits.plugin_rpc_timeout_ms.saturating_mul(2),
    );
    let link_r = Arc::clone(&link);
    let stop_r = Arc::clone(&stop);
    tokio::task::spawn_blocking(move || {
        let handle = tokio::runtime::Handle::current();
        let mut buf = vec![0u8; chunk_bytes];
        while !stop_r.load(Ordering::Acquire) {
            match link_r.read_chunk_overlapped(&mut buf, read_dl) {
                Ok(0) => break,
                Ok(n) => {
                    let Some(slice) = buf.get(..n) else {
                        break;
                    };
                    if handle.block_on(bridge_wr.write_all(slice)).is_err() {
                        break;
                    }
                    let _ = handle.block_on(bridge_wr.flush());
                }
                Err(grdr_ipc_os::IpcError::DeadlineExceeded { .. }) => continue,
                Err(_) => break,
            }
        }
    });
    let link_w = Arc::clone(&link);
    let stop_w = Arc::clone(&stop);
    tokio::task::spawn_blocking(move || {
        let handle = tokio::runtime::Handle::current();
        let mut buf = vec![0u8; chunk_bytes];
        while !stop_w.load(Ordering::Acquire) {
            match handle.block_on(bridge_rd.read(&mut buf)) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let Some(slice) = buf.get(..n) else {
                        break;
                    };
                    if link_w.write_all_overlapped(slice, write_dl).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Box::new(DuplexStopGuard {
        stream: client_end,
        stop,
        link,
    })
}
