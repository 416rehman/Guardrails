// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OS-backed binary verification, process containment, and peer-checked `grdr-ipc-os`
//! transport for out-of-process gRPC plugins in `grdr-server`.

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
    AsyncReadWrite, PinnedPluginBinary, PluginPlatform, PluginProcessHandle, SpawnedPluginProcess,
    verify_plugin_binary_file,
};
use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
#[cfg(windows)]
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

pub(crate) struct ServerOsPluginPlatform {
    pub(crate) plugin_id: String,
}

struct ServerChildProcess {
    child: Child,
    pid: u32,
    #[cfg(windows)]
    _job: grdr_peer_os::win_job::KillOnCloseJob,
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

struct DuplexStopGuard {
    stream: DuplexStream,
    stop: Arc<AtomicBool>,
}

impl Drop for DuplexStopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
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
        let digest_hex = verify_plugin_binary_file(
            &mut file,
            path,
            expected_sha256,
            None,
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
        let endpoint = ipc_endpoint.to_owned();
        let plugin_id = self.plugin_id.clone();
        Box::pin(async move {
            #[cfg(unix)]
            if let Ok(meta) = std::fs::symlink_metadata(&endpoint)
                && !meta.is_dir()
            {
                let _ = std::fs::remove_file(&endpoint);
            }
            let mut cmd = Command::new(&bin_path);
            cmd.arg("--endpoint")
                .arg(&endpoint)
                .arg("--plugin-id")
                .arg(&plugin_id)
                .env_remove("GRDR_OPENBAO_TOKEN")
                .env_remove("GRDR_BOOTSTRAP_TOKEN")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut child = cmd.spawn().map_err(|e| {
                IntegrationError::PluginTransport(format!("spawn {}: {e}", bin_path.display()))
            })?;
            let pid = child.id();

            #[cfg(windows)]
            let job = {
                use std::os::windows::io::AsHandle as _;
                let job = grdr_peer_os::win_job::KillOnCloseJob::create()
                    .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?;
                job.assign(child.as_handle())
                    .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?;
                job
            };

            let stream = match connect_peer_verified_ipc(
                &mut child,
                pid,
                &endpoint,
                startup_timeout,
            )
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
                    #[cfg(windows)]
                    _job: job,
                }),
                stream,
            })
        })
    }
}

async fn connect_peer_verified_ipc(
    child: &mut Child,
    expected_pid: u32,
    endpoint: &str,
    startup_timeout: Duration,
) -> Result<Box<dyn AsyncReadWrite>, IntegrationError> {
    let deadline = Instant::now() + startup_timeout;
    let clock = FixedTimestampSource::new(Timestamp::now());
    #[cfg(unix)]
    let addr = LocalEndpointAddress::UnixSocket {
        path: std::path::PathBuf::from(endpoint),
    };
    #[cfg(windows)]
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: endpoint.to_owned(),
    };

    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(IntegrationError::PluginTransport(format!(
                "plugin exited during startup with status {status}"
            )));
        }
        let call_dl = IpcDeadline::from_millis_capped(250, 5_000);
        #[cfg(unix)]
        {
            use grdr_ipc_os::unix_domain::UnixDomainConnector;
            match UnixDomainConnector.connect(&addr, call_dl, &clock) {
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
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                Err(e) => return Err(IntegrationError::PluginTransport(e.to_string())),
            }
        }
        #[cfg(windows)]
        {
            use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
            let connector = WindowsNamedPipeConnector::default();
            match connector.connect(&addr, call_dl, &clock) {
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
                    return Ok(bridge_windows_pipe_async(link));
                }
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                Err(e) => return Err(IntegrationError::PluginTransport(e.to_string())),
            }
        }
    }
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
) -> Box<dyn AsyncReadWrite> {
    let link = Arc::new(link);
    let (client_end, bridge_end) = tokio::io::duplex(65_536);
    let stop = Arc::new(AtomicBool::new(false));
    let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_end);
    let link_r = Arc::clone(&link);
    let stop_r = Arc::clone(&stop);
    tokio::task::spawn_blocking(move || {
        let handle = tokio::runtime::Handle::current();
        let mut buf = [0u8; 16_384];
        let chunk_dl = IpcDeadline::from_millis_capped(200, 1_000);
        while !stop_r.load(Ordering::Acquire) {
            match link_r.read_chunk_overlapped(&mut buf, chunk_dl) {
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
        let mut buf = [0u8; 16_384];
        let write_dl = IpcDeadline::from_millis_capped(5_000, 10_000);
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
    })
}
