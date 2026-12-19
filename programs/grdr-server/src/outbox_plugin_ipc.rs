// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Peer-checked local IPC transport (`grdr-ipc-os` Unix domain socket / Windows named pipe) for plugins.

#[cfg(unix)]
use std::path::Path;
#[cfg(windows)]
use std::pin::Pin;
use std::process::Child;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use grdr_integrations::IntegrationError;
use grdr_integrations::plugin_host::AsyncReadWrite;
use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::endpoint::{TargetOsKind, validate_endpoint_address};
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
#[cfg(unix)]
use grdr_peer_os::fs_open::check_no_ancestor_symlinks;
use grdr_schema::limits::ServerIntegrationsLimits;
#[cfg(windows)]
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;
#[cfg(windows)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

#[cfg(windows)]
struct DuplexStopGuard {
    stream: DuplexStream,
    stop: Arc<AtomicBool>,
    link: Arc<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>,
}

#[cfg(windows)]
impl Drop for DuplexStopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.link.cancel_pending_io();
    }
}

#[cfg(windows)]
impl AsyncRead for DuplexStopGuard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

#[cfg(windows)]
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
        self.link.cancel_pending_io();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(super) fn build_and_validate_endpoint(
    endpoint: &str,
) -> Result<LocalEndpointAddress, IntegrationError> {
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
pub(super) fn cleanup_trusted_unix_socket(endpoint: &str) -> Result<(), IntegrationError> {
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

#[cfg(any(windows, test))]
pub(crate) fn format_windows_pipe_peer_error(
    expected_pid: u32,
    err: &grdr_peer_os::PeerError,
) -> IntegrationError {
    if matches!(err, grdr_peer_os::PeerError::ServerForeign) {
        return IntegrationError::PluginTransport(format!(
            "named pipe owner SID does not match process user SID for plugin pid {expected_pid}: \
             explicitly pin SDDL owner `O:<user_sid>` when creating the pipe \
             (elevated Windows tokens otherwise default pipe owner to BUILTIN\\Administrators): {err}"
        ));
    }
    IntegrationError::PluginTransport(err.to_string())
}

#[cfg(any(windows, test))]
pub(crate) fn format_windows_pipe_sid_mismatch(
    expected_pid: u32,
    server_pid: u32,
) -> IntegrationError {
    IntegrationError::PluginTransport(format!(
        "named pipe peer mismatch: pid={server_pid} expected={expected_pid} \
         (plugin pipe must belong to the same user SID with `O:<user_sid>`)"
    ))
}

pub fn validate_and_build_endpoint(
    endpoint: &str,
) -> Result<LocalEndpointAddress, IntegrationError> {
    build_and_validate_endpoint(endpoint)
}

pub async fn connect_peer_verified_plugin_ipc(
    child: &mut Child,
    expected_pid: u32,
    addr: &LocalEndpointAddress,
    startup_timeout: Duration,
    limits: &ServerIntegrationsLimits,
) -> Result<Box<dyn AsyncReadWrite>, IntegrationError> {
    connect_peer_verified_ipc(child, expected_pid, addr, startup_timeout, limits).await
}

pub(super) async fn connect_peer_verified_ipc(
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
                    .map_err(|e| format_windows_pipe_peer_error(expected_pid, &e))?;
                    if server_claims.pid != expected_pid || server_claims.peer_sid != my_sid {
                        return Err(format_windows_pipe_sid_mismatch(
                            expected_pid,
                            server_claims.pid,
                        ));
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
pub fn bridge_windows_pipe_link_async(
    link: grdr_ipc_os::windows_pipe::WindowsNamedPipeLink,
    limits: &ServerIntegrationsLimits,
) -> Box<dyn AsyncReadWrite> {
    bridge_windows_pipe_async(link, limits)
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
