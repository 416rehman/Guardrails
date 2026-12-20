// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Non-blocking Unix domain socket connect bounded by an `Instant` deadline.

use std::os::fd::{FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;

use crate::IpcError;
use crate::unix_domain::UnixDomainLink;
#[cfg(not(target_os = "linux"))]
use crate::unix_domain_bind::set_fd_cloexec;
use grdr_wire::frame::IpcFrameError;

impl UnixDomainLink {
    pub fn write_all_raw_until(&mut self, data: &[u8], deadline: Instant) -> Result<(), IpcError> {
        self.write_all_cumulative_until(data, deadline)
            .map_err(map_frame_err_to_ipc)
    }

    pub fn read_exact_raw_until(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<(), IpcError> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let Some(chunk) = buf.get_mut(offset..) else {
                return Err(IpcError::Io("buffer offset out of bounds".to_owned()));
            };
            let n = self
                .read_chunk_cumulative(chunk, deadline)
                .map_err(map_frame_err_to_ipc)?;
            if n == 0 {
                return Err(IpcError::Io("unexpected EOF on IPC stream".to_owned()));
            }
            offset = offset.saturating_add(n);
        }
        Ok(())
    }
}

fn map_frame_err_to_ipc(err: IpcFrameError) -> IpcError {
    match err {
        IpcFrameError::TimedOut { timeout_ms } => IpcError::DeadlineExceeded { timeout_ms },
        other => IpcError::Io(other.to_string()),
    }
}

/// Connects to a Unix domain socket without blocking past `deadline`, returning a blocking
/// `UnixStream` with `FD_CLOEXEC` set.
#[allow(
    unsafe_code,
    reason = "Non-blocking AF_UNIX connect + poll requires libc FFI"
)]
pub fn connect_unix_deadline(path: &Path, deadline: Instant) -> Result<UnixStream, IpcError> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un is a plain C struct where zero-init is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let max_path = std::mem::size_of_val(&addr.sun_path);
    if bytes.is_empty() || bytes.len() >= max_path || bytes.contains(&0) {
        return Err(IpcError::InvalidAddress(format!(
            "invalid unix socket path length: {}",
            bytes.len()
        )));
    }
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(IpcError::DeadlineExceeded { timeout_ms: 0 });
    };
    let timeout_ms = u64::try_from(remaining.as_millis().max(1)).unwrap_or(u64::MAX);

    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    // SAFETY: creates a fresh AF_UNIX stream fd owned immediately by OwnedFd below.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, sock_type, 0) };
    if raw_fd < 0 {
        return Err(IpcError::Io(format!(
            "socket(AF_UNIX) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: raw_fd is a valid uniquely owned descriptor returned by libc::socket.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let stream = UnixStream::from(owned);
    #[cfg(not(target_os = "linux"))]
    {
        set_fd_cloexec(&stream)?;
        stream
            .set_nonblocking(true)
            .map_err(|err| IpcError::Io(format!("set nonblocking failed: {err}")))?;
    }

    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX)
        .map_err(|_| IpcError::Io("AF_UNIX family overflow".to_owned()))?;
    // SAFETY: checked bytes.len() < sun_path.len(), so trailing NUL remains in zeroed buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }
    let addr_len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_un>())
        .map_err(|_| IpcError::Io("sockaddr_un length overflow".to_owned()))?;

    use std::os::fd::AsRawFd as _;
    // SAFETY: stream holds a valid open socket fd and addr is initialized for addr_len bytes.
    let rc = unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error();
        if errno != Some(libc::EINPROGRESS) && errno != Some(libc::EAGAIN) {
            return Err(IpcError::Unavailable(format!("{}: {err}", path.display())));
        }
        wait_connect_writable(stream.as_raw_fd(), deadline, timeout_ms, path)?;
    }

    stream
        .set_nonblocking(false)
        .map_err(|err| IpcError::Io(format!("restore blocking mode failed: {err}")))?;
    Ok(stream)
}

#[allow(
    unsafe_code,
    reason = "poll + SO_ERROR check on non-blocking AF_UNIX connect"
)]
fn wait_connect_writable(
    fd: libc::c_int,
    deadline: Instant,
    initial_timeout_ms: u64,
    path: &Path,
) -> Result<(), IpcError> {
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(IpcError::DeadlineExceeded {
                timeout_ms: initial_timeout_ms,
            });
        };
        let wait_ms =
            libc::c_int::try_from(remaining.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: pfd points to a single valid pollfd entry on the stack.
        let prc = unsafe { libc::poll(&raw mut pfd, 1, wait_ms) };
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IpcError::Io(format!("poll connect failed: {err}")));
        }
        if prc == 0 {
            return Err(IpcError::DeadlineExceeded {
                timeout_ms: initial_timeout_ms,
            });
        }
        break;
    }

    let mut so_err: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|_| IpcError::Io("SO_ERROR length overflow".to_owned()))?;
    // SAFETY: valid socket fd and stack storage matching socklen_t.
    let grc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut so_err).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if grc != 0 {
        return Err(IpcError::Io(format!(
            "getsockopt(SO_ERROR) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if so_err != 0 {
        return Err(IpcError::Unavailable(format!(
            "{}: {}",
            path.display(),
            std::io::Error::from_raw_os_error(so_err)
        )));
    }
    Ok(())
}
