// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Validated adoption of inherited systemd Unix listening socket descriptors.

use crate::PeerError;

#[allow(
    unsafe_code,
    reason = "Validates inherited Unix domain listening socket fd before taking ownership"
)]
pub fn adopt_unix_listener_fd(
    raw_fd: libc::c_int,
) -> Result<std::os::unix::net::UnixListener, PeerError> {
    use std::os::fd::{FromRawFd, OwnedFd};

    if raw_fd < 3 {
        return Err(PeerError::PathUnsafe(format!(
            "refusing to adopt stdio descriptor fd {raw_fd}"
        )));
    }
    // SAFETY: `raw_fd >= 3`; `FD_CLOEXEC` prevents leaking across child spawns.
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(PeerError::Unverifiable(format!(
            "fcntl(FD_CLOEXEC) failed for fd {raw_fd}: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: zeroed stack `libc::stat` filled by `fstat`.
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid writable pointer to stack `libc::stat`.
    if unsafe { libc::fstat(raw_fd, &mut stat_buf) } != 0 {
        return Err(PeerError::Unverifiable(format!(
            "fstat failed for fd {raw_fd}: {}",
            std::io::Error::last_os_error()
        )));
    }
    if (stat_buf.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(PeerError::PathUnsafe(format!(
            "inherited fd {raw_fd} is not a socket"
        )));
    }

    // SAFETY: zeroed `sockaddr_storage` sized for `getsockname`.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len =
        libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>()).unwrap_or(0);
    // SAFETY: `addr` is writable storage of size `addr_len`.
    if unsafe {
        libc::getsockname(
            raw_fd,
            (&raw mut addr).cast::<libc::sockaddr>(),
            &mut addr_len,
        )
    } != 0
    {
        return Err(PeerError::Unverifiable(format!(
            "getsockname failed for fd {raw_fd}: {}",
            std::io::Error::last_os_error()
        )));
    }
    if i32::from(addr.ss_family) != libc::AF_UNIX {
        return Err(PeerError::PathUnsafe(format!(
            "inherited fd {raw_fd} family is not AF_UNIX"
        )));
    }

    let mut sock_type: libc::c_int = 0;
    let mut sock_type_len =
        libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(0);
    // SAFETY: `sock_type` points to stack `c_int`.
    if unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut sock_type).cast::<libc::c_void>(),
            &mut sock_type_len,
        )
    } != 0
        || sock_type != libc::SOCK_STREAM
    {
        return Err(PeerError::PathUnsafe(format!(
            "inherited fd {raw_fd} is not a stream socket"
        )));
    }

    let mut accept_conn: libc::c_int = 0;
    let mut accept_len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(0);
    // SAFETY: `accept_conn` points to stack `c_int`.
    if unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&raw mut accept_conn).cast::<libc::c_void>(),
            &mut accept_len,
        )
    } != 0
        || accept_conn == 0
    {
        return Err(PeerError::PathUnsafe(format!(
            "inherited fd {raw_fd} is not in listening state"
        )));
    }

    // SAFETY: `raw_fd` passed `fstat`, `AF_UNIX`, `SOCK_STREAM`, and `SO_ACCEPTCONN` validation.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    Ok(std::os::unix::net::UnixListener::from(owned))
}

/// Validates an already-open AF_UNIX listening socket descriptor and clears `FD_CLOEXEC`
/// so a subsequent `execve` inherits it cleanly for zero-downtime handover.
#[allow(
    unsafe_code,
    reason = "Validates listening AF_UNIX descriptor and clears FD_CLOEXEC prior to execve"
)]
pub fn prepare_fd_for_exec(raw_fd: libc::c_int) -> Result<(), PeerError> {
    if raw_fd < 3 {
        return Err(PeerError::PathUnsafe(format!(
            "refusing to clear CLOEXEC on stdio descriptor fd {raw_fd}"
        )));
    }
    // SAFETY: `raw_fd >= 3`; `F_GETFD` queries descriptor flags without transfer of ownership.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(PeerError::Unverifiable(format!(
            "fcntl(F_GETFD) failed for fd {raw_fd}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: zeroed `libc::stat` initialized by `fstat`.
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid writable stack `libc::stat`.
    if unsafe { libc::fstat(raw_fd, &mut stat_buf) } != 0
        || (stat_buf.st_mode & libc::S_IFMT) != libc::S_IFSOCK
    {
        return Err(PeerError::PathUnsafe(format!(
            "fd {raw_fd} is not an open socket eligible for handover"
        )));
    }
    // SAFETY: clears `FD_CLOEXEC` only so the socket stays open across `execve`.
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } != 0 {
        return Err(PeerError::Unverifiable(format!(
            "fcntl(F_SETFD, ~FD_CLOEXEC) failed for fd {raw_fd}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Relocates and uncloaks listening `AF_UNIX` descriptors onto consecutive `3..3+N` slots
/// ready for `LISTEN_FDS` / `LISTEN_FDNAMES` / `LISTEN_PID` inheritance across `execve`.
#[allow(
    unsafe_code,
    reason = "Relocates and uncloaks listening AF_UNIX descriptors onto 3..3+N for socket handover across exec"
)]
pub fn prepare_listeners_for_exec(
    listeners: Vec<(String, std::os::unix::net::UnixListener)>,
) -> Result<(Vec<std::os::fd::OwnedFd>, String), PeerError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    if listeners.is_empty() {
        return Ok((Vec::new(), String::new()));
    }
    let count_i32 = i32::try_from(listeners.len())
        .map_err(|_| PeerError::Unverifiable("too many listeners for handover".to_owned()))?;
    let min_temp_fd = 3i32.saturating_add(count_i32);

    let mut names = Vec::with_capacity(listeners.len());
    let mut temp_fds = Vec::with_capacity(listeners.len());
    for (name, listener) in listeners {
        if name.trim().is_empty() || name.contains(':') {
            return Err(PeerError::PathUnsafe(format!(
                "invalid LISTEN_FDNAMES component `{name}`"
            )));
        }
        let owned = OwnedFd::from(listener);
        prepare_fd_for_exec(owned.as_raw_fd())?;
        // SAFETY: `owned` is a validated listening socket fd; duplicate above target range `3..min_temp_fd`.
        let temp_raw =
            unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_temp_fd) };
        if temp_raw < 0 {
            return Err(PeerError::Unverifiable(format!(
                "fcntl(F_DUPFD_CLOEXEC) failed during listener handover: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `temp_raw` is a fresh owned fd returned by `fcntl`.
        let temp_owned = unsafe { OwnedFd::from_raw_fd(temp_raw) };
        names.push(name);
        temp_fds.push(temp_owned);
        drop(owned);
    }

    let mut kept_fds = Vec::with_capacity(temp_fds.len());
    for (idx, temp_fd) in temp_fds.into_iter().enumerate() {
        let offset = i32::try_from(idx)
            .map_err(|_| PeerError::Unverifiable("listener index overflow".to_owned()))?;
        let target_fd = 3i32.saturating_add(offset);
        // SAFETY: `temp_fd` is `>= min_temp_fd`, disjoint from `target_fd` (`3..min_temp_fd`), and `dup2` clears `FD_CLOEXEC`.
        if unsafe { libc::dup2(temp_fd.as_raw_fd(), target_fd) } != target_fd {
            return Err(PeerError::Unverifiable(format!(
                "dup2 to handover fd {target_fd} failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        prepare_fd_for_exec(target_fd)?;
        // SAFETY: `target_fd` was just created/replaced by `dup2` and verified non-CLOEXEC.
        kept_fds.push(unsafe { OwnedFd::from_raw_fd(target_fd) });
    }
    Ok((kept_fds, names.join(":")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn adopts_listening_unix_socket_and_rejects_invalid_descriptors() {
        use super::adopt_unix_listener_fd;
        use std::os::fd::{AsRawFd, IntoRawFd};
        use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

        assert!(adopt_unix_listener_fd(0).is_err());
        assert!(adopt_unix_listener_fd(2).is_err());

        let (stream_a, stream_b) = UnixStream::pair().expect("pair");
        assert!(adopt_unix_listener_fd(stream_a.as_raw_fd()).is_err());
        drop(stream_a);
        drop(stream_b);

        let dgram = UnixDatagram::unbound().expect("dgram");
        assert!(adopt_unix_listener_fd(dgram.as_raw_fd()).is_err());
        drop(dgram);

        let dir = std::env::temp_dir().join(format!("grdr-adopt-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("adopt.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind listener");
        let raw_fd = listener.into_raw_fd();
        let adopted = adopt_unix_listener_fd(raw_fd).expect("adopt valid listening socket");
        drop(adopted);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
