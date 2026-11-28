// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Validated adoption of inherited systemd Unix listening socket descriptors.

use crate::PeerError;

#[cfg(unix)]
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

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn adopts_listening_unix_socket_and_rejects_invalid_descriptors() {
        use super::adopt_unix_listener_fd;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

        assert!(adopt_unix_listener_fd(0).is_err());
        assert!(adopt_unix_listener_fd(2).is_err());

        let (stream_a, stream_b) = UnixStream::pair().expect("pair");
        let stream_fd = stream_a.into_raw_fd();
        assert!(adopt_unix_listener_fd(stream_fd).is_err());
        // SAFETY: `stream_fd` was rejected before ownership transfer; close once.
        unsafe { libc::close(stream_fd) };
        drop(stream_b);

        let dgram = UnixDatagram::unbound().expect("dgram");
        let dgram_fd = dgram.into_raw_fd();
        assert!(adopt_unix_listener_fd(dgram_fd).is_err());
        // SAFETY: `dgram_fd` was rejected before ownership transfer; close once.
        unsafe { libc::close(dgram_fd) };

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
