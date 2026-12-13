// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The kernel-reported user and group of a Unix socket peer (`SO_PEERCRED` on Linux,
//! `getpeereid` elsewhere).

use crate::PeerError;

/// The effective user and group of a Unix socket peer, and nothing else. Unlike
/// `read_unix_socket_peer` it needs no view of the peer's process, so it works when the peer
/// runs in another PID namespace, such as a container in the same pod.
#[cfg(unix)]
pub fn read_unix_socket_peer_ids(fd: std::os::fd::BorrowedFd<'_>) -> Result<(u32, u32), PeerError> {
    use std::os::fd::AsRawFd;
    platform_peer_ids(fd.as_raw_fd())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "SO_PEERCRED FFI")]
fn platform_peer_ids(raw_fd: libc::c_int) -> Result<(u32, u32), PeerError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let expected_len = std::mem::size_of::<libc::ucred>();
    let mut len = u32::try_from(expected_len).unwrap_or(0);
    // SAFETY: `cred` points to stack storage of exact `socklen_t` size for `SOL_SOCKET` `SO_PEERCRED`.
    let rc = unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0
        || usize::try_from(len).ok() != Some(expected_len)
        || cred.uid == u32::MAX
        || cred.gid == u32::MAX
    {
        return Err(PeerError::Unverifiable(format!(
            "SO_PEERCRED failed or returned invalid credentials: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok((cred.uid, cred.gid))
}

#[cfg(all(unix, not(target_os = "linux")))]
#[allow(unsafe_code, reason = "getpeereid FFI")]
fn platform_peer_ids(raw_fd: libc::c_int) -> Result<(u32, u32), PeerError> {
    let mut uid: libc::uid_t = libc::uid_t::MAX;
    let mut gid: libc::gid_t = libc::gid_t::MAX;
    // SAFETY: valid pointers to stack `uid_t` and `gid_t` for `getpeereid`.
    let rc = unsafe { libc::getpeereid(raw_fd, &mut uid, &mut gid) };
    if rc != 0 || uid == libc::uid_t::MAX || gid == libc::gid_t::MAX {
        return Err(PeerError::Unverifiable(format!(
            "getpeereid failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok((uid, gid))
}
