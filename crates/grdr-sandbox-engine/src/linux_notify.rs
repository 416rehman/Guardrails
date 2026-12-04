// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The child half of a launch that owns a seccomp listener. It runs between fork and exec, so it
//! allocates nothing and uses only system calls: install the notify filter with a new listener,
//! hand the listener descriptor to the supervisor over the caller's socketpair, close it.

use crate::linux_seccomp::BpfFilterInsn;

/// The notify filter and the socket that carries its listener descriptor to the supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyInstall {
    pub insns: Vec<BpfFilterInsn>,
    pub socket_fd: i32,
}

#[cfg(target_os = "linux")]
const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
#[cfg(target_os = "linux")]
const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_long = 1 << 3;
#[cfg(target_os = "linux")]
const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: libc::c_long = 1 << 5;
#[cfg(target_os = "linux")]
const CONTROL_WORDS: usize = 4;

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "seccomp(2) installs the notify filter with a new listener in the forked child"
)]
fn new_listener(prog: &libc::sock_fprog, flags: libc::c_long) -> std::io::Result<libc::c_int> {
    // SAFETY: `prog` points to a live sock_fprog whose filter array outlives the call, and the
    // arguments match seccomp(SECCOMP_SET_MODE_FILTER, flags, prog).
    let listener = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            flags,
            std::ptr::from_ref(prog),
        )
    };
    libc::c_int::try_from(listener)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(std::io::Error::last_os_error)
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "sendmsg with SCM_RIGHTS passes the listener descriptor, built on the stack"
)]
fn send_listener(socket_fd: libc::c_int, listener: libc::c_int) -> std::io::Result<()> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut control = [0u64; CONTROL_WORDS];
    // SAFETY: an all-zero msghdr is valid and is filled in before use.
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE is arithmetic on the size of one c_int.
    msg.msg_controllen =
        unsafe { libc::CMSG_SPACE(core::mem::size_of::<libc::c_int>() as u32) } as _;
    // SAFETY: msg_control holds CONTROL_WORDS aligned u64 words, which fit one SCM_RIGHTS header.
    let header = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if header.is_null() {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: `header` lies inside `control`, and its data area holds one c_int.
    unsafe {
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(core::mem::size_of::<libc::c_int>() as u32) as _;
        core::ptr::copy_nonoverlapping(
            (&raw const listener).cast::<u8>(),
            libc::CMSG_DATA(header),
            core::mem::size_of::<libc::c_int>(),
        );
    }
    loop {
        // SAFETY: `msg` points at stack buffers that live across the call.
        let sent = unsafe { libc::sendmsg(socket_fd, &raw const msg, libc::MSG_NOSIGNAL) };
        if sent == 1 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if sent >= 0 || err.kind() != std::io::ErrorKind::Interrupted {
            return Err(if sent >= 0 {
                std::io::Error::from_raw_os_error(libc::EIO)
            } else {
                err
            });
        }
    }
}

/// Runs in the forked child. A kernel without `WAIT_KILLABLE_RECV` (before 5.19) answers EINVAL, so
/// the install retries without it; any other failure stops the launch.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "closes the listener descriptor this function received from the kernel"
)]
pub(crate) fn install_in_child(
    filters: &[libc::sock_filter],
    socket_fd: libc::c_int,
) -> std::io::Result<()> {
    let len = u16::try_from(filters.len())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let prog = libc::sock_fprog {
        len,
        filter: filters.as_ptr().cast_mut(),
    };
    let listener = match new_listener(
        &prog,
        SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
    ) {
        Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
            new_listener(&prog, SECCOMP_FILTER_FLAG_NEW_LISTENER)?
        }
        other => other?,
    };
    let sent = send_listener(socket_fd, listener);
    // SAFETY: `listener` is open and owned here; the supervisor holds its own copy after sendmsg.
    unsafe {
        libc::close(listener);
    }
    sent
}
