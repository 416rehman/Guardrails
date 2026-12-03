// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use crate::SensorError;

#[cfg(target_os = "linux")]
const SECCOMP_IOC_TYPE: u32 = b'!' as u32;
#[cfg(target_os = "linux")]
const MAX_SCM_RIGHTS_FDS: usize = 4;

#[cfg(target_os = "linux")]
#[repr(C)]
struct AlignedCmsgBuf<const N: usize> {
    _align: [libc::cmsghdr; 0],
    bytes: [u8; N],
}

#[cfg(target_os = "linux")]
pub(crate) const fn seccomp_ioc(dir: u32, nr: u32, size: usize) -> libc::Ioctl {
    let val = (dir << 30) | ((size as u32) << 16) | (SECCOMP_IOC_TYPE << 8) | nr;
    val as libc::Ioctl
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "send notify fd over UNIX domain socket using SCM_RIGHTS cmsg"
)]
pub fn send_fd_scm_rights(sock_fd: i32, fd_to_send: i32) -> Result<(), SensorError> {
    if sock_fd < 0 || fd_to_send < 0 {
        return Err(SensorError::KernelProbe {
            path: "scm_rights".into(),
            detail: "cannot transfer negative file descriptor".into(),
        });
    }
    let mut byte = [0x47u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    const SPACE: usize = {
        // SAFETY: CMSG_SPACE computes exact stack cmsg allocation for one c_int fd.
        unsafe { libc::CMSG_SPACE(core::mem::size_of::<libc::c_int>() as u32) }
    } as usize;
    let mut cmsg_buf = AlignedCmsgBuf {
        _align: [],
        bytes: [0u8; SPACE],
    };
    // SAFETY: zeroed msghdr struct populated immediately with initialized iovec and cmsg buffer.
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.bytes.as_mut_ptr().cast();
    msg.msg_controllen = SPACE as _;
    // SAFETY: msg_control has length CMSG_SPACE(size_of::<c_int>()), yielding aligned cmsghdr.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if cmsg.is_null() {
        return Err(SensorError::KernelProbe {
            path: "scm_rights".into(),
            detail: "CMSG_FIRSTHDR returned null".into(),
        });
    }
    // SAFETY: cmsg points within aligned cmsg_buf; writes SOL_SOCKET/SCM_RIGHTS header and c_int payload.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(core::mem::size_of::<libc::c_int>() as u32) as _;
        core::ptr::copy_nonoverlapping(
            (&raw const fd_to_send).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            core::mem::size_of::<libc::c_int>(),
        );
    }
    // SAFETY: msg points strictly to stack buffers alive across sendmsg.
    let sent = unsafe { libc::sendmsg(sock_fd, &raw const msg, 0) };
    if sent < 0 {
        return Err(SensorError::KernelProbe {
            path: "scm_rights".into(),
            detail: format!(
                "sendmsg SCM_RIGHTS failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn send_fd_scm_rights(_sock_fd: i32, _fd_to_send: i32) -> Result<(), SensorError> {
    Err(SensorError::KernelProbe {
        path: "scm_rights".into(),
        detail: "SCM_RIGHTS unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "receive seccomp notify fd over UNIX domain socket using SCM_RIGHTS + MSG_CMSG_CLOEXEC"
)]
pub fn recv_fd_scm_rights(sock_fd: i32) -> Result<i32, SensorError> {
    if sock_fd < 0 {
        return Err(SensorError::KernelProbe {
            path: "scm_rights".into(),
            detail: "cannot recv on negative socket fd".into(),
        });
    }
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    const SPACE: usize = {
        let fd_bytes = core::mem::size_of::<libc::c_int>().saturating_mul(MAX_SCM_RIGHTS_FDS);
        // SAFETY: CMSG_SPACE computes exact buffer size for up to MAX_SCM_RIGHTS_FDS descriptors.
        unsafe { libc::CMSG_SPACE(fd_bytes as u32) }
    } as usize;
    let mut cmsg_buf = AlignedCmsgBuf {
        _align: [],
        bytes: [0u8; SPACE],
    };
    // SAFETY: zeroed msghdr pointing to valid iovec and cmsg_buf.
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.bytes.as_mut_ptr().cast();
    msg.msg_controllen = SPACE as _;
    // SAFETY: recvmsg populates iov and cmsg_buf with MSG_CMSG_CLOEXEC set.
    let n = unsafe { libc::recvmsg(sock_fd, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return Err(SensorError::KernelProbe {
            path: "scm_rights".into(),
            detail: format!(
                "recvmsg SCM_RIGHTS failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    // SAFETY: msg points to populated stack msghdr returned by recvmsg.
    let mut fds = unsafe { collect_scm_rights_fds(&raw const msg) };
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        close_all_fds(&fds);
        return Err(SensorError::KernelProbe {
            path: "scm_rights".into(),
            detail: "SCM_RIGHTS control buffer truncated (MSG_CTRUNC)".into(),
        });
    }
    if fds.is_empty() {
        return Err(SensorError::KernelProbe {
            path: "scm_rights".into(),
            detail: "no file descriptor received via SCM_RIGHTS".into(),
        });
    }
    let primary = fds.remove(0);
    close_all_fds(&fds);
    Ok(primary)
}

/// # Safety
/// `msg` must point to an initialized `libc::msghdr` whose `msg_control` buffer has length `msg.msg_controllen`
/// populated by `recvmsg` and remains valid for the duration of this call.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "extract received SCM_RIGHTS file descriptors cleanly"
)]
unsafe fn collect_scm_rights_fds(msg: *const libc::msghdr) -> Vec<i32> {
    let mut out = Vec::new();
    let fd_size = core::mem::size_of::<libc::c_int>();
    // SAFETY: CMSG_LEN(0) computes constant header offset.
    let base_len = unsafe { libc::CMSG_LEN(0) } as usize;
    // SAFETY: caller guarantees msg points to populated msghdr.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        // SAFETY: cmsg is within msg_control bounds per kernel recvmsg contract.
        let (level, ty, len) = unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
        #[allow(
            clippy::unnecessary_cast,
            reason = "cmsghdr::cmsg_len is size_t on glibc and u32 on musl"
        )]
        let cmsg_len_bytes = len as usize;
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS && cmsg_len_bytes > base_len {
            let count = cmsg_len_bytes
                .saturating_sub(base_len)
                .checked_div(fd_size)
                .unwrap_or(0);
            // SAFETY: cmsg_len_bytes >= base_len + count * fd_size guarantees CMSG_DATA contains count c_int descriptors.
            unsafe {
                push_cmsg_fds(cmsg, count, fd_size, &mut out);
            }
        }
        // SAFETY: advances to next cmsg header within msg_controllen.
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
    out
}

/// # Safety
/// `cmsg` must be a valid non-null `SOL_SOCKET`/`SCM_RIGHTS` control message header whose data payload
/// holds at least `count * fd_size` initialized bytes (`fd_size == size_of::<libc::c_int>()`).
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "read c_int file descriptors from aligned SCM_RIGHTS payload"
)]
unsafe fn push_cmsg_fds(
    cmsg: *const libc::cmsghdr,
    count: usize,
    fd_size: usize,
    out: &mut Vec<i32>,
) {
    for idx in 0..count {
        let mut fd = -1i32;
        let byte_off = idx.saturating_mul(fd_size);
        // SAFETY: byte_off + fd_size lies inside validated SCM_RIGHTS cmsg payload.
        unsafe {
            let src = libc::CMSG_DATA(cmsg).add(byte_off);
            core::ptr::copy_nonoverlapping(src, (&raw mut fd).cast::<u8>(), fd_size);
        }
        if fd >= 0 {
            out.push(fd);
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "close unneeded or truncated SCM_RIGHTS descriptors"
)]
fn close_all_fds(fds: &[i32]) {
    for &fd in fds {
        if fd >= 0 {
            // SAFETY: fd came from kernel SCM_RIGHTS and is uniquely owned here.
            unsafe {
                libc::close(fd);
            }
        }
    }
}

#[cfg(all(target_os = "linux", test))]
pub(crate) fn close_scm_fd_for_test(fd: i32) {
    close_all_fds(&[fd]);
}

#[cfg(not(target_os = "linux"))]
pub fn recv_fd_scm_rights(_sock_fd: i32) -> Result<i32, SensorError> {
    Err(SensorError::KernelProbe {
        path: "scm_rights".into(),
        detail: "SCM_RIGHTS unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "open pidfd and copy target descriptor safely after seccomp NOTIF_ID_VALID check"
)]
pub fn inspect_target_fd_with_pidfd(
    notify_fd: i32,
    notif_id: u64,
    pid: u32,
    target_fd: i32,
) -> Result<String, SensorError> {
    if !notif_id_valid(notify_fd, notif_id) {
        return Err(SensorError::KernelProbe {
            path: "seccomp_unotify".into(),
            detail: "notification id invalidated before pidfd_getfd (TOCTOU guard)".into(),
        });
    }
    // SAFETY: SYS_pidfd_open opens pidfd for integer pid without memory pointers.
    let pidfd_raw = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            libc::c_long::from(pid),
            0 as libc::c_long,
        )
    };
    if pidfd_raw < 0 {
        return Err(SensorError::KernelProbe {
            path: "pidfd_open".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    let Ok(pidfd) = i32::try_from(pidfd_raw) else {
        return Err(SensorError::KernelProbe {
            path: "pidfd_open".into(),
            detail: "pidfd descriptor overflow".into(),
        });
    };
    // SAFETY: SYS_pidfd_getfd duplicates target_fd from valid pidfd with flags=0.
    let dup_raw = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd,
            libc::c_long::from(pidfd),
            libc::c_long::from(target_fd),
            0 as libc::c_long,
        )
    };
    // SAFETY: pidfd is closed immediately whether pidfd_getfd succeeded or failed.
    unsafe {
        libc::close(pidfd);
    }
    if dup_raw < 0 {
        return Err(SensorError::KernelProbe {
            path: "pidfd_getfd".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    let Ok(dup_fd) = i32::try_from(dup_raw) else {
        return Err(SensorError::KernelProbe {
            path: "pidfd_getfd".into(),
            detail: "duplicated fd overflow".into(),
        });
    };
    let link_res = std::fs::read_link(format!("/proc/self/fd/{dup_fd}"));
    // SAFETY: dup_fd is closed immediately after resolving its /proc/self/fd symlink target.
    unsafe {
        libc::close(dup_fd);
    }
    let path = link_res
        .map_err(|err| SensorError::KernelProbe {
            path: "pidfd_getfd".into(),
            detail: format!("resolve copied fd path: {err}"),
        })?
        .display()
        .to_string();
    if !notif_id_valid(notify_fd, notif_id) {
        return Err(SensorError::KernelProbe {
            path: "seccomp_unotify".into(),
            detail: "notification id expired during pidfd_getfd inspection".into(),
        });
    }
    Ok(path)
}

#[cfg(not(target_os = "linux"))]
pub fn inspect_target_fd_with_pidfd(
    _notify_fd: i32,
    _notif_id: u64,
    _pid: u32,
    _target_fd: i32,
) -> Result<String, SensorError> {
    Err(SensorError::KernelProbe {
        path: "pidfd_getfd".into(),
        detail: "pidfd_getfd unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "verify seccomp notification cookie remains active via NOTIF_ID_VALID ioctl"
)]
pub fn notif_id_valid(notify_fd: i32, mut notif_id: u64) -> bool {
    let req = seccomp_ioc(1, 2, core::mem::size_of::<u64>());
    // SAFETY: passes stack u64 notif_id pointer to SECCOMP_IOCTL_NOTIF_ID_VALID.
    unsafe { libc::ioctl(notify_fd, req, &raw mut notif_id) == 0 }
}

#[cfg(not(target_os = "linux"))]
pub fn notif_id_valid(_notify_fd: i32, _notif_id: u64) -> bool {
    false
}
