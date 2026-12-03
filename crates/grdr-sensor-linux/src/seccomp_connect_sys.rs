// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! The supervisor loop of a launched tree: receive the listener, wait on it, and answer each
//! notification. A `connect` is made here on a duplicate of the tree's socket. A `sendto` that
//! names a destination is sent here, from a copy of its buffer, because the destination is read
//! from the tree's memory and could change if the call were let through.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use crate::SensorError;
use crate::limits::sensor_limit_usize;
use crate::seccomp_broker::{
    SeccompBrokerStats, SeccompNotif, UnotifyPolicy, UnotifyVerdict, recv_fd_scm_rights,
    step_seccomp_unotify,
};
use crate::seccomp_connect::{
    ConnectPolicy, SOCKADDR_MAX_LEN, check_connect_target, parse_sockaddr,
};
use crate::seccomp_tree::{
    Destination, duplicate_target_fd, read_target_memory, resolve_destination,
};

const POLL_IDLE_MS: libc::c_int = 250;
const SUCCESSIVE_ERRORS_MAX: u32 = 16;

enum ListenerState {
    Ready,
    Closed,
    Idle,
}

fn probe_error(path: &str, detail: impl std::fmt::Display) -> SensorError {
    SensorError::KernelProbe {
        path: path.to_string(),
        detail: detail.to_string(),
    }
}

fn errno_of(err: &std::io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EIO)
}

#[allow(
    unsafe_code,
    reason = "poll(2) over the one listener descriptor this call borrows"
)]
fn wait_listener(listener: RawFd) -> Result<ListenerState, SensorError> {
    let mut entry = libc::pollfd {
        fd: listener,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `entry` is one initialised pollfd that lives for the whole call.
    let ready = unsafe { libc::poll(&raw mut entry, 1, POLL_IDLE_MS) };
    if ready < 0 {
        let err = std::io::Error::last_os_error();
        return if err.kind() == std::io::ErrorKind::Interrupted {
            Ok(ListenerState::Idle)
        } else {
            Err(probe_error("seccomp_listener_poll", err))
        };
    }
    Ok(match (ready, entry.revents) {
        (0, _) => ListenerState::Idle,
        (_, revents) if revents & libc::POLLIN != 0 => ListenerState::Ready,
        _ => ListenerState::Closed,
    })
}

#[allow(
    unsafe_code,
    reason = "connect(2) on the duplicated socket with the supervisor's own address bytes"
)]
fn emulate_connect(
    listener: RawFd,
    notif: &SeccompNotif,
    target_fd: i32,
    destination: &Destination,
) -> UnotifyVerdict {
    let Ok(len) = libc::socklen_t::try_from(destination.sockaddr.len()) else {
        return UnotifyVerdict::DenyErrno(libc::EINVAL);
    };
    let socket = match duplicate_target_fd(listener, notif, target_fd) {
        Ok(socket) => socket,
        Err(errno) => return UnotifyVerdict::DenyErrno(errno),
    };
    // SAFETY: the address holds `len` initialised bytes of a sockaddr, and `socket` is an open
    // descriptor this function owns.
    let status = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            destination.sockaddr.as_ptr().cast(),
            len,
        )
    };
    if status == 0 {
        UnotifyVerdict::ReturnValue(0)
    } else {
        UnotifyVerdict::DenyErrno(errno_of(&std::io::Error::last_os_error()))
    }
}

#[allow(
    unsafe_code,
    reason = "sendto(2) on the duplicated socket with the supervisor's own buffer and address bytes"
)]
fn emulate_sendto(
    listener: RawFd,
    notif: &SeccompNotif,
    target_fd: i32,
    payload: &[u8],
    flags: libc::c_int,
    destination: &Destination,
) -> UnotifyVerdict {
    let Ok(len) = libc::socklen_t::try_from(destination.sockaddr.len()) else {
        return UnotifyVerdict::DenyErrno(libc::EINVAL);
    };
    let socket = match duplicate_target_fd(listener, notif, target_fd) {
        Ok(socket) => socket,
        Err(errno) => return UnotifyVerdict::DenyErrno(errno),
    };
    // SAFETY: `payload` and the address are live slices of the lengths passed, and `socket` is an
    // open descriptor this function owns.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            payload.as_ptr().cast(),
            payload.len(),
            flags,
            destination.sockaddr.as_ptr().cast(),
            len,
        )
    };
    match i64::try_from(sent) {
        Ok(count) if count >= 0 => UnotifyVerdict::ReturnValue(count),
        _ => UnotifyVerdict::DenyErrno(errno_of(&std::io::Error::last_os_error())),
    }
}

fn read_destination(
    listener: RawFd,
    notif: &SeccompNotif,
    addr_arg: u64,
    len_arg: u64,
    policy: &ConnectPolicy,
) -> Result<Destination, i32> {
    let len = usize::try_from(len_arg)
        .ok()
        .filter(|len| (2..=SOCKADDR_MAX_LEN).contains(len))
        .ok_or(libc::EINVAL)?;
    let bytes = read_target_memory(listener, notif, addr_arg, len)?;
    let checked = check_connect_target(parse_sockaddr(&bytes), policy)?;
    resolve_destination(&checked, policy)
}

fn decide_connect(listener: RawFd, notif: &SeccompNotif, policy: &ConnectPolicy) -> UnotifyVerdict {
    let [fd_arg, addr_arg, len_arg, ..] = notif.data.args;
    let Ok(target_fd) = i32::try_from(fd_arg) else {
        return UnotifyVerdict::DenyErrno(libc::EINVAL);
    };
    match read_destination(listener, notif, addr_arg, len_arg, policy) {
        Ok(destination) => emulate_connect(listener, notif, target_fd, &destination),
        Err(errno) => UnotifyVerdict::DenyErrno(errno),
    }
}

/// `sendto(fd, buf, len, flags, addr, addrlen)`. The launcher's filter hands over only calls with
/// an address, since without one the socket's connected peer is the destination and the connect
/// was already decided. `MSG_FASTOPEN` would connect without a `connect` call, so it is refused.
fn decide_sendto(listener: RawFd, notif: &SeccompNotif, policy: &ConnectPolicy) -> UnotifyVerdict {
    let [fd_arg, buf_arg, len_arg, flags_arg, addr_arg, addrlen_arg] = notif.data.args;
    let flags = i32::from_ne_bytes(
        u32::try_from(flags_arg & u64::from(u32::MAX))
            .unwrap_or_default()
            .to_ne_bytes(),
    );
    let (Ok(target_fd), Ok(payload_len), true) = (
        i32::try_from(fd_arg),
        usize::try_from(len_arg),
        addr_arg != 0,
    ) else {
        return UnotifyVerdict::DenyErrno(libc::EINVAL);
    };
    if flags & libc::MSG_FASTOPEN != 0 {
        return UnotifyVerdict::DenyErrno(libc::EPERM);
    }
    if payload_len > sensor_limit_usize(|l| l.seccomp_send_max_bytes as usize) {
        return UnotifyVerdict::DenyErrno(libc::EMSGSIZE);
    }
    let destination = match read_destination(listener, notif, addr_arg, addrlen_arg, policy) {
        Ok(destination) => destination,
        Err(errno) => return UnotifyVerdict::DenyErrno(errno),
    };
    match read_target_memory(listener, notif, buf_arg, payload_len) {
        Ok(payload) => emulate_sendto(listener, notif, target_fd, &payload, flags, &destination),
        Err(errno) => UnotifyVerdict::DenyErrno(errno),
    }
}

fn decide(listener: RawFd, notif: &SeccompNotif, policy: &ConnectPolicy) -> UnotifyVerdict {
    match i64::from(notif.data.nr) {
        libc::SYS_connect => decide_connect(listener, notif, policy),
        libc::SYS_sendto => decide_sendto(listener, notif, policy),
        _ => UnotifyVerdict::DenyErrno(libc::EPERM),
    }
}

/// Receives the listener from the child over `socket`, then answers its notifications until every
/// process of the tree has gone. The tree's own call never runs: one the policy allows is made
/// here on a duplicate of the tree's socket and reported as the result.
#[allow(
    unsafe_code,
    reason = "takes ownership of the descriptor recvmsg just delivered"
)]
pub fn serve_connect_notifications(
    socket: &UnixStream,
    policy: &ConnectPolicy,
) -> Result<SeccompBrokerStats, SensorError> {
    let received = recv_fd_scm_rights(socket.as_raw_fd())?;
    // SAFETY: `received` was just returned by recvmsg as a new descriptor that nothing else owns.
    let listener = unsafe { OwnedFd::from_raw_fd(received) };
    let raw = listener.as_raw_fd();
    let unotify = UnotifyPolicy::default();
    let mut stats = SeccompBrokerStats::default();
    let mut errors = 0u32;
    loop {
        match wait_listener(raw)? {
            ListenerState::Closed => return Ok(stats),
            ListenerState::Idle => {}
            ListenerState::Ready => {
                let outcome = step_seccomp_unotify(raw, &unotify, &mut stats, |notif| {
                    decide(raw, notif, policy)
                });
                match outcome {
                    Ok(()) => errors = 0,
                    Err(err) => {
                        errors = errors.saturating_add(1);
                        if errors >= SUCCESSIVE_ERRORS_MAX {
                            return Err(err);
                        }
                    }
                }
            }
        }
    }
}
