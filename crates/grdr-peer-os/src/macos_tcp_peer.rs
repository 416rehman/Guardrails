// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::ffi::c_void;
use std::mem::{MaybeUninit, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::tcp_peer::{LoopbackPeer, LoopbackPeerPolicy, LoopbackPrincipal, normalize_address};
use crate::unix_peer::{current_effective_ids, macos_process_started_us, read_macos_bsd_info};
use crate::{PeerError, ProcessKey};

const PROC_ALL_PIDS: u32 = 1;
const PROC_PIDFDSOCKETINFO: i32 = 3;
const PROC_FP_SHARED: u32 = 1;
const SOCKINFO_TCP: i32 = 2;
const TSI_S_ESTABLISHED: i32 = 4;
const INI_IPV4: u8 = 1;
const INI_IPV6: u8 = 2;

// Darwin's sys/proc_info.h ABI. libc does not expose socket_fdinfo.
#[repr(C)]
struct SocketFdInfo {
    _open_flags: u32,
    file_status: u32,
    _file_offset: i64,
    _file_type: i32,
    _file_guard_flags: u32,
    _stat: [u64; 17], // vinfo_stat
    socket_id: u64,
    _pcb_id: u64,
    _type_protocol_family: [i32; 3],
    _socket_options_and_state: [u16; 8],
    _oob_mark: u32,
    _receive_and_send_buffers: [[u32; 6]; 2],
    kind: i32,
    _reserved: u32,
    protocol: SocketProtocol,
}

#[repr(C)]
union SocketProtocol {
    tcp: TcpSocketInfo,
    _storage: [u64; 66], // Sized by un_sockinfo, the largest union member.
}

#[derive(Clone, Copy)]
#[repr(C)]
struct TcpSocketInfo {
    foreign_port: i32,
    local_port: i32,
    generation: u64,
    _flags: u32,
    _flow: u32,
    ip_version: u8,
    _ttl: u8,
    _reserved: u32,
    foreign_address: [u8; 16],
    local_address: [u8; 16],
    _ipv4_tos: u8,
    _ipv6_alignment: [u8; 3],
    _ipv6_hop_limit: u8,
    _ipv6_checksum: i32,
    _ipv6_if_index: u16,
    _ipv6_hops: i16,
    state: i32,
}

pub(crate) fn resolve_client(
    client: SocketAddr,
    server: SocketAddr,
    _policy: LoopbackPeerPolicy,
) -> Result<LoopbackPeer, PeerError> {
    let (uid, _) = current_effective_ids()
        .ok_or_else(|| PeerError::Unverifiable("current user ID is unavailable".to_owned()))?;
    let Some(pids) = read_list(pids_in_buffer, || 0_i32) else {
        return Err(PeerError::Unverifiable(
            "proc_listpids did not return a complete process list".to_owned(),
        ));
    };
    for pid in pids.into_iter().filter(|&pid| pid > 0) {
        let Ok(before) = read_macos_bsd_info(pid) else {
            continue;
        };
        let Some(fds) = read_list(
            |buffer, size| fds_in_buffer(pid, buffer, size),
            || libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            },
        ) else {
            continue;
        };
        for fd in fds
            .into_iter()
            .filter(|fd| fd.proc_fdtype == libc::PROX_FDTYPE_SOCKET.cast_unsigned())
        {
            let fd = fd.proc_fd;
            let Some(info) = read_socket(pid, fd) else {
                continue;
            };
            let Some(socket) = matching_socket(&info, client, server) else {
                continue;
            };
            if info.file_status & PROC_FP_SHARED != 0 {
                return Ok(LoopbackPeer::Unattributed);
            }
            let Some(confirmed) = read_socket(pid, fd) else {
                return Ok(LoopbackPeer::Unattributed);
            };
            let Ok(after) = read_macos_bsd_info(pid) else {
                return Ok(LoopbackPeer::Unattributed);
            };
            let started_at_ticks = macos_process_started_us(&before);
            if before.pbi_pid != pid.cast_unsigned()
                || before.pbi_pid != after.pbi_pid
                || started_at_ticks == 0
                || started_at_ticks != macos_process_started_us(&after)
            {
                return Err(PeerError::PidReuse);
            }
            if before.pbi_uid != after.pbi_uid
                || confirmed.file_status & PROC_FP_SHARED != 0
                || matching_socket(&confirmed, client, server) != Some(socket)
            {
                return Ok(LoopbackPeer::Unattributed);
            }
            if after.pbi_uid != uid {
                return Ok(LoopbackPeer::ForeignPrincipal);
            }
            return Ok(LoopbackPeer::SamePrincipal {
                principal: LoopbackPrincipal::UnixUid(uid),
                process: Some(ProcessKey {
                    pid: after.pbi_pid,
                    started_at_ticks,
                }),
            });
        }
    }
    Ok(LoopbackPeer::Unattributed)
}

#[allow(
    unsafe_code,
    reason = "Reads the active libproc socket protocol union member"
)]
fn matching_socket(
    info: &SocketFdInfo,
    client: SocketAddr,
    server: SocketAddr,
) -> Option<(u64, u64)> {
    if info.kind != SOCKINFO_TCP {
        return None;
    }
    // SAFETY: SOCKINFO_TCP selects the TCP union member written by the kernel.
    let tcp = unsafe { info.protocol.tcp };
    if tcp.state != TSI_S_ESTABLISHED
        || endpoint(tcp.local_address, tcp.local_port, tcp.ip_version)? != client
        || endpoint(tcp.foreign_address, tcp.foreign_port, tcp.ip_version)? != server
    {
        return None;
    }
    Some((info.socket_id, tcp.generation))
}

fn endpoint(address: [u8; 16], port: i32, version: u8) -> Option<SocketAddr> {
    let [first, second, ..] = port.to_ne_bytes();
    let port = u16::from_be_bytes([first, second]);
    if version & INI_IPV4 != 0 {
        let &octets = address.last_chunk::<4>()?;
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
    } else if version & INI_IPV6 != 0 {
        Some(normalize_address(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(address)),
            port,
        )))
    } else {
        None
    }
}

fn read_list<T>(fill: impl Fn(*mut c_void, i32) -> i32, zero: impl Fn() -> T) -> Option<Vec<T>> {
    let entry_size = std::num::NonZeroUsize::new(size_of::<T>())?.get();
    let estimate = usize::try_from(fill(std::ptr::null_mut(), 0)).ok()?;
    if estimate == 0 {
        return None;
    }
    let mut count = estimate.div_ceil(entry_size).checked_add(1)?;
    let mut entries = Vec::new();
    for _ in 0..3 {
        let size = count.checked_mul(entry_size)?.try_into().ok()?;
        entries
            .try_reserve_exact(count.checked_sub(entries.len())?)
            .ok()?;
        entries.resize_with(count, &zero);
        let written = usize::try_from(fill(entries.as_mut_ptr().cast(), size)).ok()?;
        if !written.is_multiple_of(entry_size) {
            return None;
        }
        let received = written.checked_div(entry_size)?;
        if received < count {
            entries.truncate(received);
            return Some(entries);
        }
        count = count.checked_mul(2)?;
    }
    None
}

#[allow(
    unsafe_code,
    reason = "Copies Darwin process IDs into caller-provided list storage"
)]
fn pids_in_buffer(buffer: *mut c_void, size: i32) -> i32 {
    // SAFETY: read_list either passes a null size probe or an i32 buffer of size bytes.
    unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, buffer, size) }
}

#[allow(
    unsafe_code,
    reason = "Copies Darwin socket descriptors into caller-provided list storage"
)]
fn fds_in_buffer(pid: i32, buffer: *mut c_void, size: i32) -> i32 {
    // SAFETY: read_list either passes a null size probe or a proc_fdinfo buffer of size bytes.
    unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, buffer, size) }
}

#[allow(
    unsafe_code,
    reason = "Reads the Darwin socket_fdinfo ABI from libproc"
)]
fn read_socket(pid: i32, fd: i32) -> Option<SocketFdInfo> {
    let mut info = MaybeUninit::<SocketFdInfo>::zeroed();
    let size = i32::try_from(size_of::<SocketFdInfo>()).ok()?;
    // SAFETY: info has the size and alignment of socket_fdinfo on Darwin.
    let written = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: The kernel returned a full socket_fdinfo. Its fields contain only integers.
    Some(unsafe { info.assume_init() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libproc_socket_info_layout() {
        assert_eq!(size_of::<SocketFdInfo>(), 792);
        assert_eq!(std::mem::offset_of!(SocketFdInfo, protocol), 264);
        assert_eq!(std::mem::offset_of!(TcpSocketInfo, state), 80);
    }
}
