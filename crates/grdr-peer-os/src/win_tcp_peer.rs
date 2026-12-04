// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP6ROW_OWNER_MODULE, MIB_TCP6TABLE_OWNER_MODULE,
    MIB_TCPROW_OWNER_MODULE, MIB_TCPTABLE_OWNER_MODULE, TCP_TABLE_OWNER_MODULE_CONNECTIONS,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::tcp_peer::{
    LoopbackPeer, LoopbackPeerPolicy, classify_windows_peer_sid, normalize_address,
};
use crate::win_peer::current_process_sid;
use crate::win_proc::{
    held_process_exited, open_limited_query, read_process_exit_code, read_process_start_time_100ns,
};
use crate::win_token::read_process_token_sid_and_integrity;
use crate::{PeerError, ProcessKey};

#[derive(Clone, Copy)]
enum TableFamily {
    V4,
    V6,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TcpOwner {
    pid: u32,
    bound_at: u64,
}

pub(crate) fn resolve_client(
    client: SocketAddr,
    server: SocketAddr,
    policy: LoopbackPeerPolicy,
) -> Result<LoopbackPeer, PeerError> {
    let Some(owner) = find_owner(client, server)? else {
        return Ok(LoopbackPeer::Unattributed);
    };
    let handle = open_limited_query(owner.pid).map_err(|(_, err)| err)?;
    let raw = handle.as_raw_handle();
    let started_at_ticks = read_process_start_time_100ns(raw)?;
    // An inherited socket can still report the original process's numeric PID.
    if started_at_ticks == 0 || started_at_ticks > owner.bound_at {
        return Err(PeerError::PidReuse);
    }
    let (sid, integrity_rid) = read_process_token_sid_and_integrity(raw)?;
    if find_owner(client, server)? != Some(owner)
        || held_process_exited(read_process_exit_code(raw)?)
    {
        return Ok(LoopbackPeer::Unattributed);
    }
    let caller_sid = current_process_sid()?;
    classify_windows_peer_sid(
        &caller_sid,
        &sid,
        Some(integrity_rid),
        policy,
        ProcessKey {
            pid: owner.pid,
            started_at_ticks,
        },
    )
}

fn find_owner(client: SocketAddr, server: SocketAddr) -> Result<Option<TcpOwner>, PeerError> {
    if client.is_ipv4()
        && let Some(owner) = find_in_table(TableFamily::V4, client, server)?
    {
        return Ok(Some(owner));
    }
    find_in_table(TableFamily::V6, client, server)
}

fn port(raw: u32) -> u16 {
    let [first, second, ..] = raw.to_ne_bytes();
    u16::from_be_bytes([first, second])
}

#[allow(
    unsafe_code,
    reason = "Reads the integer-only Win32 TCP table row types"
)]
fn find_in_table(
    family: TableFamily,
    client: SocketAddr,
    server: SocketAddr,
) -> Result<Option<TcpOwner>, PeerError> {
    let (address_family, rows_offset, row_size) = match family {
        TableFamily::V4 => (
            AF_INET,
            offset_of!(MIB_TCPTABLE_OWNER_MODULE, table),
            size_of::<MIB_TCPROW_OWNER_MODULE>(),
        ),
        TableFamily::V6 => (
            AF_INET6,
            offset_of!(MIB_TCP6TABLE_OWNER_MODULE, table),
            size_of::<MIB_TCP6ROW_OWNER_MODULE>(),
        ),
    };
    let (storage, size) = read_table(address_family)?;
    // SAFETY: The zero-initialized u64 allocation backs at least size readable bytes.
    let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), size) };
    let Some((&count, _)) = bytes.split_first_chunk::<4>() else {
        return Err(invalid_table());
    };
    let count = u32::from_ne_bytes(count) as usize;
    if count == 0 {
        return Ok(None);
    }
    let rows = bytes.get(rows_offset..).ok_or_else(invalid_table)?;
    let rows = rows.chunks_exact(row_size);
    if rows.len() < count {
        return Err(invalid_table());
    }
    let mut owner = None;
    for bytes in rows.take(count) {
        let (local, remote, state, pid, bound_at) = match family {
            TableFamily::V4 => {
                // SAFETY: The chunk contains the full integer-only IPv4 row.
                let row = unsafe {
                    bytes
                        .as_ptr()
                        .cast::<MIB_TCPROW_OWNER_MODULE>()
                        .read_unaligned()
                };
                (
                    SocketAddrV4::new(
                        Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                        port(row.dwLocalPort),
                    )
                    .into(),
                    SocketAddrV4::new(
                        Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                        port(row.dwRemotePort),
                    )
                    .into(),
                    row.dwState,
                    row.dwOwningPid,
                    row.liCreateTimestamp,
                )
            }
            TableFamily::V6 => {
                // SAFETY: The chunk contains the full integer-only IPv6 row.
                let row = unsafe {
                    bytes
                        .as_ptr()
                        .cast::<MIB_TCP6ROW_OWNER_MODULE>()
                        .read_unaligned()
                };
                (
                    SocketAddrV6::new(
                        Ipv6Addr::from(row.ucLocalAddr),
                        port(row.dwLocalPort),
                        0,
                        u32::from_be(row.dwLocalScopeId),
                    )
                    .into(),
                    SocketAddrV6::new(
                        Ipv6Addr::from(row.ucRemoteAddr),
                        port(row.dwRemotePort),
                        0,
                        u32::from_be(row.dwRemoteScopeId),
                    )
                    .into(),
                    row.dwState,
                    row.dwOwningPid,
                    row.liCreateTimestamp,
                )
            }
        };
        if state == MIB_TCP_STATE_ESTAB.cast_unsigned()
            && normalize_address(local) == client
            && normalize_address(remote) == server
        {
            let bound_at = u64::try_from(bound_at).ok().filter(|&time| time != 0);
            let (Some(bound_at), None) = (bound_at, owner) else {
                return Err(invalid_table());
            };
            if pid == 0 {
                return Err(invalid_table());
            }
            owner = Some(TcpOwner { pid, bound_at });
        }
    }
    Ok(owner)
}

#[allow(
    unsafe_code,
    reason = "Calls GetExtendedTcpTable with a sized, aligned buffer"
)]
fn read_table(family: u16) -> Result<(Vec<u64>, usize), PeerError> {
    let mut size = 0u32;
    let mut storage: Vec<u64> = Vec::new();
    // Allow the table to grow between sizing and reading without retrying indefinitely.
    for _ in 0..3 {
        let capacity = size as usize;
        let ptr = if capacity == 0 {
            std::ptr::null_mut()
        } else {
            let words = capacity.div_ceil(size_of::<u64>());
            storage
                .try_reserve_exact(words.saturating_sub(storage.len()))
                .map_err(|_| invalid_table())?;
            storage.resize(words, 0);
            storage.as_mut_ptr().cast()
        };
        // SAFETY: A null pointer requests the size. Otherwise ptr is aligned and
        // writable for at least size bytes, and size itself is a writable DWORD.
        let status = unsafe {
            GetExtendedTcpTable(
                ptr,
                &mut size,
                0,
                u32::from(family),
                TCP_TABLE_OWNER_MODULE_CONNECTIONS,
                0,
            )
        };
        match status {
            NO_ERROR if size as usize <= capacity && capacity != 0 => {
                return Ok((storage, size as usize));
            }
            ERROR_INSUFFICIENT_BUFFER => {}
            _ => {
                return Err(PeerError::Unverifiable(format!(
                    "GetExtendedTcpTable failed with Windows error {status}"
                )));
            }
        }
    }
    Err(invalid_table())
}

fn invalid_table() -> PeerError {
    PeerError::Unverifiable("TCP ownership table is unavailable or inconsistent".to_owned())
}
