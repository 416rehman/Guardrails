// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{LoopbackPeer, LoopbackPeerPolicy, LoopbackPrincipal, normalize_address};
use crate::{OsPeerReader, PeerCredentials, PeerError, PeerReader, ProcessKey};

pub(super) fn resolve_client(
    client: SocketAddr,
    server: SocketAddr,
    _policy: LoopbackPeerPolicy,
) -> Result<LoopbackPeer, PeerError> {
    let current = OsPeerReader.read_peer(std::process::id())?;
    let PeerCredentials::Linux(current) = current.credentials else {
        return Ok(LoopbackPeer::Unattributed);
    };
    let table_hit = std::fs::read_to_string("/proc/net/tcp")
        .ok()
        .and_then(|table| find_linux_proc_tcp_socket_uid_inode(&table, client, server, false))
        .or_else(|| {
            let table = std::fs::read_to_string("/proc/net/tcp6").ok()?;
            find_linux_proc_tcp_socket_uid_inode(&table, client, server, true)
        });
    let Some((socket_uid, inode)) = table_hit else {
        return Ok(LoopbackPeer::Unattributed);
    };
    if socket_uid != current.uid {
        return Ok(LoopbackPeer::ForeignPrincipal);
    }
    Ok(LoopbackPeer::SamePrincipal {
        principal: LoopbackPrincipal::UnixUid(socket_uid),
        process: resolve_owner(inode, socket_uid),
    })
}

fn resolve_owner(inode: u64, expected_uid: u32) -> Option<ProcessKey> {
    if inode == 0 {
        return None;
    }
    let link = format!("socket:[{inode}]");
    let self_pid = std::process::id();
    if let Some(owner) = verified_owner(self_pid, &link, expected_uid) {
        return Some(owner);
    }
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.take(2_048).flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if pid != 0
            && pid != self_pid
            && let Some(owner) = verified_owner(pid, &link, expected_uid)
        {
            return Some(owner);
        }
    }
    None
}

fn verified_owner(pid: u32, link: &str, uid: u32) -> Option<ProcessKey> {
    if !process_owns_socket_link(pid, link) {
        return None;
    }
    let before = OsPeerReader.read_peer(pid).ok()?;
    if !matches!(before.credentials, PeerCredentials::Linux(c) if c.uid == uid)
        || before.started_at_ticks == 0
        || !process_owns_socket_link(pid, link)
    {
        return None;
    }
    let after = OsPeerReader.read_peer(pid).ok()?;
    if after.started_at_ticks != before.started_at_ticks
        || !matches!(after.credentials, PeerCredentials::Linux(c) if c.uid == uid)
    {
        return None;
    }
    Some(ProcessKey {
        pid,
        started_at_ticks: after.started_at_ticks,
    })
}

fn process_owns_socket_link(pid: u32, needle: &str) -> bool {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    for fd in fds.take(1_024).flatten() {
        if let Ok(link) = std::fs::read_link(fd.path())
            && link.to_str() == Some(needle)
        {
            return true;
        }
    }
    false
}

fn find_linux_proc_tcp_socket_uid_inode(
    table: &str,
    expected_local: SocketAddr,
    expected_remote: SocketAddr,
    is_v6: bool,
) -> Option<(u32, u64)> {
    for line in table.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(local_raw), Some(rem_raw), Some(state_raw)) =
            (cols.nth(1), cols.next(), cols.next())
        else {
            continue;
        };
        if state_raw != "01" {
            continue;
        }
        let (Some(uid_raw), Some(inode_raw)) = (cols.nth(3), cols.nth(1)) else {
            continue;
        };
        let Some(proc_local) = parse_linux_proc_addr_port(local_raw, is_v6) else {
            continue;
        };
        let Some(proc_rem) = parse_linux_proc_addr_port(rem_raw, is_v6) else {
            continue;
        };
        if normalize_address(proc_local) == expected_local
            && normalize_address(proc_rem) == expected_remote
        {
            let uid = uid_raw.parse::<u32>().ok()?;
            let inode = inode_raw.parse::<u64>().ok()?;
            return Some((uid, inode));
        }
    }
    None
}

fn parse_linux_proc_addr_port(raw: &str, is_v6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let val = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(val.to_ne_bytes());
        return Some(SocketAddr::new(IpAddr::V4(ip), port));
    }
    let hex: &[u8; 32] = ip_hex.as_bytes().try_into().ok()?;
    let mut octets = [0_u8; 16];
    let (destinations, _) = octets.as_chunks_mut::<4>();
    let (words, _) = hex.as_chunks::<8>();
    for (destination, word) in destinations.iter_mut().zip(words) {
        let word = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
        *destination = word.to_ne_bytes();
    }
    Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn established_client_row_matches_the_entire_tuple() {
        let ip = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let table = format!(
            "\n0: {ip}:C350 {ip}:46A0 06 0:0 0:0 0 1000 0 11111\n\
             1: {ip}:46A0 {ip}:C350 01 0:0 0:0 0 1000 0 22222\n\
             2: {ip}:C350 {ip}:46A0 01 0:0 0:0 0 1000 0 99887\n"
        );
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 0xC350));
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 0x46A0));
        assert_eq!(
            find_linux_proc_tcp_socket_uid_inode(&table, client, server, false),
            Some((1000, 99887))
        );
    }
}
