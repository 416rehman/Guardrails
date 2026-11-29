// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loopback socket provenance attribution using `grdr-peer-os` and OS TCP socket tables.

#[cfg(any(target_os = "linux", test))]
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", test))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "linux")]
use grdr_peer_os::PeerCredentials;
use grdr_peer_os::{OsPeerReader, PeerReader};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerSocketProvenance {
    /// Loopback TCP socket attributed to the proxy's OS principal UID and optional PID.
    LoopbackOsVerified { uid: u32, pid: Option<u32> },
    /// Loopback IP verified without kernel socket-table UID/PID attribution.
    LoopbackIpOnly,
    /// Kernel socket table attributed the loopback TCP socket to a foreign OS principal.
    ForeignPrincipal,
    /// Non-loopback or missing peer socket address.
    Unverified,
}

/// The OS process behind a loopback connection, when the kernel socket table names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PeerProcess {
    Attributed { uid: u32, pid: u32 },
    Unattributed,
}

impl PeerSocketProvenance {
    #[must_use]
    pub const fn process(self) -> PeerProcess {
        match self {
            Self::LoopbackOsVerified {
                uid,
                pid: Some(pid),
            } => PeerProcess::Attributed { uid, pid },
            _ => PeerProcess::Unattributed,
        }
    }

    #[must_use]
    pub const fn is_os_verified(self) -> bool {
        matches!(self, Self::LoopbackOsVerified { .. })
    }

    #[must_use]
    pub const fn permits_loopback_vault_swap(self) -> bool {
        if cfg!(target_os = "linux") {
            matches!(self, Self::LoopbackOsVerified { .. })
        } else {
            matches!(self, Self::LoopbackOsVerified { .. } | Self::LoopbackIpOnly)
        }
    }
}

/// Resolves loopback socket provenance and on Linux verifies the connecting socket UID/PID
/// against the proxy's OS principal via `/proc/net/tcp{,6}` and `grdr-peer-os`.
#[must_use]
pub fn resolve_tcp_loopback_provenance(stream: &TcpStream) -> PeerSocketProvenance {
    let Ok(local_addr) = stream.local_addr() else {
        return PeerSocketProvenance::Unverified;
    };
    let Ok(peer_addr) = stream.peer_addr() else {
        return PeerSocketProvenance::Unverified;
    };
    if !local_addr.ip().is_loopback() || !peer_addr.ip().is_loopback() {
        return PeerSocketProvenance::Unverified;
    }
    #[cfg(target_os = "linux")]
    {
        resolve_platform_loopback_peer(local_addr, peer_addr)
    }
    #[cfg(not(target_os = "linux"))]
    {
        resolve_platform_loopback_peer()
    }
}

#[cfg(target_os = "linux")]
fn resolve_platform_loopback_peer(
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
) -> PeerSocketProvenance {
    let reader = OsPeerReader;
    let Ok(self_obs) = reader.read_peer(std::process::id()) else {
        return PeerSocketProvenance::LoopbackIpOnly;
    };
    let PeerCredentials::Linux(self_creds) = self_obs.credentials else {
        return PeerSocketProvenance::LoopbackIpOnly;
    };
    let mut table_hit: Option<(u32, u64)> = None;
    if let Ok(tcp4) = std::fs::read_to_string("/proc/net/tcp") {
        table_hit = find_linux_proc_tcp_socket_uid_inode(&tcp4, peer_addr, local_addr, false);
    }
    if table_hit.is_none()
        && let Ok(tcp6) = std::fs::read_to_string("/proc/net/tcp6")
    {
        table_hit = find_linux_proc_tcp_socket_uid_inode(&tcp6, peer_addr, local_addr, true);
    }
    let Some((socket_uid, inode)) = table_hit else {
        return PeerSocketProvenance::LoopbackIpOnly;
    };
    if socket_uid != self_creds.uid {
        return PeerSocketProvenance::ForeignPrincipal;
    }
    let pid = resolve_linux_socket_owner_pid(&reader, inode, socket_uid);
    PeerSocketProvenance::LoopbackOsVerified {
        uid: socket_uid,
        pid,
    }
}

#[cfg(not(target_os = "linux"))]
fn resolve_platform_loopback_peer() -> PeerSocketProvenance {
    if let Err(err) = OsPeerReader.read_peer(std::process::id()) {
        tracing::debug!(error = %err, "os peer observation unavailable on current loopback host");
    }
    PeerSocketProvenance::LoopbackIpOnly
}

#[cfg(target_os = "linux")]
fn resolve_linux_socket_owner_pid(
    reader: &OsPeerReader,
    inode: u64,
    expected_uid: u32,
) -> Option<u32> {
    if inode == 0 {
        return None;
    }
    let needle = format!("socket:[{inode}]");
    let self_pid = std::process::id();
    if process_owns_socket_link(self_pid, &needle) {
        return Some(self_pid);
    }
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.take(2_048).flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || !process_owns_socket_link(pid, &needle) {
            continue;
        }
        if let Ok(obs) = reader.read_peer(pid)
            && matches!(obs.credentials, PeerCredentials::Linux(c) if c.uid == expected_uid)
        {
            return Some(pid);
        }
        return None;
    }
    None
}

#[cfg(target_os = "linux")]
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

#[cfg(any(target_os = "linux", test))]
pub(crate) fn find_linux_proc_tcp_socket_uid_inode(
    table: &str,
    expected_local: SocketAddr,
    expected_remote: SocketAddr,
    is_v6: bool,
) -> Option<(u32, u64)> {
    let exp_l = normalize_loopback_sockaddr(expected_local);
    let exp_r = normalize_loopback_sockaddr(expected_remote);
    for line in table.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(_sl) = cols.next() else {
            continue;
        };
        let (Some(local_raw), Some(rem_raw), Some(state_raw)) =
            (cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if state_raw != "01" {
            continue;
        }
        let (
            Some(_tx_rx),
            Some(_tr_tm),
            Some(_retrans),
            Some(uid_raw),
            Some(_timeout),
            Some(inode_raw),
        ) = (
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        )
        else {
            continue;
        };
        let Some(proc_local) = parse_linux_proc_addr_port(local_raw, is_v6) else {
            continue;
        };
        let Some(proc_rem) = parse_linux_proc_addr_port(rem_raw, is_v6) else {
            continue;
        };
        if normalize_loopback_sockaddr(proc_local) == exp_l
            && normalize_loopback_sockaddr(proc_rem) == exp_r
        {
            let uid = uid_raw.parse::<u32>().ok()?;
            let inode = inode_raw.parse::<u64>().ok()?;
            return Some((uid, inode));
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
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
    if ip_hex.len() != 32 {
        return None;
    }
    let mut octets = [0_u8; 16];
    let mut pos = 0usize;
    let (chunks, rem) = ip_hex.as_bytes().as_chunks::<8>();
    if !rem.is_empty() {
        return None;
    }
    for chunk in chunks {
        let word_str = std::str::from_utf8(chunk).ok()?;
        let word = u32::from_str_radix(word_str, 16).ok()?;
        let word_bytes = word.to_ne_bytes();
        let dst = octets.get_mut(pos..pos.saturating_add(4))?;
        dst.copy_from_slice(&word_bytes);
        pos = pos.saturating_add(4);
    }
    Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
}

#[cfg(any(target_os = "linux", test))]
fn normalize_loopback_sockaddr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_net_tcp_and_rejects_foreign_or_non_established_rows() {
        let v4_ip = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: {v4_ip}:C350 {v4_ip}:46A0 06 00000000:00000000 00:00000000 00000000     0        0 11111 1\n\
             1: {v4_ip}:C350 {v4_ip}:46A0 01 00000000:00000000 00:00000000 00000000  1000        0 99887 1\n"
        );
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0xC350);
        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0x46A0);
        assert_eq!(
            find_linux_proc_tcp_socket_uid_inode(&table, peer_addr, local_addr, false),
            Some((1000, 99887))
        );
        assert!(
            PeerSocketProvenance::LoopbackOsVerified {
                uid: 1000,
                pid: Some(42)
            }
            .is_os_verified()
        );
        assert!(
            PeerSocketProvenance::LoopbackOsVerified {
                uid: 1000,
                pid: Some(42)
            }
            .permits_loopback_vault_swap()
        );
        assert!(!PeerSocketProvenance::LoopbackIpOnly.is_os_verified());
        #[cfg(target_os = "linux")]
        assert!(!PeerSocketProvenance::LoopbackIpOnly.permits_loopback_vault_swap());
        #[cfg(not(target_os = "linux"))]
        assert!(PeerSocketProvenance::LoopbackIpOnly.permits_loopback_vault_swap());
        assert!(!PeerSocketProvenance::ForeignPrincipal.is_os_verified());
        assert!(!PeerSocketProvenance::ForeignPrincipal.permits_loopback_vault_swap());
        assert!(!PeerSocketProvenance::Unverified.is_os_verified());
        assert!(!PeerSocketProvenance::Unverified.permits_loopback_vault_swap());
    }
}
