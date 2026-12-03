// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Kernel attribution of the client side of an established loopback TCP connection.

use std::net::{SocketAddr, SocketAddrV4};

use crate::{PeerError, ProcessKey};

#[cfg(target_os = "linux")]
#[path = "linux_tcp_peer.rs"]
mod platform;
#[cfg(target_os = "macos")]
use crate::macos_tcp_peer as platform;
#[cfg(windows)]
use crate::win_tcp_peer as platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoopbackPrincipal {
    UnixUid(u32),
    /// The socket owner's Windows SID matched the caller's SID.
    WindowsCurrentUser,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackPeer {
    /// The client is owned by the caller's OS account. Some kernels can verify
    /// that account even when they cannot identify a single process.
    SamePrincipal {
        principal: LoopbackPrincipal,
        process: Option<ProcessKey>,
    },
    ForeignPrincipal,
    Unattributed,
}

/// Resolve the client of a live accepted TCP stream, given its server and client addresses.
/// Keep the accepted socket open while calling this function.
pub fn resolve_loopback_peer(
    server: SocketAddr,
    client: SocketAddr,
) -> Result<LoopbackPeer, PeerError> {
    let server = normalize_address(server);
    let client = normalize_address(client);
    if !server.ip().is_loopback()
        || !client.ip().is_loopback()
        || server.is_ipv4() != client.is_ipv4()
        || server.port() == 0
        || client.port() == 0
        || server == client
    {
        return Ok(LoopbackPeer::Unattributed);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        platform::resolve_client(client, server)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Ok(LoopbackPeer::Unattributed)
    }
}

pub(crate) fn normalize_address(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr
        && let Some(v4) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddrV4::new(v4, v6.port()).into();
    }
    addr
}
