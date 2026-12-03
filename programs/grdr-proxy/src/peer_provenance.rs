// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loopback provenance for TLS pinning and local credential exchange.

use grdr_peer_os::ProcessKey;
use grdr_peer_os::tcp_peer::{LoopbackPeer, LoopbackPrincipal, resolve_loopback_peer};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerSocketProvenance {
    LoopbackOsVerified {
        principal: LoopbackPrincipal,
        process: Option<ProcessKey>,
    },
    LoopbackIpOnly,
    ForeignPrincipal,
    Unverified,
}

/// The OS process behind a verified loopback connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PeerProcess {
    Attributed {
        principal: LoopbackPrincipal,
        process: ProcessKey,
    },
    Unattributed,
}

impl PeerSocketProvenance {
    #[must_use]
    pub const fn process(self) -> PeerProcess {
        match self {
            Self::LoopbackOsVerified {
                principal,
                process: Some(process),
            } => PeerProcess::Attributed { principal, process },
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
            self.is_os_verified()
        } else {
            matches!(self, Self::LoopbackOsVerified { .. } | Self::LoopbackIpOnly)
        }
    }
}

/// Resolves the client process with a blocking kernel lookup while the accepted stream is open.
pub async fn resolve_tcp_loopback_provenance(stream: &TcpStream) -> PeerSocketProvenance {
    let (Ok(server), Ok(client)) = (stream.local_addr(), stream.peer_addr()) else {
        return PeerSocketProvenance::Unverified;
    };
    if !server.ip().to_canonical().is_loopback() || !client.ip().to_canonical().is_loopback() {
        return PeerSocketProvenance::Unverified;
    }
    match tokio::task::spawn_blocking(move || resolve_loopback_peer(server, client)).await {
        Ok(Ok(LoopbackPeer::SamePrincipal { principal, process })) => {
            PeerSocketProvenance::LoopbackOsVerified { principal, process }
        }
        Ok(Ok(LoopbackPeer::ForeignPrincipal)) => PeerSocketProvenance::ForeignPrincipal,
        Ok(Ok(LoopbackPeer::Unattributed) | Err(_)) | Err(_) => {
            PeerSocketProvenance::LoopbackIpOnly
        }
    }
}
