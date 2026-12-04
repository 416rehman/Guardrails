// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loopback provenance for TLS pinning and local credential exchange.

use grdr_peer_os::ProcessKey;
use grdr_peer_os::tcp_peer::{
    LoopbackPeer, LoopbackPeerPolicy, LoopbackPrincipal, resolve_loopback_peer_with_policy,
};
use grdr_wire::peer_auth::Profile;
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
    pub const fn from_loopback_peer(peer: LoopbackPeer) -> Self {
        match peer {
            LoopbackPeer::SamePrincipal { principal, process }
            | LoopbackPeer::DesktopUser { principal, process } => {
                Self::LoopbackOsVerified { principal, process }
            }
            LoopbackPeer::ForeignPrincipal => Self::ForeignPrincipal,
            LoopbackPeer::Unattributed => Self::LoopbackIpOnly,
        }
    }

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

#[must_use]
pub const fn loopback_peer_policy_for_profile(profile: Profile) -> LoopbackPeerPolicy {
    match profile {
        Profile::Protected => LoopbackPeerPolicy::ServiceToDesktopUser,
        Profile::User | Profile::Inherited => LoopbackPeerPolicy::SamePrincipalOnly,
    }
}

/// Resolves the client process under strict same-principal matching while the accepted stream is open.
pub async fn resolve_tcp_loopback_provenance(stream: &TcpStream) -> PeerSocketProvenance {
    resolve_tcp_loopback_provenance_for_profile(stream, Profile::User).await
}

/// Resolves the client process with a profile-scoped loopback policy while the accepted stream is open.
pub async fn resolve_tcp_loopback_provenance_for_profile(
    stream: &TcpStream,
    profile: Profile,
) -> PeerSocketProvenance {
    let (Ok(server), Ok(client)) = (stream.local_addr(), stream.peer_addr()) else {
        return PeerSocketProvenance::Unverified;
    };
    if !server.ip().to_canonical().is_loopback() || !client.ip().to_canonical().is_loopback() {
        return PeerSocketProvenance::Unverified;
    }
    let policy = loopback_peer_policy_for_profile(profile);
    match tokio::task::spawn_blocking(move || {
        resolve_loopback_peer_with_policy(server, client, policy)
    })
    .await
    {
        Ok(Ok(peer)) => PeerSocketProvenance::from_loopback_peer(peer),
        Ok(Err(_)) | Err(_) => PeerSocketProvenance::LoopbackIpOnly,
    }
}

#[cfg(test)]
mod tests {
    use grdr_peer_os::tcp_peer::WindowsSid;

    use super::*;

    const PROC_A: ProcessKey = ProcessKey {
        pid: 1_001,
        started_at_ticks: 55_000,
    };

    #[test]
    fn profile_maps_only_protected_to_service_to_desktop_policy() {
        assert_eq!(
            loopback_peer_policy_for_profile(Profile::Protected),
            LoopbackPeerPolicy::ServiceToDesktopUser
        );
        assert_eq!(
            loopback_peer_policy_for_profile(Profile::User),
            LoopbackPeerPolicy::SamePrincipalOnly
        );
        assert_eq!(
            loopback_peer_policy_for_profile(Profile::Inherited),
            LoopbackPeerPolicy::SamePrincipalOnly
        );
    }

    #[test]
    fn desktop_user_loopback_peer_attributes_process_while_foreign_fails_closed() {
        let user_sid = WindowsSid::parse("S-1-5-21-11-22-33-1001").unwrap();
        let desktop_prov = PeerSocketProvenance::from_loopback_peer(LoopbackPeer::DesktopUser {
            principal: LoopbackPrincipal::WindowsDesktopUser(user_sid),
            process: Some(PROC_A),
        });
        assert!(desktop_prov.is_os_verified());
        assert!(desktop_prov.permits_loopback_vault_swap());
        assert_eq!(
            desktop_prov.process(),
            PeerProcess::Attributed {
                principal: LoopbackPrincipal::WindowsDesktopUser(user_sid),
                process: PROC_A,
            }
        );

        let foreign_prov = PeerSocketProvenance::from_loopback_peer(LoopbackPeer::ForeignPrincipal);
        assert!(!foreign_prov.is_os_verified());
        assert!(!foreign_prov.permits_loopback_vault_swap());
        assert_eq!(foreign_prov.process(), PeerProcess::Unattributed);
    }
}
