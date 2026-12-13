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

const WINDOWS_SID_MAX_AUTHORITY: u64 = 0x0000_FFFF_FFFF_FFFF;
const WINDOWS_SID_MAX_SUBAUTHORITIES: usize = 15;
#[cfg(any(windows, test))]
const WIN_LOW_INTEGRITY_RID: u32 = 0x1000;
#[cfg(any(windows, test))]
const WIN_DOMAIN_USER_RID_ADMIN: u32 = 500;
#[cfg(any(windows, test))]
const WIN_DOMAIN_USER_RID_FIRST_ORDINARY: u32 = 1000;
const BROAD_WINDOWS_SIDS: &[&str] = &["S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"];

/// Parsed canonical Windows Security Identifier (`S-1-<authority>-<subauth...>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowsSid {
    authority: u64,
    subauth_count: u8,
    subauthorities: [u32; WINDOWS_SID_MAX_SUBAUTHORITIES],
}

/// Principal matching policy for loopback TCP socket attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoopbackPeerPolicy {
    /// Fail closed unless the connecting socket belongs to the caller's own OS account.
    #[default]
    SamePrincipalOnly,
    /// Protected-profile service mode: when the caller runs under a Windows service account,
    /// also attribute ordinary local or domain desktop user accounts while refusing untrusted
    /// and foreign service accounts.
    ServiceToDesktopUser,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoopbackPrincipal {
    UnixUid(u32),
    /// The socket owner's Windows SID matched the caller's SID.
    WindowsCurrentUser,
    /// A verified Windows desktop user SID attributed by a Protected service caller.
    WindowsDesktopUser(WindowsSid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackPeer {
    /// The client is owned by the caller's OS account. Some kernels can verify
    /// that account even when they cannot identify a single process.
    SamePrincipal {
        principal: LoopbackPrincipal,
        process: Option<ProcessKey>,
    },
    /// A local desktop user process attributed by a Windows service caller under
    /// `LoopbackPeerPolicy::ServiceToDesktopUser`.
    DesktopUser {
        principal: LoopbackPrincipal,
        process: Option<ProcessKey>,
    },
    ForeignPrincipal,
    Unattributed,
}

impl WindowsSid {
    /// Parses a canonical Windows Security Identifier (`S-1-<authority>-<subauth...>`),
    /// rejecting broad or malformed SIDs.
    #[must_use]
    pub fn parse(raw_sid: &str) -> Option<Self> {
        parse_windows_sid(raw_sid).ok().map(|(_, sid)| sid)
    }
}

/// Resolve the client of a live accepted TCP stream, failing closed for cross-account peers.
/// Keep the accepted socket open while calling this function.
pub fn resolve_loopback_peer(
    server: SocketAddr,
    client: SocketAddr,
) -> Result<LoopbackPeer, PeerError> {
    resolve_loopback_peer_with_policy(server, client, LoopbackPeerPolicy::SamePrincipalOnly)
}

/// Resolve the client of a live accepted TCP stream under an explicit loopback attribution policy.
/// Keep the accepted socket open while calling this function.
pub fn resolve_loopback_peer_with_policy(
    server: SocketAddr,
    client: SocketAddr,
    policy: LoopbackPeerPolicy,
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
        platform::resolve_client(client, server, policy)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = policy;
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

pub(crate) fn parse_windows_sid(raw_sid: &str) -> Result<(&str, WindowsSid), ()> {
    let sid = raw_sid.trim();
    if BROAD_WINDOWS_SIDS.contains(&sid) {
        return Err(());
    }
    let rest = sid.strip_prefix("S-1-").ok_or(())?;
    let mut parts = rest.split('-');
    let first = parts.next().ok_or(())?;
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let authority = first
        .parse::<u64>()
        .ok()
        .filter(|&val| val <= WINDOWS_SID_MAX_AUTHORITY)
        .ok_or(())?;

    let mut subauthorities = [0u32; WINDOWS_SID_MAX_SUBAUTHORITIES];
    let mut subauth_count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let val = part.parse::<u32>().map_err(|_| ())?;
        let slot = subauthorities.get_mut(subauth_count).ok_or(())?;
        *slot = val;
        subauth_count = subauth_count.saturating_add(1);
    }
    let subauth_count_u8 = u8::try_from(subauth_count)
        .ok()
        .filter(|&count| count > 0)
        .ok_or(())?;
    Ok((
        sid,
        WindowsSid {
            authority,
            subauth_count: subauth_count_u8,
            subauthorities,
        },
    ))
}

#[cfg(test)]
pub(crate) fn is_windows_service_account_sid(raw_sid: &str) -> bool {
    let Ok(identities) = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded() else {
        return false;
    };
    is_declared_service_account_sid(raw_sid, identities)
}

#[cfg(any(windows, test))]
pub(crate) fn is_declared_service_account_sid(
    raw_sid: &str,
    identities: &grdr_wire::windows_identity::DeclaredWindowsIdentities,
) -> bool {
    let Ok((sid, _)) = parse_windows_sid(raw_sid) else {
        return false;
    };
    identities.is_trusted_service_sid(sid)
}

#[cfg(any(windows, test))]
fn is_ordinary_desktop_user_sid(sid: &WindowsSid) -> bool {
    if sid.subauth_count != 5 {
        return false;
    }
    let first = sid.subauthorities.first().copied();
    let last = sid.subauthorities.get(4).copied();
    match (sid.authority, first, last) {
        (5, Some(21), Some(rid)) => {
            rid == WIN_DOMAIN_USER_RID_ADMIN || rid >= WIN_DOMAIN_USER_RID_FIRST_ORDINARY
        }
        (12, Some(1), Some(_)) => true,
        _ => false,
    }
}

#[cfg(any(windows, test))]
pub(crate) fn classify_windows_peer_sid(
    caller_sid: &str,
    peer_sid: &str,
    peer_integrity_rid: Option<u32>,
    policy: LoopbackPeerPolicy,
    process: ProcessKey,
) -> Result<LoopbackPeer, PeerError> {
    let Ok(identities) = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded() else {
        return Err(PeerError::Unverifiable(
            "declared Windows service identities unavailable".to_owned(),
        ));
    };
    classify_windows_peer_sid_for(
        caller_sid,
        peer_sid,
        peer_integrity_rid,
        policy,
        process,
        identities,
    )
}

#[cfg(any(windows, test))]
pub(crate) fn classify_windows_peer_sid_for(
    caller_sid: &str,
    peer_sid: &str,
    peer_integrity_rid: Option<u32>,
    policy: LoopbackPeerPolicy,
    process: ProcessKey,
    identities: &grdr_wire::windows_identity::DeclaredWindowsIdentities,
) -> Result<LoopbackPeer, PeerError> {
    let Ok((clean_caller, parsed_caller)) = parse_windows_sid(caller_sid) else {
        return Err(PeerError::Unverifiable(
            "caller process SID is invalid".to_owned(),
        ));
    };
    let Ok((_, parsed_peer)) = parse_windows_sid(peer_sid) else {
        return Ok(LoopbackPeer::ForeignPrincipal);
    };
    if parsed_peer == parsed_caller {
        return Ok(LoopbackPeer::SamePrincipal {
            principal: LoopbackPrincipal::WindowsCurrentUser,
            process: Some(process),
        });
    }
    if policy == LoopbackPeerPolicy::SamePrincipalOnly
        || !is_declared_service_account_sid(clean_caller, identities)
    {
        return Ok(LoopbackPeer::ForeignPrincipal);
    }
    if !peer_integrity_rid.is_some_and(|rid| rid >= WIN_LOW_INTEGRITY_RID) {
        return Ok(LoopbackPeer::ForeignPrincipal);
    }
    if is_ordinary_desktop_user_sid(&parsed_peer) {
        return Ok(LoopbackPeer::DesktopUser {
            principal: LoopbackPrincipal::WindowsDesktopUser(parsed_peer),
            process: Some(process),
        });
    }
    Ok(LoopbackPeer::ForeignPrincipal)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PROCESS: ProcessKey = ProcessKey {
        pid: 4242,
        started_at_ticks: 987_654_321,
    };
    const SERVICE_PROXY_SID: &str = "S-1-5-80-2776176034-213987419-1168039080-462162903-2092057425";
    const DESKTOP_USER_A_SID: &str = "S-1-5-21-100-200-300-1001";
    const DESKTOP_USER_B_SID: &str = "S-1-5-21-100-200-300-1002";
    const ENTRA_USER_SID: &str = "S-1-12-1-100-200-300-400";

    #[test]
    fn windows_sid_parse_accepts_valid_and_rejects_broad_or_malformed() {
        assert!(WindowsSid::parse("S-1-5-18").is_some());
        assert!(WindowsSid::parse(SERVICE_PROXY_SID).is_some());
        assert!(WindowsSid::parse(DESKTOP_USER_A_SID).is_some());
        assert!(WindowsSid::parse(ENTRA_USER_SID).is_some());
        assert_ne!(
            WindowsSid::parse(DESKTOP_USER_A_SID),
            WindowsSid::parse(DESKTOP_USER_B_SID)
        );

        for rejected in [
            "",
            "S-1-1-0",
            "S-1-5-7",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-2-5-18",
            "S-1-5",
            "S-1-5-18-",
            "S-1-5-abc",
            "S-1-281474976710656-1",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        ] {
            assert!(
                WindowsSid::parse(rejected).is_none(),
                "expected SID to be rejected: {rejected}"
            );
        }
    }

    #[test]
    fn service_account_sid_matches_declared_guardrails_identities_only() {
        let declared_daemon =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-daemon").unwrap();
        let declared_engine =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-engine").unwrap();
        let declared_uplink =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-uplink").unwrap();
        for service_sid in [
            "S-1-5-18",
            declared_daemon.as_str(),
            declared_engine.as_str(),
            declared_uplink.as_str(),
            SERVICE_PROXY_SID,
        ] {
            assert!(
                is_windows_service_account_sid(service_sid),
                "expected declared service SID match: {service_sid}"
            );
        }
        let spooler_sid =
            grdr_wire::windows_identity::derive_windows_service_sid("Spooler").unwrap();
        for non_service_sid in [
            DESKTOP_USER_A_SID,
            ENTRA_USER_SID,
            "S-1-5-32-544",
            "S-1-5-80",
            "S-1-5-80-111111111-222222222-333333333-444444444-555555555",
            spooler_sid.as_str(),
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-11",
            "S-1-1-0",
        ] {
            assert!(
                !is_windows_service_account_sid(non_service_sid),
                "expected non-declared SID rejection: {non_service_sid}"
            );
        }
    }

    #[test]
    fn undeclared_foreign_service_local_service_and_network_service_are_refused_as_tcp_callers() {
        let spooler_sid =
            grdr_wire::windows_identity::derive_windows_service_sid("Spooler").unwrap();
        for foreign_service in [spooler_sid.as_str(), "S-1-5-19", "S-1-5-20"] {
            assert_eq!(
                classify_windows_peer_sid(
                    foreign_service,
                    DESKTOP_USER_A_SID,
                    Some(0x2000),
                    LoopbackPeerPolicy::ServiceToDesktopUser,
                    TEST_PROCESS,
                )
                .unwrap(),
                LoopbackPeer::ForeignPrincipal,
                "undeclared service `{foreign_service}` must be refused"
            );
        }

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_system",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            },
            {
              "role": "uplink",
              "brand_key": "windows_uplink_service",
              "account_kind": "network_service",
              "start_type": "demand",
              "sid_type": "restricted",
              "network": "outbound_server_and_updates",
              "outbound_network": true
            }
          ]
        }"#;
        let ids =
            grdr_wire::windows_identity::DeclaredWindowsIdentities::from_manifests(brand, custom)
                .unwrap();
        assert!(matches!(
            classify_windows_peer_sid_for(
                "S-1-5-20",
                DESKTOP_USER_A_SID,
                Some(0x2000),
                LoopbackPeerPolicy::ServiceToDesktopUser,
                TEST_PROCESS,
                &ids,
            )
            .unwrap(),
            LoopbackPeer::DesktopUser { .. }
        ));
        assert_eq!(
            classify_windows_peer_sid_for(
                "S-1-5-19",
                DESKTOP_USER_A_SID,
                Some(0x2000),
                LoopbackPeerPolicy::ServiceToDesktopUser,
                TEST_PROCESS,
                &ids,
            )
            .unwrap(),
            LoopbackPeer::ForeignPrincipal
        );
    }

    #[test]
    fn protected_service_caller_attributes_desktop_and_entra_users_with_low_or_higher_integrity() {
        for service_sid in [SERVICE_PROXY_SID, "S-1-5-18"] {
            for (user_sid, integrity_rid) in [
                (DESKTOP_USER_A_SID, 0x2000),
                (DESKTOP_USER_B_SID, 0x3000),
                ("S-1-5-21-100-200-300-500", 0x1000),
                (ENTRA_USER_SID, 0x2000),
            ] {
                let expected_sid = WindowsSid::parse(user_sid).unwrap();
                let classified = classify_windows_peer_sid(
                    service_sid,
                    user_sid,
                    Some(integrity_rid),
                    LoopbackPeerPolicy::ServiceToDesktopUser,
                    TEST_PROCESS,
                )
                .unwrap();
                assert_eq!(
                    classified,
                    LoopbackPeer::DesktopUser {
                        principal: LoopbackPrincipal::WindowsDesktopUser(expected_sid),
                        process: Some(TEST_PROCESS),
                    }
                );
            }
        }
    }

    #[test]
    fn same_principal_still_takes_precedence_for_same_sid() {
        for policy in [
            LoopbackPeerPolicy::SamePrincipalOnly,
            LoopbackPeerPolicy::ServiceToDesktopUser,
        ] {
            let classified = classify_windows_peer_sid(
                SERVICE_PROXY_SID,
                SERVICE_PROXY_SID,
                Some(0x4000),
                policy,
                TEST_PROCESS,
            )
            .unwrap();
            assert_eq!(
                classified,
                LoopbackPeer::SamePrincipal {
                    principal: LoopbackPrincipal::WindowsCurrentUser,
                    process: Some(TEST_PROCESS),
                }
            );
        }
    }

    #[test]
    fn cross_account_fails_closed_for_same_principal_policy_untrusted_callers_or_special_sids() {
        // Default SamePrincipalOnly refuses desktop users even when called by a service.
        assert_eq!(
            classify_windows_peer_sid(
                SERVICE_PROXY_SID,
                DESKTOP_USER_A_SID,
                Some(0x2000),
                LoopbackPeerPolicy::SamePrincipalOnly,
                TEST_PROCESS,
            )
            .unwrap(),
            LoopbackPeer::ForeignPrincipal
        );

        // ServiceToDesktopUser refuses Untrusted (0x0000) or missing integrity levels.
        for bad_integrity in [Some(0x0000), Some(0x0FFF), None] {
            assert_eq!(
                classify_windows_peer_sid(
                    SERVICE_PROXY_SID,
                    DESKTOP_USER_A_SID,
                    bad_integrity,
                    LoopbackPeerPolicy::ServiceToDesktopUser,
                    TEST_PROCESS,
                )
                .unwrap(),
                LoopbackPeer::ForeignPrincipal
            );
        }

        // User-to-user cross-account connections remain forbidden.
        assert_eq!(
            classify_windows_peer_sid(
                DESKTOP_USER_A_SID,
                DESKTOP_USER_B_SID,
                Some(0x2000),
                LoopbackPeerPolicy::ServiceToDesktopUser,
                TEST_PROCESS,
            )
            .unwrap(),
            LoopbackPeer::ForeignPrincipal
        );

        // Foreign services, built-in groups, guest/system placeholders, and broad SIDs fail closed.
        for disallowed_peer in [
            "S-1-5-18",
            "S-1-5-80-999-888-777",
            "S-1-5-21-100-200-300-501",
            "S-1-5-21-100-200-300-503",
            "S-1-5-21-100-200-300-504",
            "S-1-5-21-100-200-300-512",
            "S-1-5-21-100-200-300-513",
            "S-1-5-32-544",
            "S-1-5-11",
            "S-1-5-7",
            "not-a-sid",
        ] {
            assert_eq!(
                classify_windows_peer_sid(
                    SERVICE_PROXY_SID,
                    disallowed_peer,
                    Some(0x3000),
                    LoopbackPeerPolicy::ServiceToDesktopUser,
                    TEST_PROCESS,
                )
                .unwrap(),
                LoopbackPeer::ForeignPrincipal,
                "expected peer SID to fail closed: {disallowed_peer}"
            );
        }

        // Malformed caller SID fails as Unverifiable rather than silently attributing.
        assert!(matches!(
            classify_windows_peer_sid(
                "not-a-sid",
                DESKTOP_USER_A_SID,
                Some(0x2000),
                LoopbackPeerPolicy::ServiceToDesktopUser,
                TEST_PROCESS,
            ),
            Err(PeerError::Unverifiable(_))
        ));
    }
}
