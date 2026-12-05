// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Self-hosted server origins the `Standard` SSRF check admits on private or loopback addresses.

use std::net::{IpAddr, Ipv4Addr};

use crate::allowlist::{AllowEntry, ParsedHttpsTarget, ipv4_mask};
use crate::error::UplinkError;

/// Return true if `ip` belongs to an RFC 1918 private IPv4 network (`10/8`, `172.16/12`, `192.168/16`).
#[must_use]
pub fn is_rfc1918_ipv4(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.is_private())
}

/// The private server origins a dialer admits in `NetworkMode::Standard`. Configured origins name
/// RFC 1918 ranges or DNS names; only the one origin of a server whose TLS chains to an
/// administrator-pinned root may sit on a loopback address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivateServerOrigins {
    entries: Vec<AllowEntry>,
    loopback: bool,
}

impl PrivateServerOrigins {
    /// Origins from configuration: RFC 1918 ranges and DNS names, never loopback.
    pub fn configured(entries: Vec<AllowEntry>) -> Result<Self, UplinkError> {
        for entry in &entries {
            validate_private_server_origin(entry)?;
        }
        Ok(Self {
            entries,
            loopback: false,
        })
    }

    /// The pinned server's own origin, which may be a loopback address.
    #[must_use]
    pub fn pinned(target: &ParsedHttpsTarget) -> Self {
        Self {
            entries: vec![pinned_server_origin(target)],
            loopback: true,
        }
    }

    #[must_use]
    pub fn entries(&self) -> &[AllowEntry] {
        &self.entries
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `ip` is an address class these origins may reach: RFC 1918 always, loopback only
    /// for a pinned origin. Link-local and metadata addresses stay blocked.
    #[must_use]
    pub fn admits_address_class(&self, ip: IpAddr) -> bool {
        is_rfc1918_ipv4(ip) || (self.loopback && ip.is_loopback())
    }
}

/// The one origin a server whose TLS chains to an administrator-pinned root may use on a private
/// or loopback address: exactly its own host, nothing wider.
fn pinned_server_origin(target: &ParsedHttpsTarget) -> AllowEntry {
    match target.host_ip {
        Some(IpAddr::V4(v4)) => AllowEntry::CidrV4 {
            network: u32::from(v4),
            prefix_len: 32,
        },
        Some(IpAddr::V6(v6)) => AllowEntry::CidrV6 {
            network: u128::from(v6),
            prefix_len: 128,
        },
        None => AllowEntry::DnsSuffix {
            suffix: target.host.trim_end_matches('.').to_ascii_lowercase(),
        },
    }
}

/// Validate an explicitly configured self-hosted private origin rule: a DNS name or an RFC 1918
/// IPv4 range. Rejects loopback, link-local/IMDS and broad ranges such as `0.0.0.0/0`.
fn validate_private_server_origin(entry: &AllowEntry) -> Result<(), UplinkError> {
    match entry {
        AllowEntry::DnsSuffix { .. } => Ok(()),
        AllowEntry::CidrV4 {
            network,
            prefix_len,
        } => {
            let v4 = Ipv4Addr::from(*network);
            let broadcast = Ipv4Addr::from(*network | !ipv4_mask(*prefix_len));
            if *prefix_len < 8 || !v4.is_private() || !broadcast.is_private() {
                return Err(UplinkError::InvalidEndpoint {
                    detail: format!(
                        "explicit Standard private origin CIDR {v4}/{prefix_len} must fall wholly within RFC 1918 (/8 or tighter)"
                    ),
                });
            }
            Ok(())
        }
        AllowEntry::CidrV6 { .. } => Err(UplinkError::InvalidEndpoint {
            detail:
                "explicit Standard private origins only admit RFC 1918 IPv4 ranges or DNS names"
                    .to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::parse_https_target;

    #[test]
    fn a_pinned_server_origin_names_exactly_its_own_host_and_may_be_loopback() {
        let ip = parse_https_target("https://127.0.0.1:8443").expect("loopback");
        let origins = PrivateServerOrigins::pinned(&ip);
        assert!(origins.admits_address_class("127.0.0.1".parse().expect("ip")));
        assert_eq!(origins.entries().len(), 1);
        assert!(
            origins
                .entries()
                .iter()
                .all(|e| e.matches_ip("127.0.0.1".parse().expect("ip")))
        );
        assert!(
            !origins
                .entries()
                .iter()
                .any(|e| e.matches_ip("127.0.0.2".parse().expect("ip")))
        );

        let lab = parse_https_target("https://grdr.lab.internal").expect("lab");
        let named = PrivateServerOrigins::pinned(&lab);
        assert!(
            named
                .entries()
                .iter()
                .any(|e| e.matches_host("grdr.lab.internal"))
        );
        assert!(
            !named
                .entries()
                .iter()
                .any(|e| e.matches_host("other.lab.internal"))
        );

        let v6 = parse_https_target("https://[::1]:8443").expect("v6 loopback");
        assert!(PrivateServerOrigins::pinned(&v6).admits_address_class("::1".parse().expect("ip")));
    }

    #[test]
    fn configured_origins_never_reach_loopback_link_local_or_broad_ranges() {
        for raw in [
            "169.254.169.254/32",
            "0.0.0.0/0",
            "8.8.8.0/24",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "::1/128",
            "fe80::1/128",
        ] {
            let entry = AllowEntry::parse(raw).expect("parses");
            assert!(
                PrivateServerOrigins::configured(vec![entry]).is_err(),
                "{raw}"
            );
        }
        let named =
            PrivateServerOrigins::configured(vec![AllowEntry::parse("localhost").expect("name")])
                .expect("a DNS name is allowed");
        assert!(!named.admits_address_class("127.0.0.1".parse().expect("ip")));
        assert!(!named.admits_address_class("::1".parse().expect("ip")));
        assert!(!named.admits_address_class("169.254.169.254".parse().expect("ip")));
        assert!(named.admits_address_class("10.1.2.3".parse().expect("ip")));
    }
}
