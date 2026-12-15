// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrustedProxyCidr {
    network: IpAddr,
    prefix: u8,
}

impl TrustedProxyCidr {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (addr_str, prefix_str) = match trimmed.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (trimmed, None),
        };
        let ip = canonical_ip(
            addr_str
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid proxy IP address `{addr_str}`"))?,
        );
        let prefix_bits = match ip {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        let prefix = match prefix_str {
            Some(raw_prefix) => {
                let parsed: u8 = raw_prefix
                    .parse()
                    .map_err(|_| format!("invalid CIDR prefix `{raw_prefix}`"))?;
                if parsed > prefix_bits {
                    return Err(format!("CIDR prefix `/{parsed}` out of range"));
                }
                parsed
            }
            None => prefix_bits,
        };
        Ok(Self {
            network: ip,
            prefix,
        })
    }

    fn contains(self, addr: IpAddr) -> bool {
        let addr = canonical_ip(addr);
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let shift = 32u32.saturating_sub(u32::from(self.prefix));
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    u32::MAX.checked_shl(shift).unwrap_or(0)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let shift = 128u32.saturating_sub(u32::from(self.prefix));
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    u128::MAX.checked_shl(shift).unwrap_or(0)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

pub(crate) fn parse_trusted_proxies(raw: &[String]) -> Result<Vec<TrustedProxyCidr>, String> {
    let mut out = Vec::new();
    for entry in raw {
        let trimmed = entry.trim();
        if !trimmed.is_empty() {
            out.push(TrustedProxyCidr::parse(trimmed)?);
        }
    }
    Ok(out)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn is_trusted_proxy(ip: IpAddr, trusted: &[TrustedProxyCidr]) -> bool {
    trusted.iter().any(|cidr| cidr.contains(ip))
}

pub(crate) fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &[TrustedProxyCidr],
) -> String {
    let Some(peer_addr) = peer.map(|info| canonical_ip(info.ip())) else {
        return "local".to_owned();
    };
    if !is_trusted_proxy(peer_addr, trusted) {
        return peer_addr.to_string();
    }
    let mut leftmost_valid = None;
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(text) = value.to_str() else {
            return peer_addr.to_string();
        };
        for part in text.split(',').rev() {
            let Ok(ip) = part.trim().parse::<IpAddr>() else {
                return peer_addr.to_string();
            };
            let canonical = canonical_ip(ip);
            if !is_trusted_proxy(canonical, trusted) {
                return canonical.to_string();
            }
            leftmost_valid = Some(canonical);
        }
    }
    leftmost_valid.unwrap_or(peer_addr).to_string()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use axum::http::{HeaderMap, HeaderValue};

    use super::{client_ip, parse_trusted_proxies};

    #[test]
    fn parse_trusted_proxies_validates_ipv4_ipv6_and_skips_empty_entries() {
        let parsed = parse_trusted_proxies(&[
            "  ".to_owned(),
            "10.0.0.0/8".to_owned(),
            "::ffff:192.0.2.1".to_owned(),
            "2001:db8::/32".to_owned(),
        ])
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert!(parsed[0].contains("10.42.0.1".parse().unwrap()));
        assert!(parsed[1].contains("192.0.2.1".parse().unwrap()));
        assert!(parsed[2].contains("2001:db8:1::5".parse().unwrap()));

        let bad_ip = parse_trusted_proxies(&["not-an-ip/24".to_owned()]).unwrap_err();
        assert!(bad_ip.contains("invalid proxy IP address"));

        let bad_prefix = parse_trusted_proxies(&["10.0.0.0/33".to_owned()]).unwrap_err();
        assert!(bad_prefix.contains("out of range"));

        let bad_mapped = parse_trusted_proxies(&["::ffff:10.0.0.0/64".to_owned()]).unwrap_err();
        assert!(bad_mapped.contains("out of range"));

        let bad_num = parse_trusted_proxies(&["10.0.0.0/abc".to_owned()]).unwrap_err();
        assert!(bad_num.contains("invalid CIDR prefix"));
    }

    #[test]
    fn client_ip_walks_trusted_hops_and_rejects_untrusted_spoofing() {
        let trusted = parse_trusted_proxies(&["10.0.0.0/8".to_owned()]).unwrap();
        let proxy_peer: SocketAddr = "[::ffff:10.0.0.5]:44321".parse().unwrap();
        let direct_peer: SocketAddr = "203.0.113.7:44321".parse().unwrap();

        assert_eq!(client_ip(&HeaderMap::new(), None, &trusted), "local");

        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.55"));
        assert_eq!(
            client_ip(&spoofed, Some(direct_peer), &trusted),
            "203.0.113.7"
        );

        let mut chained = HeaderMap::new();
        chained.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.9, 10.0.0.1"),
        );
        chained.append("x-forwarded-for", HeaderValue::from_static("10.0.0.2"));
        assert_eq!(
            client_ip(&chained, Some(proxy_peer), &trusted),
            "198.51.100.9"
        );

        let mut all_trusted = HeaderMap::new();
        all_trusted.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 10.0.0.2"),
        );
        assert_eq!(
            client_ip(&all_trusted, Some(proxy_peer), &trusted),
            "10.0.0.1"
        );

        let mut malformed = HeaderMap::new();
        malformed.insert("x-forwarded-for", HeaderValue::from_static("garbage"));
        assert_eq!(
            client_ip(&malformed, Some(proxy_peer), &trusted),
            "10.0.0.5"
        );

        let zero_mask = parse_trusted_proxies(&["0.0.0.0/0".to_owned()]).unwrap();
        assert!(zero_mask[0].contains("198.51.100.1".parse::<IpAddr>().unwrap()));
    }
}
