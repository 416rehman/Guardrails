// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Hostname, IP, embedded-IPv4, and CIDR allow-list matching for `grdr egress`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::egress::EgressError;

pub fn parse_endpoint_host_port(raw: &str) -> Result<(String, u16), EgressError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('\\')
    {
        return Err(EgressError::MalformedDestination(raw.to_owned()));
    }

    let (default_port, after_scheme) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (443_u16, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (80_u16, rest)
    } else if trimmed.contains("://") {
        return Err(EgressError::MalformedDestination(raw.to_owned()));
    } else {
        (443_u16, trimmed)
    };

    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(EgressError::MalformedDestination(raw.to_owned()));
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_part, rest)) = after_open.split_once(']') else {
            return Err(EgressError::MalformedDestination(raw.to_owned()));
        };
        let ip: Ipv6Addr = ip_part
            .parse()
            .map_err(|_| EgressError::MalformedDestination(raw.to_owned()))?;
        let port = parse_optional_port(rest, default_port)?;
        return Ok((ip.to_string(), port));
    }

    let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        (h, parse_port_str(p_str, raw)?)
    } else {
        (authority, default_port)
    };

    let normalized = normalize_and_validate_host(host)
        .ok_or_else(|| EgressError::MalformedDestination(raw.to_owned()))?;
    Ok((normalized, port))
}

pub fn unwrap_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
        return Some(v4);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 -> embedded IPv4 in low 32 bits.
    if s0 == 0x0064 && s1 == 0xff9b && [s2, s3, s4, s5] == [0, 0, 0, 0] {
        let [a, b] = s6.to_be_bytes();
        let [c, d] = s7.to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    // 6to4 2002::/16 -> embedded IPv4 in segments 1..=2.
    if s0 == 0x2002 {
        let [a, b] = s1.to_be_bytes();
        let [c, d] = s2.to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    None
}

pub(crate) fn host_matches_allow_patterns(host: &str, patterns: &[String]) -> bool {
    let norm_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let is_valid_ip = norm_host.parse::<IpAddr>().is_ok();
    if !is_valid_ip && normalize_and_validate_host(&norm_host).is_none() {
        return false;
    }

    for raw_pat in patterns {
        let pat = raw_pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some((net_ip, prefix)) = parse_cidr(&pat)
            && let Ok(host_ip) = norm_host.parse::<IpAddr>()
            && ip_in_cidr(host_ip, net_ip, prefix)
        {
            return true;
        }
        if pat == norm_host {
            return true;
        }
        if let Some(suffix_body) = pat.strip_prefix("*.") {
            let dotted = format!(".{suffix_body}");
            if norm_host.ends_with(&dotted) {
                return true;
            }
        } else if pat.starts_with('.') && norm_host.ends_with(&pat) {
            return true;
        }
    }
    false
}

fn normalize_and_validate_host(raw_host: &str) -> Option<String> {
    let trimmed = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.contains(':') || trimmed.len() > 253 {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Some(ip.to_string());
    }
    if looks_like_non_canonical_ip_literal(&trimmed) {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    Some(trimmed)
}

fn looks_like_non_canonical_ip_literal(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    let all_numeric_forms = labels.iter().all(|seg| {
        if let Some(hex) = seg.strip_prefix("0x") {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit())
        }
    });
    if all_numeric_forms {
        return true;
    }
    labels
        .last()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_optional_port(rest: &str, default_port: u16) -> Result<u16, EgressError> {
    if rest.is_empty() {
        return Ok(default_port);
    }
    let Some(p_str) = rest.strip_prefix(':') else {
        return Err(EgressError::MalformedDestination(rest.to_owned()));
    };
    parse_port_str(p_str, rest)
}

fn parse_port_str(p_str: &str, raw: &str) -> Result<u16, EgressError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EgressError::MalformedDestination(raw.to_owned()));
    }
    let port = p_str
        .parse::<u16>()
        .map_err(|_| EgressError::MalformedDestination(raw.to_owned()))?;
    if port == 0 {
        return Err(EgressError::MalformedDestination(raw.to_owned()));
    }
    Ok(port)
}

fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let (ip_str, mask_str) = raw.split_once('/')?;
    let ip: IpAddr = ip_str.parse().ok()?;
    let prefix: u8 = mask_str.parse().ok()?;
    let max_bits = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_bits {
        return None;
    }
    Some((ip, prefix))
}

fn ip_in_cidr(host: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (host, network) {
        (IpAddr::V4(h), IpAddr::V4(n)) => v4_in_cidr(h, n, prefix),
        (IpAddr::V6(h), IpAddr::V4(n)) => {
            unwrap_embedded_ipv4(h).is_some_and(|v4| v4_in_cidr(v4, n, prefix))
        }
        (IpAddr::V6(h), IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX
                .checked_shl(u32::from(128_u8.saturating_sub(prefix)))
                .unwrap_or(0);
            (ipv6_to_u128(h) & mask) == (ipv6_to_u128(n) & mask)
        }
        _ => false,
    }
}

fn v4_in_cidr(h: Ipv4Addr, n: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX
        .checked_shl(u32::from(32_u8.saturating_sub(prefix)))
        .unwrap_or(0);
    (ipv4_to_u32(h) & mask) == (ipv4_to_u32(n) & mask)
}

fn ipv4_to_u32(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

fn ipv6_to_u128(ip: Ipv6Addr) -> u128 {
    u128::from_be_bytes(ip.octets())
}
