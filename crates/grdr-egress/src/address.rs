// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Which addresses and host names a delivery may reach. Internal address space is the
//! `grdr-wire` dialer's definition plus the IPv6 benchmarking range, which no delivery needs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::Ipv6Net;

/// Cloud metadata names, refused even inside an allowed internal range.
const METADATA_HOST_NAMES: &[&str] = &["metadata", "metadata.google.internal"];

/// Names that only ever reach the local host or the local network.
const INTERNAL_HOST_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
];
const INTERNAL_HOST_SUFFIXES: &[&str] =
    &[".localhost", ".local", ".internal", ".localdomain", ".arpa"];

/// Cloud instance metadata endpoints (AWS, GCP, Azure, ECS, Alibaba).
const METADATA_V4: &[[u8; 4]] = &[
    [169, 254, 169, 254],
    [169, 254, 170, 2],
    [100, 100, 100, 200],
];
const AWS_METADATA_V6: [u16; 8] = [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];

const NAT64_WELL_KNOWN: [u16; 6] = [0x0064, 0xff9b, 0, 0, 0, 0];
const SIX_TO_FOUR: u16 = 0x2002;
/// 2001:2::/48 (RFC 5180).
const BENCHMARK_V6: [u16; 3] = [0x2001, 0x0002, 0];

/// IPv6 prefixes that carry or tunnel an IPv4 address: IPv4-compatible, IPv4-mapped, NAT64
/// (well-known and local-use), Teredo and 6to4. An allowed range must not overlap them,
/// because their first and last addresses say nothing about the IPv4 addresses in between.
const IPV4_CARRYING_V6: &[([u16; 8], u8)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0], 96),
    ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
    ([0x0064, 0xff9b, 0, 0, 0, 0, 0, 0], 96),
    ([0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0], 48),
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 32),
    ([SIX_TO_FOUR, 0, 0, 0, 0, 0, 0, 0], 16),
];

const MAX_DNS_LABEL_BYTES: usize = 63;

/// True for an address that is never a delivery destination, whatever the organisation allows.
#[must_use]
pub fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || METADATA_V4.contains(&v4.octets())
        }
        IpAddr::V6(v6) => {
            if let Some(embedded) = embedded_ipv4(v6) {
                return is_metadata_ip(IpAddr::V4(embedded));
            }
            v6.segments() == AWS_METADATA_V6 || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

/// True for loopback, private, link-local, shared, documentation and other special-use space.
#[must_use]
pub fn is_internal_ip(ip: IpAddr) -> bool {
    grdr_wire::dialer::is_non_public_ip(ip)
        || matches!(ip, IpAddr::V6(v6) if v6.segments().starts_with(&BENCHMARK_V6))
}

/// True when `net` shares any address with a prefix that carries an IPv4 address.
pub(crate) fn overlaps_ipv4_carrying_v6(net: &Ipv6Net) -> bool {
    IPV4_CARRYING_V6.iter().any(|(segments, prefix)| {
        Ipv6Net::new(Ipv6Addr::from(*segments), *prefix)
            .is_ok_and(|carrying| carrying.contains(net) || net.contains(&carrying))
    })
}

pub(crate) fn is_metadata_host_name(host: &str) -> bool {
    METADATA_HOST_NAMES.contains(&normalise_name(host).as_str())
}

pub(crate) fn is_internal_host_name(host: &str) -> bool {
    let lower = normalise_name(host);
    INTERNAL_HOST_NAMES.contains(&lower.as_str())
        || INTERNAL_HOST_SUFFIXES.iter().any(|s| lower.ends_with(s))
}

pub(crate) fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_DNS_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// True when `suffix` is a DNS name, optionally with one leading dot.
#[must_use]
pub fn is_valid_dns_suffix(suffix: &str) -> bool {
    let trimmed = suffix.strip_prefix('.').unwrap_or(suffix);
    !trimmed.is_empty() && trimmed.split('.').all(is_valid_dns_label)
}

/// True when `host` is `suffix` or a subdomain of it.
#[must_use]
pub fn matches_dns_suffix(host: &str, suffix: &str) -> bool {
    if !is_valid_dns_suffix(suffix) {
        return false;
    }
    let host_l = normalise_name(host);
    let suffix_l = suffix.trim_start_matches('.').to_ascii_lowercase();
    host_l == suffix_l
        || host_l
            .strip_suffix(suffix_l.as_str())
            .is_some_and(|head| head.ends_with('.'))
}

fn normalise_name(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// The IPv4 address carried inside a mapped, compatible, NAT64 or 6to4 IPv6 address.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(mapped);
    }
    if let Some(compat) = v6.to_ipv4() {
        return Some(compat);
    }
    let seg = v6.segments();
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seg;
    if [s0, s1, s2, s3, s4, s5] == NAT64_WELL_KNOWN {
        return Some(ipv4_from_segments(s6, s7));
    }
    if s0 == SIX_TO_FOUR {
        return Some(ipv4_from_segments(s1, s2));
    }
    None
}

fn ipv4_from_segments(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}
