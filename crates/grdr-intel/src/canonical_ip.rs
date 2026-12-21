// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embedded IPv4-in-IPv6 and non-canonical IPv4 parsers for observable normalization (`docs/design/14`).

use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    let is_nat64 = segs.first() == Some(&0x0064)
        && segs.get(1) == Some(&0xFF9B)
        && segs.get(2) == Some(&0)
        && segs.get(3) == Some(&0)
        && segs.get(4) == Some(&0)
        && segs.get(5) == Some(&0);
    if is_nat64 && let (Some(&hi), Some(&lo)) = (segs.get(6), segs.get(7)) {
        return Some(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
    }
    let is_compat = segs.first() == Some(&0)
        && segs.get(1) == Some(&0)
        && segs.get(2) == Some(&0)
        && segs.get(3) == Some(&0)
        && segs.get(4) == Some(&0)
        && segs.get(5) == Some(&0)
        && !(segs.get(6) == Some(&0) && matches!(segs.get(7), Some(&0) | Some(&1)));
    if is_compat && let (Some(&hi), Some(&lo)) = (segs.get(6), segs.get(7)) {
        return Some(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
    }
    None
}

pub(crate) fn parse_non_canonical_ipv4(raw: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = raw.split('.').collect();
    match parts.as_slice() {
        [single] => parse_ip_part(single).map(Ipv4Addr::from),
        [a, b] => {
            let p0 = u8::try_from(parse_ip_part(a)?).ok()?;
            let tail = parse_ip_part(b)?;
            if tail > 0x00FF_FFFF {
                return None;
            }
            Some(Ipv4Addr::from((u32::from(p0) << 24) | tail))
        }
        [a, b, c] => {
            let p0 = u8::try_from(parse_ip_part(a)?).ok()?;
            let p1 = u8::try_from(parse_ip_part(b)?).ok()?;
            let tail = parse_ip_part(c)?;
            if tail > 0xFFFF {
                return None;
            }
            Some(Ipv4Addr::from(
                (u32::from(p0) << 24) | (u32::from(p1) << 16) | tail,
            ))
        }
        [a, b, c, d] => {
            let p0 = u8::try_from(parse_ip_part(a)?).ok()?;
            let p1 = u8::try_from(parse_ip_part(b)?).ok()?;
            let p2 = u8::try_from(parse_ip_part(c)?).ok()?;
            let p3 = u8::try_from(parse_ip_part(d)?).ok()?;
            Some(Ipv4Addr::new(p0, p1, p2, p3))
        }
        _ => None,
    }
}

fn parse_ip_part(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if part.len() > 1
        && part.starts_with('0')
        && part.bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        u32::from_str_radix(part, 8).ok()
    } else if part.bytes().all(|b| b.is_ascii_digit()) {
        part.parse::<u32>().ok()
    } else {
        None
    }
}
