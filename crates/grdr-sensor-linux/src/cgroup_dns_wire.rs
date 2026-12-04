// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::SensorError;

pub const MAX_DNS_LABEL_HOPS: usize = 16;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_QR_RESPONSE_MASK: u16 = 0x8000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswerRecord {
    pub domain: String,
    pub ip: IpAddr,
    pub ttl_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAlias {
    pub owner: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsPacket {
    pub tx_id: u16,
    pub query_name: String,
    pub answers: Vec<DnsAnswerRecord>,
    pub aliases: Vec<DnsAlias>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsQuery {
    pub tx_id: u16,
    pub query_name: String,
}

impl ParsedDnsPacket {
    /// Answers owned by the question name or by a name its CNAME chain reaches. A resolver can
    /// append records for names nobody asked about, and those must not label an address.
    pub fn answers_in_bailiwick(&self) -> Vec<&DnsAnswerRecord> {
        let mut chain = vec![normalise_name(&self.query_name)];
        for _ in 0..MAX_DNS_LABEL_HOPS {
            let Some(current) = chain.last() else { break };
            let next = self
                .aliases
                .iter()
                .find(|alias| normalise_name(&alias.owner) == *current)
                .map(|alias| normalise_name(&alias.target));
            match next {
                Some(target) if !chain.contains(&target) => chain.push(target),
                _ => break,
            }
        }
        self.answers
            .iter()
            .filter(|answer| chain.contains(&normalise_name(&answer.domain)))
            .collect()
    }
}

pub fn normalise_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn parse_dns_query(pkt: &[u8]) -> Result<ParsedDnsQuery, SensorError> {
    if pkt.len() < 12 {
        return Err(SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: "DNS header < 12 bytes".into(),
        });
    }
    let tx_id = read_be_u16(pkt, 0)?;
    let flags = read_be_u16(pkt, 2)?;
    if (flags & DNS_QR_RESPONSE_MASK) != 0 {
        return Err(SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: "DNS query has QR response bit set".into(),
        });
    }
    let qdcount = read_be_u16(pkt, 4)?;
    let ancount = read_be_u16(pkt, 6)?;
    if qdcount != 1 || ancount != 0 {
        return Err(SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: format!("DNS query requires qdcount=1 and ancount=0 (got {qdcount}/{ancount})"),
        });
    }
    let (query_name, next_off) = read_dns_name(pkt, 12)?;
    let end_off = next_off
        .checked_add(4)
        .ok_or_else(|| SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: "DNS question overflow".into(),
        })?;
    if end_off > pkt.len() {
        return Err(SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: "DNS question truncated".into(),
        });
    }
    if normalise_name(&query_name).is_empty() {
        return Err(SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: "DNS query name cannot be empty".into(),
        });
    }
    Ok(ParsedDnsQuery { tx_id, query_name })
}

pub fn parse_dns_response(pkt: &[u8]) -> Result<ParsedDnsPacket, SensorError> {
    if pkt.len() < 12 {
        return Err(SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: "DNS header < 12 bytes".into(),
        });
    }
    let tx_id = read_be_u16(pkt, 0)?;
    let qdcount = usize::from(read_be_u16(pkt, 4)?);
    let ancount = usize::from(read_be_u16(pkt, 6)?);
    let mut off = 12usize;
    let mut query_name = String::new();
    for idx in 0..qdcount {
        let (qname, next_off) = read_dns_name(pkt, off)?;
        if idx == 0 {
            query_name = qname;
        }
        off = next_off
            .checked_add(4)
            .ok_or_else(|| SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS question overflow".into(),
            })?;
        if off > pkt.len() {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS question truncated".into(),
            });
        }
    }
    let mut answers = Vec::with_capacity(ancount.min(32));
    let mut aliases = Vec::new();
    for _ in 0..ancount {
        if off >= pkt.len() {
            break;
        }
        let (name, after_name) = read_dns_name(pkt, off)?;
        let rtype = read_be_u16(pkt, after_name)?;
        let ttl = read_be_u32(pkt, after_name.saturating_add(4))?;
        let rdlen = usize::from(read_be_u16(pkt, after_name.saturating_add(8))?);
        let rdata_start = after_name.saturating_add(10);
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or_else(|| SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS RDATA overflow".into(),
            })?;
        let rdata = pkt
            .get(rdata_start..rdata_end)
            .ok_or_else(|| SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS RDATA truncated".into(),
            })?;
        if rtype == DNS_TYPE_CNAME {
            let (target, after_cname) = read_dns_name(pkt, rdata_start)?;
            if after_cname != rdata_end {
                return Err(SensorError::KernelProbe {
                    path: "dns-packet".into(),
                    detail: "DNS CNAME RDATA framing mismatch".into(),
                });
            }
            aliases.push(DnsAlias {
                owner: name,
                target,
            });
        } else if rtype == 1 && rdata.len() == 4 {
            let mut v4 = [0u8; 4];
            v4.copy_from_slice(rdata);
            answers.push(DnsAnswerRecord {
                domain: name,
                ip: IpAddr::V4(Ipv4Addr::from(v4)),
                ttl_secs: ttl,
            });
        } else if rtype == 28 && rdata.len() == 16 {
            let mut v6 = [0u8; 16];
            v6.copy_from_slice(rdata);
            answers.push(DnsAnswerRecord {
                domain: name,
                ip: IpAddr::V6(Ipv6Addr::from(v6)),
                ttl_secs: ttl,
            });
        }
        off = rdata_end;
    }
    Ok(ParsedDnsPacket {
        tx_id,
        query_name,
        answers,
        aliases,
    })
}

fn read_dns_name(pkt: &[u8], start: usize) -> Result<(String, usize), SensorError> {
    let mut out = String::new();
    let mut pos = start;
    let mut after_first_jump = None;
    let mut min_ptr = pkt.len();
    for _ in 0..MAX_DNS_LABEL_HOPS {
        let len_byte = *pkt.get(pos).ok_or_else(|| SensorError::KernelProbe {
            path: "dns-packet".into(),
            detail: "DNS label out of bounds".into(),
        })?;
        if len_byte == 0 {
            let end_pos = after_first_jump.unwrap_or_else(|| pos.saturating_add(1));
            return Ok((out, end_pos));
        }
        let kind_bits = len_byte & 0xc0;
        if kind_bits == 0xc0 {
            let ptr = usize::from(read_be_u16(pkt, pos)? & 0x3fff);
            if ptr >= pos || ptr >= min_ptr {
                return Err(SensorError::KernelProbe {
                    path: "dns-packet".into(),
                    detail: "DNS compression pointer forward or cyclic reference rejected".into(),
                });
            }
            if after_first_jump.is_none() {
                after_first_jump = Some(pos.saturating_add(2));
            }
            min_ptr = ptr;
            pos = ptr;
            continue;
        }
        if kind_bits != 0 {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: format!("unsupported DNS label type bits {:#x}", kind_bits),
            });
        }
        let label_len = usize::from(len_byte);
        let l_start = pos.saturating_add(1);
        let l_end = l_start
            .checked_add(label_len)
            .ok_or_else(|| SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS label overflow".into(),
            })?;
        let label = pkt
            .get(l_start..l_end)
            .ok_or_else(|| SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS label truncated".into(),
            })?;
        if label.iter().any(|b| b.is_ascii_control() || *b == b'.') {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS label contains control character or embedded dot".into(),
            });
        }
        let added = label.len().saturating_add(usize::from(!out.is_empty()));
        if out.len().saturating_add(added) > 255 {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS name exceeds 255 octets".into(),
            });
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label));
        pos = l_end;
    }
    Err(SensorError::KernelProbe {
        path: "dns-packet".into(),
        detail: "DNS compression pointer cycle limit exceeded".into(),
    })
}

fn read_be_u16(src: &[u8], off: usize) -> Result<u16, SensorError> {
    let end = off.checked_add(2).ok_or_else(|| SensorError::KernelProbe {
        path: "dns-packet".into(),
        detail: "u16 overflow".into(),
    })?;
    let slice = src.get(off..end).ok_or_else(|| SensorError::KernelProbe {
        path: "dns-packet".into(),
        detail: "u16 out of bounds".into(),
    })?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(slice);
    Ok(u16::from_be_bytes(arr))
}

fn read_be_u32(src: &[u8], off: usize) -> Result<u32, SensorError> {
    let end = off.checked_add(4).ok_or_else(|| SensorError::KernelProbe {
        path: "dns-packet".into(),
        detail: "u32 overflow".into(),
    })?;
    let slice = src.get(off..end).ok_or_else(|| SensorError::KernelProbe {
        path: "dns-packet".into(),
        detail: "u32 out of bounds".into(),
    })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_be_bytes(arr))
}
