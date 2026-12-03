// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::SensorError;
use crate::kernel_abi::{DNS_FAMILY_V4, DNS_FAMILY_V6, DnsMapKey, DnsMapValue, fnv1a_64};

pub const MAX_DNS_LABEL_HOPS: usize = 16;
const DNS_TYPE_CNAME: u16 = 5;

/// Receives the name to address entries the interposer learns, for the kernel `dns_map`.
pub trait DnsSink {
    fn record_dns(&mut self, key: DnsMapKey, value: DnsMapValue) -> Result<(), SensorError>;
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanonicalIpKey {
    pub family: u8,
    pub bytes: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCorrelationEntry {
    pub domain: String,
    pub domain_hash: u64,
    pub cgroup_id: u64,
    pub expires_ns: u64,
}

#[derive(Debug)]
pub struct DnsCorrelationMap {
    capacity: usize,
    next_seq: u64,
    entries: HashMap<ScopedIpKey, (u64, DnsCorrelationEntry)>,
    lru_order: VecDeque<(u64, ScopedIpKey)>,
}

/// An address as one cgroup resolved it: another cgroup that learns the same address does not
/// inherit the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScopedIpKey {
    pub cgroup_id: u64,
    pub ip: CanonicalIpKey,
}

impl CanonicalIpKey {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self {
                    family: DNS_FAMILY_V4,
                    bytes: [
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, o[0], o[1], o[2], o[3],
                    ],
                }
            }
            IpAddr::V6(v6) => Self {
                family: DNS_FAMILY_V6,
                bytes: v6.octets(),
            },
        }
    }

    pub const fn to_bpf_key(self, cgroup_id: u64) -> DnsMapKey {
        DnsMapKey {
            cgroup_id,
            ip: self.bytes,
            family: self.family,
            _pad: [0; 7],
        }
    }
}

impl DnsCorrelationMap {
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            capacity: cap,
            next_seq: 1,
            entries: HashMap::with_capacity(cap.min(1024)),
            lru_order: VecDeque::with_capacity(cap.min(1024)),
        }
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn insert(
        &mut self,
        ip: IpAddr,
        domain: &str,
        cgroup_id: u64,
        expires_ns: u64,
    ) -> ScopedIpKey {
        let key = ScopedIpKey {
            cgroup_id,
            ip: CanonicalIpKey::from_ip(ip),
        };
        let domain_lower = normalise_name(domain);
        let domain_hash = fnv1a_64(domain_lower.as_bytes());
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            while let Some((seq, evicted)) = self.lru_order.pop_front() {
                if let Some((cur_seq, _)) = self.entries.get(&evicted)
                    && *cur_seq == seq
                {
                    self.entries.remove(&evicted);
                    break;
                }
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.insert(
            key,
            (
                seq,
                DnsCorrelationEntry {
                    domain: domain_lower,
                    domain_hash,
                    cgroup_id,
                    expires_ns,
                },
            ),
        );
        self.lru_order.push_back((seq, key));
        key
    }

    pub fn get(&self, cgroup_id: u64, ip: IpAddr) -> Option<&DnsCorrelationEntry> {
        let key = ScopedIpKey {
            cgroup_id,
            ip: CanonicalIpKey::from_ip(ip),
        };
        self.entries.get(&key).map(|(_, entry)| entry)
    }

    pub fn sync_to_bpf_map(&self, sink: &mut impl DnsSink) -> Result<usize, SensorError> {
        let mut count = 0usize;
        for (key, (_, val)) in &self.entries {
            let k = key.ip.to_bpf_key(key.cgroup_id);
            let v = DnsMapValue {
                domain_hash: val.domain_hash,
                cgroup_id: val.cgroup_id,
                expires_ns: val.expires_ns,
                flags: 0,
                _pad: 0,
            };
            sink.record_dns(k, v)?;
            count = count.saturating_add(1);
        }
        Ok(count)
    }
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
            let (target, _) = read_dns_name(pkt, rdata_start)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER_TAIL: [u8; 8] = [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    fn response(question: &str, records: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        let mut pkt = vec![0x12, 0x34, 0x81, 0x80];
        pkt.extend_from_slice(&HEADER_TAIL);
        if let Some(count) = pkt.get_mut(6..8) {
            count.copy_from_slice(&u16::try_from(records.len()).unwrap_or(0).to_be_bytes());
        }
        pkt.extend_from_slice(&encode_name(question));
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        for (owner, rtype, rdata) in records {
            pkt.extend_from_slice(&encode_name(owner));
            pkt.extend_from_slice(&rtype.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x01]);
            pkt.extend_from_slice(&60u32.to_be_bytes());
            pkt.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
            pkt.extend_from_slice(rdata);
        }
        pkt
    }

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(u8::try_from(label.len()).unwrap_or(0));
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn answers_for_names_the_client_did_not_ask_about_are_dropped() {
        let pkt = response(
            "api.example.com",
            &[
                ("api.example.com", 1, vec![198, 51, 100, 7]),
                ("bank.example.net", 1, vec![203, 0, 113, 9]),
            ],
        );
        let parsed = parse_dns_response(&pkt).expect("parse");
        let kept = parsed.answers_in_bailiwick();
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept.first().map(|a| a.ip),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }

    #[test]
    fn a_cname_chain_from_the_question_name_is_in_bailiwick() {
        let pkt = response(
            "www.example.com",
            &[
                ("www.example.com", 5, encode_name("edge.cdn.example.net")),
                ("edge.cdn.example.net", 1, vec![198, 51, 100, 8]),
                ("unrelated.example.org", 1, vec![203, 0, 113, 1]),
            ],
        );
        let parsed = parse_dns_response(&pkt).expect("parse");
        let kept = parsed.answers_in_bailiwick();
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept.first().map(|a| a.domain.as_str()),
            Some("edge.cdn.example.net")
        );
    }

    #[test]
    fn a_cname_loop_ends_without_looping_forever() {
        let pkt = response(
            "a.example.com",
            &[
                ("a.example.com", 5, encode_name("b.example.com")),
                ("b.example.com", 5, encode_name("a.example.com")),
                ("b.example.com", 1, vec![198, 51, 100, 9]),
            ],
        );
        let parsed = parse_dns_response(&pkt).expect("parse");
        assert_eq!(parsed.answers_in_bailiwick().len(), 1);
    }

    #[test]
    fn a_name_learned_by_one_cgroup_is_not_visible_to_another() {
        let mut map = DnsCorrelationMap::new(8);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        map.insert(ip, "api.example.com", 7, 1_000);
        assert!(map.get(7, ip).is_some());
        assert!(map.get(8, ip).is_none());
        assert_eq!(
            map.get(7, ip).map(|entry| entry.domain.as_str()),
            Some("api.example.com")
        );
    }

    #[test]
    fn rejects_malformed_dns_names_forward_ptrs_and_reserved_labels() {
        let mut forward_ptr = vec![
            0x01, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        forward_ptr.extend_from_slice(&[0xc0, 0x20, 0x00, 0x01, 0x00, 0x01]);
        assert!(parse_dns_response(&forward_ptr).is_err());

        let mut reserved_bits = vec![
            0x01, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        reserved_bits.extend_from_slice(&[0x40, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(parse_dns_response(&reserved_bits).is_err());

        let mut ctl_label = vec![
            0x01, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        ctl_label.extend_from_slice(&[0x03, b'a', 0x00, b'b', 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(parse_dns_response(&ctl_label).is_err());
    }
}
