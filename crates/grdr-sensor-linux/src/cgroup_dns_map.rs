// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::SensorError;
use crate::bpf_loader::{OwnedBpfFd, bpf_map_update_bytes};
use crate::bpf_uapi::{
    DNS_FAMILY_V4, DNS_FAMILY_V6, DNS_MAP_MAX_ENTRIES, DnsMapKey, DnsMapValue, fnv1a_64_bytes,
};

pub const MAX_DNS_LABEL_HOPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswerRecord {
    pub domain: String,
    pub ip: IpAddr,
    pub ttl_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsPacket {
    pub tx_id: u16,
    pub query_name: String,
    pub answers: Vec<DnsAnswerRecord>,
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
    entries: HashMap<CanonicalIpKey, (u64, DnsCorrelationEntry)>,
    lru_order: VecDeque<(u64, CanonicalIpKey)>,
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

    pub const fn to_bpf_key(self) -> DnsMapKey {
        DnsMapKey {
            ip: self.bytes,
            family: self.family,
            _pad: [0; 7],
        }
    }
}

impl DnsCorrelationMap {
    pub fn new(max_entries: usize) -> Self {
        let cap = if max_entries == 0 {
            DNS_MAP_MAX_ENTRIES
        } else {
            max_entries.min(DNS_MAP_MAX_ENTRIES)
        };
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
    ) -> CanonicalIpKey {
        let key = CanonicalIpKey::from_ip(ip);
        let domain_lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let domain_hash = fnv1a_64_bytes(domain_lower.as_bytes());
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

    pub fn get(&self, ip: IpAddr) -> Option<&DnsCorrelationEntry> {
        self.entries
            .get(&CanonicalIpKey::from_ip(ip))
            .map(|(_, entry)| entry)
    }

    pub fn sync_to_bpf_map(&self, bpf_dns_map: &OwnedBpfFd) -> Result<usize, SensorError> {
        let mut count = 0usize;
        for (key, (_, val)) in &self.entries {
            let k = key.to_bpf_key();
            let v = DnsMapValue {
                domain_hash: val.domain_hash,
                cgroup_id: val.cgroup_id,
                expires_ns: val.expires_ns,
                flags: 0,
                _pad: 0,
            };
            bpf_map_update_bytes(bpf_dns_map, &k.to_abi_bytes(), &v.to_abi_bytes(), 0)?;
            count = count.saturating_add(1);
        }
        Ok(count)
    }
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
        if rtype == 1 && rdata.len() == 4 {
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
