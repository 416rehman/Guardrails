// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use crate::SensorError;
pub use crate::cgroup_dns_wire::{
    DnsAlias, DnsAnswerRecord, MAX_DNS_LABEL_HOPS, ParsedDnsPacket, ParsedDnsQuery, normalise_name,
    parse_dns_query, parse_dns_response,
};
use crate::kernel_abi::{DNS_FAMILY_V4, DnsMapKey, DnsMapValue, canonicalize_v6_ip, fnv1a_64};

const LRU_COMPACT_FLOOR: usize = 64;

/// Receives the name to address entries the interposer learns, for the kernel `dns_map`.
pub trait DnsSink {
    fn record_dns(&mut self, key: DnsMapKey, value: DnsMapValue) -> Result<(), SensorError>;

    fn remove_dns(&mut self, _key: DnsMapKey) -> Result<(), SensorError> {
        Ok(())
    }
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsBpfDelta {
    pub removals: Vec<DnsMapKey>,
    pub upserts: Vec<(DnsMapKey, DnsMapValue)>,
}

#[derive(Debug)]
pub struct DnsCorrelationMap {
    capacity: usize,
    next_seq: u64,
    entries: HashMap<ScopedIpKey, (u64, DnsCorrelationEntry)>,
    lru_order: VecDeque<(u64, ScopedIpKey)>,
    pending_updates: HashSet<ScopedIpKey>,
    pending_evictions: HashSet<ScopedIpKey>,
}

/// An address as one cgroup resolved it: another cgroup that learns the same address does not
/// inherit the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScopedIpKey {
    pub cgroup_id: u64,
    pub ip: CanonicalIpKey,
}

impl DnsBpfDelta {
    pub fn is_empty(&self) -> bool {
        self.removals.is_empty() && self.upserts.is_empty()
    }

    pub fn apply(&self, sink: &mut impl DnsSink) -> Result<usize, SensorError> {
        let mut applied = 0usize;
        for &key in &self.removals {
            sink.remove_dns(key)?;
            applied = applied.saturating_add(1);
        }
        for &(key, value) in &self.upserts {
            sink.record_dns(key, value)?;
            applied = applied.saturating_add(1);
        }
        Ok(applied)
    }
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
            IpAddr::V6(v6) => {
                let (family, bytes) = canonicalize_v6_ip(v6.octets());
                Self { family, bytes }
            }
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
            pending_updates: HashSet::new(),
            pending_evictions: HashSet::new(),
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

    fn compact_lru_if_needed(&mut self) {
        let threshold = self.entries.len().saturating_mul(2).max(LRU_COMPACT_FLOOR);
        if self.lru_order.len() < threshold {
            return;
        }
        self.lru_order.retain(|(seq, key)| {
            self.entries
                .get(key)
                .is_some_and(|(cur_seq, _)| *cur_seq == *seq)
        });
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
                    self.pending_updates.remove(&evicted);
                    if self.pending_evictions.len() < self.capacity {
                        self.pending_evictions.insert(evicted);
                    }
                    break;
                }
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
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
        self.pending_evictions.remove(&key);
        self.pending_updates.insert(key);
        self.compact_lru_if_needed();
        key
    }

    pub fn get(&self, cgroup_id: u64, ip: IpAddr) -> Option<&DnsCorrelationEntry> {
        let key = ScopedIpKey {
            cgroup_id,
            ip: CanonicalIpKey::from_ip(ip),
        };
        self.entries.get(&key).map(|(_, entry)| entry)
    }

    pub fn has_pending_delta(&self) -> bool {
        !self.pending_evictions.is_empty() || !self.pending_updates.is_empty()
    }

    pub fn take_pending_delta(&mut self) -> DnsBpfDelta {
        let removals = self
            .pending_evictions
            .drain()
            .map(|key| key.ip.to_bpf_key(key.cgroup_id))
            .collect();
        let upserts = self
            .pending_updates
            .drain()
            .filter_map(|key| {
                let (_, val) = self.entries.get(&key)?;
                Some((
                    key.ip.to_bpf_key(key.cgroup_id),
                    DnsMapValue {
                        domain_hash: val.domain_hash,
                        cgroup_id: val.cgroup_id,
                        expires_ns: val.expires_ns,
                        flags: 0,
                        _pad: 0,
                    },
                ))
            })
            .collect();
        DnsBpfDelta { removals, upserts }
    }

    /// Applies pending evictions and upserts to `sink`, removing each key from the pending sets
    /// only after `sink` accepts it so transient BPF map errors never drop unapplied entries.
    pub fn sync_pending_to_bpf_map(
        &mut self,
        sink: &mut impl DnsSink,
    ) -> Result<usize, SensorError> {
        let mut applied = 0usize;
        let evictions: Vec<ScopedIpKey> = self.pending_evictions.iter().copied().collect();
        for key in evictions {
            sink.remove_dns(key.ip.to_bpf_key(key.cgroup_id))?;
            self.pending_evictions.remove(&key);
            applied = applied.saturating_add(1);
        }
        let updates: Vec<ScopedIpKey> = self.pending_updates.iter().copied().collect();
        for key in updates {
            let Some((_, val)) = self.entries.get(&key) else {
                self.pending_updates.remove(&key);
                continue;
            };
            let bpf_key = key.ip.to_bpf_key(key.cgroup_id);
            let bpf_val = DnsMapValue {
                domain_hash: val.domain_hash,
                cgroup_id: val.cgroup_id,
                expires_ns: val.expires_ns,
                flags: 0,
                _pad: 0,
            };
            sink.record_dns(bpf_key, bpf_val)?;
            self.pending_updates.remove(&key);
            applied = applied.saturating_add(1);
        }
        Ok(applied)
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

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

        let mut trailing_cname = encode_name("edge.example.net");
        trailing_cname.push(0x99);
        let bad_cname = response("www.example.com", &[("www.example.com", 5, trailing_cname)]);
        assert!(parse_dns_response(&bad_cname).is_err());
    }

    #[test]
    fn canonicalizes_v4_mapped_v6_bounds_lru_and_syncs_incrementally() {
        let v4 = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        let v4_mapped_v6: IpAddr = "::ffff:169.254.169.254".parse().expect("v4-mapped v6");
        assert_eq!(
            CanonicalIpKey::from_ip(v4),
            CanonicalIpKey::from_ip(v4_mapped_v6)
        );
        assert_eq!(CanonicalIpKey::from_ip(v4_mapped_v6).family, DNS_FAMILY_V4);

        let mut map = DnsCorrelationMap::new(4);
        for _ in 0..2_000 {
            map.insert(v4_mapped_v6, "api.example.com", 7, 10_000);
        }
        assert!(map.lru_order.len() <= LRU_COMPACT_FLOOR);
        assert!(map.get(7, v4).is_some());

        let delta1 = map.take_pending_delta();
        assert_eq!(delta1.upserts.len(), 1);
        assert!(delta1.removals.is_empty());
        assert!(map.take_pending_delta().is_empty());

        for octet in 1u8..=4 {
            map.insert(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)),
                "api.example.com",
                7,
                20_000,
            );
        }
        let delta2 = map.take_pending_delta();
        assert_eq!(delta2.removals.len(), 1);
        assert_eq!(delta2.upserts.len(), 4);
    }

    #[test]
    fn validates_incoming_dns_queries_strictly() {
        let mut valid = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        valid.extend_from_slice(&encode_name("api.example.com"));
        valid.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let parsed = parse_dns_query(&valid).expect("valid query");
        assert_eq!(parsed.tx_id, 0x1234);
        assert_eq!(parsed.query_name, "api.example.com");

        let mut qr_response = valid.clone();
        qr_response[2] |= 0x80;
        assert!(parse_dns_query(&qr_response).is_err());

        let mut zero_qd = valid.clone();
        zero_qd[5] = 0;
        assert!(parse_dns_query(&zero_qd).is_err());

        let mut has_answer = valid.clone();
        has_answer[7] = 1;
        assert!(parse_dns_query(&has_answer).is_err());

        let empty_root = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query(&empty_root).is_err());
    }

    struct FlakyDnsSink {
        fail_removals_left: usize,
        fail_records_left: usize,
        removed: Vec<DnsMapKey>,
        recorded: Vec<DnsMapKey>,
    }

    impl DnsSink for FlakyDnsSink {
        fn record_dns(&mut self, key: DnsMapKey, _value: DnsMapValue) -> Result<(), SensorError> {
            if self.fail_records_left > 0 {
                self.fail_records_left = self.fail_records_left.saturating_sub(1);
                return Err(SensorError::KernelProbe {
                    path: "dns_map".into(),
                    detail: "E2BIG".into(),
                });
            }
            self.recorded.push(key);
            Ok(())
        }

        fn remove_dns(&mut self, key: DnsMapKey) -> Result<(), SensorError> {
            if self.fail_removals_left > 0 {
                self.fail_removals_left = self.fail_removals_left.saturating_sub(1);
                return Err(SensorError::KernelProbe {
                    path: "dns_map".into(),
                    detail: "EAGAIN".into(),
                });
            }
            self.removed.push(key);
            Ok(())
        }
    }

    #[test]
    fn sync_pending_to_bpf_map_preserves_unapplied_items_on_sink_error() {
        let mut map = DnsCorrelationMap::new(2);
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        map.insert(ip1, "one.example", 7, 10_000);
        map.insert(ip2, "two.example", 7, 10_000);

        let mut sink = FlakyDnsSink {
            fail_removals_left: 0,
            fail_records_left: 0,
            removed: Vec::new(),
            recorded: Vec::new(),
        };
        assert_eq!(
            map.sync_pending_to_bpf_map(&mut sink)
                .expect("initial sync"),
            2
        );
        assert!(!map.has_pending_delta());

        map.insert(ip3, "three.example", 7, 20_000);
        assert!(map.has_pending_delta());

        sink.fail_removals_left = 1;
        assert!(map.sync_pending_to_bpf_map(&mut sink).is_err());
        assert!(map.has_pending_delta());
        assert!(sink.removed.is_empty());

        sink.fail_records_left = 1;
        assert!(map.sync_pending_to_bpf_map(&mut sink).is_err());
        assert_eq!(sink.removed.len(), 1);
        assert!(map.has_pending_delta());

        assert_eq!(
            map.sync_pending_to_bpf_map(&mut sink).expect("retry sync"),
            1
        );
        assert!(!map.has_pending_delta());
        assert_eq!(sink.removed.len(), 1);
        assert_eq!(sink.recorded.len(), 3);
    }
}
