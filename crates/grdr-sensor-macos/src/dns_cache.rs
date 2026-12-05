// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::tls_dns::DnsParsedPacket;

const DEFAULT_DNS_CACHE_CAPACITY: usize = 4_096;
const MIN_DNS_CACHE_CAPACITY: usize = 16;
const MAX_DNS_TTL_SECS: u32 = 86_400;

/// The process a DNS answer was resolved for. An answer only names the flows of
/// the same process, so one agent's lookups never label another process's egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DnsFlowScope {
    pub uid: u32,
    pub audit_session_id: u32,
    pub pid: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedDomainEntry {
    domain: String,
    expires_epoch_s: u64,
}

#[derive(Debug, Clone)]
pub struct DnsDomainIpCache {
    capacity: usize,
    entries: BTreeMap<(DnsFlowScope, IpAddr), CachedDomainEntry>,
}

impl Default for DnsDomainIpCache {
    fn default() -> Self {
        Self::new(DEFAULT_DNS_CACHE_CAPACITY)
    }
}

impl DnsDomainIpCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(MIN_DNS_CACHE_CAPACITY),
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn record_response(
        &mut self,
        scope: DnsFlowScope,
        parsed: &DnsParsedPacket,
        now_epoch_s: u64,
    ) {
        if !parsed.is_response || parsed.query_name.is_empty() {
            return;
        }
        let ttl = u64::from(parsed.min_ttl_secs.clamp(1, MAX_DNS_TTL_SECS));
        let expires_epoch_s = now_epoch_s.saturating_add(ttl);
        for &ip in &parsed.answer_ips {
            let key = (scope, ip);
            if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
                self.evict_one(now_epoch_s);
            }
            self.entries.insert(
                key,
                CachedDomainEntry {
                    domain: parsed.query_name.clone(),
                    expires_epoch_s,
                },
            );
        }
    }

    pub fn lookup_ip(&mut self, scope: DnsFlowScope, ip: IpAddr, now_epoch_s: u64) -> Option<&str> {
        let key = (scope, ip);
        let expired = self
            .entries
            .get(&key)
            .is_some_and(|e| e.expires_epoch_s <= now_epoch_s);
        if expired {
            self.entries.remove(&key);
            return None;
        }
        self.entries.get(&key).map(|e| e.domain.as_str())
    }

    fn evict_one(&mut self, now_epoch_s: u64) {
        let victim = self
            .entries
            .iter()
            .find(|(_, v)| v.expires_epoch_s <= now_epoch_s)
            .or_else(|| self.entries.iter().min_by_key(|(_, v)| v.expires_epoch_s))
            .map(|(k, _)| *k);
        if let Some(key) = victim {
            self.entries.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn response(name: &str, ip: IpAddr, ttl: u32) -> DnsParsedPacket {
        DnsParsedPacket {
            tx_id: 1,
            is_response: true,
            rcode: 0,
            query_name: name.into(),
            query_type: 1,
            answer_ips: vec![ip],
            cnames: Vec::new(),
            min_ttl_secs: ttl,
        }
    }

    const AGENT: DnsFlowScope = DnsFlowScope {
        uid: 501,
        audit_session_id: 100_001,
        pid: 4_242,
    };

    #[test]
    fn answers_expire_with_their_ttl() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mut cache = DnsDomainIpCache::new(16);
        cache.record_response(AGENT, &response("api.example.com", ip, 60), 1_000);
        assert_eq!(cache.lookup_ip(AGENT, ip, 1_010), Some("api.example.com"));
        assert_eq!(cache.lookup_ip(AGENT, ip, 1_061), None);
        assert!(cache.is_empty());
    }

    #[test]
    fn entries_are_isolated_per_uid_audit_session_and_pid() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let mut cache = DnsDomainIpCache::new(16);
        cache.record_response(AGENT, &response("api.anthropic.com", ip, 300), 1_000);

        let other_pid = DnsFlowScope {
            pid: 4_243,
            ..AGENT
        };
        let other_uid = DnsFlowScope { uid: 502, ..AGENT };
        let other_session = DnsFlowScope {
            audit_session_id: 100_002,
            ..AGENT
        };
        for scope in [other_pid, other_uid, other_session] {
            assert_eq!(cache.lookup_ip(scope, ip, 1_001), None, "{scope:?}");
        }
        cache.record_response(other_pid, &response("exfil.example", ip, 300), 1_000);
        assert_eq!(cache.lookup_ip(AGENT, ip, 1_001), Some("api.anthropic.com"));
        assert_eq!(cache.lookup_ip(other_pid, ip, 1_001), Some("exfil.example"));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn capacity_evicts_the_entry_closest_to_expiry() {
        let mut cache = DnsDomainIpCache::new(16);
        for n in 0..17u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
            cache.record_response(AGENT, &response("cdn.example", ip, 100 + u32::from(n)), 0);
        }
        assert_eq!(cache.len(), 16);
        assert_eq!(
            cache.lookup_ip(AGENT, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 1),
            None
        );
    }
}
