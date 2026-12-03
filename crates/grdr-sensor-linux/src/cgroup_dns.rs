// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::SensorError;
pub use crate::cgroup_dns_map::{
    CanonicalIpKey, DnsAnswerRecord, DnsBpfDelta, DnsCorrelationEntry, DnsCorrelationMap, DnsSink,
    MAX_DNS_LABEL_HOPS, ParsedDnsPacket, ParsedDnsQuery, normalise_name, parse_dns_query,
    parse_dns_response,
};
use crate::dns_peer_limit::PeerLimiter;
use crate::kernel_abi::{
    DomainPolicyKey, NET_POLICY_FLAG_ALLOW, NET_POLICY_FLAG_PROXY_ONLY, NetScopePolicyKey,
    NetScopePolicyValue, PROTO_TCP, PROTO_UDP, fnv1a_64,
};
use crate::limits::linux_sensor;

/// Receives the per-cgroup egress rules, for the kernel `net_scope_policy` map.
pub trait NetPolicySink {
    fn set_net_rule(
        &mut self,
        key: NetScopePolicyKey,
        value: NetScopePolicyValue,
    ) -> Result<(), SensorError>;
}

/// Receives the per-cgroup domain rules, for the kernel `domain_policy` map.
pub trait DomainPolicySink {
    fn set_domain_rule(
        &mut self,
        key: DomainPolicyKey,
        value: NetScopePolicyValue,
    ) -> Result<(), SensorError>;
}

/// One DNS front. Workers made with [`DnsInterposerListener::worker`] share its socket, its table
/// and its peer limits, so several threads can relay at once.
pub struct DnsInterposerListener {
    socket: UdpSocket,
    upstream: SocketAddr,
    table: Arc<Mutex<DnsCorrelationMap>>,
    peers: Arc<Mutex<PeerLimiter>>,
    ttl_max_secs: u32,
    timeout: Duration,
    message_max_bytes: usize,
}

/// What one wait on the listener produced. A query a peer got wrong or sent too fast is dropped,
/// and an upstream that did not answer or answered wrongly fails that one query; neither is a
/// failure of this host, so neither makes a worker pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayOutcome {
    Idle,
    Relayed(usize),
    Dropped,
    UpstreamFailed(UpstreamFailure),
}

/// Why the upstream could not answer a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamFailure {
    Unreachable,
    NoAnswer,
    UnexpectedResponder,
    MismatchedAnswer,
}

fn dns_error(path: &str, detail: impl std::fmt::Display) -> SensorError {
    SensorError::KernelProbe {
        path: path.into(),
        detail: detail.to_string(),
    }
}

pub fn update_cgroup_domain_policy(
    sink: &mut impl DomainPolicySink,
    cgroup_id: u64,
    domain: &str,
    allow: bool,
    expires_ns: u64,
) -> Result<(), SensorError> {
    let key = DomainPolicyKey {
        cgroup_id,
        domain_hash: fnv1a_64(normalise_name(domain).as_bytes()),
    };
    let value = NetScopePolicyValue {
        verdict_flags: flag_if(allow, NET_POLICY_FLAG_ALLOW),
        audit_only: 0,
        _pad: [0; 2],
        reserved: 0,
        expires_ns,
    };
    sink.set_domain_rule(key, value)
}

pub fn update_cgroup_net_policy(
    sink: &mut impl NetPolicySink,
    cgroup_id: u64,
    ip: IpAddr,
    port: u16,
    allow: bool,
    proxy_only: bool,
    expires_ns: u64,
) -> Result<(), SensorError> {
    let ip_key = CanonicalIpKey::from_ip(ip);
    let verdict_flags =
        flag_if(allow, NET_POLICY_FLAG_ALLOW) | flag_if(proxy_only, NET_POLICY_FLAG_PROXY_ONLY);
    let value = NetScopePolicyValue {
        verdict_flags,
        audit_only: 0,
        _pad: [0; 2],
        reserved: 0,
        expires_ns,
    };
    for proto in [PROTO_TCP, PROTO_UDP] {
        let key =
            NetScopePolicyKey::new(cgroup_id, ip_key.family, proto, port.to_be(), ip_key.bytes);
        sink.set_net_rule(key, value)?;
    }
    Ok(())
}

const fn flag_if(on: bool, bit: u8) -> u8 {
    if on { bit } else { 0 }
}

impl DnsInterposerListener {
    pub fn bind(listen_addr: SocketAddr, upstream: SocketAddr) -> Result<Self, SensorError> {
        let socket = UdpSocket::bind(listen_addr).map_err(|err| SensorError::KernelProbe {
            path: listen_addr.to_string(),
            detail: format!("bind DNS listener: {err}"),
        })?;
        let limits = linux_sensor()?;
        let timeout = Duration::from_millis(u64::from(limits.dns_upstream_timeout_ms));
        let listen_poll = Duration::from_millis(u64::from(limits.dns_listen_poll_ms));
        socket
            .set_read_timeout(Some(listen_poll))
            .map_err(|err| SensorError::KernelProbe {
                path: listen_addr.to_string(),
                detail: format!("set DNS listener timeout: {err}"),
            })?;
        Ok(Self {
            socket,
            upstream,
            table: Arc::new(Mutex::new(DnsCorrelationMap::new(
                limits.dns_map_max_entries as usize,
            ))),
            peers: Arc::new(Mutex::new(PeerLimiter::new(
                limits.dns_peer_queries_per_s,
                limits.dns_peers_max as usize,
                Instant::now(),
            ))),
            ttl_max_secs: limits.dns_ttl_max_secs,
            timeout,
            message_max_bytes: limits.dns_message_max_bytes as usize,
        })
    }

    /// Another handle on the same socket, table and peer limits.
    pub fn worker(&self) -> Result<Self, SensorError> {
        Ok(Self {
            socket: self
                .socket
                .try_clone()
                .map_err(|err| dns_error("dns-listener", format!("clone the socket: {err}")))?,
            upstream: self.upstream,
            table: Arc::clone(&self.table),
            peers: Arc::clone(&self.peers),
            ttl_max_secs: self.ttl_max_secs,
            timeout: self.timeout,
            message_max_bytes: self.message_max_bytes,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, SensorError> {
        self.socket
            .local_addr()
            .map_err(|err| SensorError::KernelProbe {
                path: "dns-listener".into(),
                detail: err.to_string(),
            })
    }

    pub fn with_table<R>(
        &self,
        read: impl FnOnce(&DnsCorrelationMap) -> R,
    ) -> Result<R, SensorError> {
        let table = self
            .table
            .lock()
            .map_err(|_| dns_error("dns-table", "lock poisoned"))?;
        Ok(read(&table))
    }

    /// Copies every answer to the kernel `dns_map`.
    pub fn sync_to_bpf_map(&self, sink: &mut impl DnsSink) -> Result<usize, SensorError> {
        self.with_table(|table| table.sync_to_bpf_map(sink))?
    }

    /// Flushes pending insertions and evictions to `sink` while holding the table lock so
    /// concurrent workers cannot reorder updates to the same key.
    pub fn sync_pending_to_bpf_map(&self, sink: &mut impl DnsSink) -> Result<usize, SensorError> {
        let mut table = self
            .table
            .lock()
            .map_err(|_| dns_error("dns-table", "lock poisoned"))?;
        table.sync_pending_to_bpf_map(sink)
    }

    pub fn record_response_packet(
        &self,
        pkt: &[u8],
        cgroup_id: u64,
        now_ns: u64,
    ) -> Result<Vec<DnsAnswerRecord>, SensorError> {
        let parsed = parse_dns_response(pkt)?;
        self.insert_and_sync(&parsed, cgroup_id, now_ns, |_| Ok(()))?;
        Ok(parsed.answers)
    }

    fn insert_and_sync(
        &self,
        parsed: &ParsedDnsPacket,
        cgroup_id: u64,
        now_ns: u64,
        sync_pending: impl FnOnce(&mut DnsCorrelationMap) -> Result<(), SensorError>,
    ) -> Result<(), SensorError> {
        let mut table = self
            .table
            .lock()
            .map_err(|_| dns_error("dns-table", "lock poisoned"))?;
        for rec in parsed.answers_in_bailiwick() {
            let ttl_secs = rec.ttl_secs.min(self.ttl_max_secs);
            let ttl_ns = u64::from(ttl_secs).saturating_mul(1_000_000_000);
            let exp = now_ns.saturating_add(ttl_ns);
            table.insert(rec.ip, &parsed.query_name, cgroup_id, exp);
        }
        sync_pending(&mut table)
    }

    fn admits(&self, peer: IpAddr) -> bool {
        self.peers
            .lock()
            .is_ok_and(|mut peers| peers.admit(peer, Instant::now()))
    }

    pub fn validate_matched_response(
        pkt: &[u8],
        expected_tx_id: u16,
        expected_qname: &str,
    ) -> Result<ParsedDnsPacket, SensorError> {
        if pkt.len() < 12 {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS response < 12 bytes".into(),
            });
        }
        let (Some(b2), Some(b3)) = (pkt.get(2).copied(), pkt.get(3).copied()) else {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS response < 12 bytes".into(),
            });
        };
        let flags = u16::from_be_bytes([b2, b3]);
        if (flags & 0x8000) == 0 {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "expected DNS response QR bit set".into(),
            });
        }
        let parsed = parse_dns_response(pkt)?;
        if parsed.tx_id != expected_tx_id {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS response transaction id mismatch".into(),
            });
        }
        let got_qname = parsed
            .query_name
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let want_qname = expected_qname
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if want_qname.is_empty() || got_qname != want_qname {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS response question name mismatch".into(),
            });
        }
        Ok(parsed)
    }

    /// Relays one query. `Idle` when none arrived within the listener's poll wait, so a caller can
    /// check its stop flag between waits; `Dropped` for a peer over its share or a query that is
    /// no DNS message; `UpstreamFailed` when the upstream, which has its own timeout, did not
    /// answer a query rightly; `Err` only when this host failed.
    pub fn forward_once(&self, cgroup_id: u64, now_ns: u64) -> Result<RelayOutcome, SensorError> {
        self.forward_once_with_sync(cgroup_id, now_ns, |_| Ok(()))
    }

    /// Relays one query and runs `sync_pending` while holding the table lock before sending the
    /// UDP reply to the client, so `dns_map` is populated in serialized order before the client
    /// can observe the resolved IP and call `connect()`.
    pub fn forward_once_with_sync(
        &self,
        cgroup_id: u64,
        now_ns: u64,
        sync_pending: impl FnOnce(&mut DnsCorrelationMap) -> Result<(), SensorError>,
    ) -> Result<RelayOutcome, SensorError> {
        let mut req = vec![0u8; self.message_max_bytes];
        let (len, peer) = match self.socket.recv_from(&mut req) {
            Ok(received) => received,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(RelayOutcome::Idle);
            }
            Err(err) => return Err(dns_error("dns-recv", err)),
        };
        if !self.admits(peer.ip()) {
            return Ok(RelayOutcome::Dropped);
        }
        let query_slice = req.get(..len).unwrap_or(&[]);
        let Ok(query_meta) = parse_dns_query(query_slice) else {
            return Ok(RelayOutcome::Dropped);
        };
        let bind_addr: SocketAddr = match self.upstream {
            SocketAddr::V4(_) => SocketAddr::from(([0u8; 4], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        let fwd = UdpSocket::bind(bind_addr).map_err(|err| dns_error("dns-upstream", err))?;
        fwd.set_read_timeout(Some(self.timeout))
            .map_err(|err| dns_error("dns-upstream", format!("set DNS read timeout: {err}")))?;
        if fwd.send_to(query_slice, self.upstream).is_err() {
            return Ok(RelayOutcome::UpstreamFailed(UpstreamFailure::Unreachable));
        }
        let mut resp = vec![0u8; self.message_max_bytes];
        let Ok((rlen, src_addr)) = fwd.recv_from(&mut resp) else {
            return Ok(RelayOutcome::UpstreamFailed(UpstreamFailure::NoAnswer));
        };
        if src_addr != self.upstream {
            return Ok(RelayOutcome::UpstreamFailed(
                UpstreamFailure::UnexpectedResponder,
            ));
        }
        let resp_slice = resp.get(..rlen).unwrap_or(&[]);
        let Ok(parsed) =
            Self::validate_matched_response(resp_slice, query_meta.tx_id, &query_meta.query_name)
        else {
            return Ok(RelayOutcome::UpstreamFailed(
                UpstreamFailure::MismatchedAnswer,
            ));
        };
        self.insert_and_sync(&parsed, cgroup_id, now_ns, sync_pending)?;
        self.socket
            .send_to(resp_slice, peer)
            .map_err(|err| dns_error("dns-reply", err))?;
        Ok(RelayOutcome::Relayed(parsed.answers_in_bailiwick().len()))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn sample_dns_query() -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(b"\x03api\x09anthropic\x03com\x00");
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt
    }

    fn sample_dns_response() -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(b"\x03api\x09anthropic\x03com\x00");
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        pkt.extend_from_slice(&86_400u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[198, 51, 100, 42]);
        pkt
    }

    fn listener() -> DnsInterposerListener {
        DnsInterposerListener::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::from(([127, 0, 0, 1], 9)),
        )
        .expect("listener")
    }

    #[test]
    fn the_map_holds_at_most_the_limit_and_evicts_the_oldest() {
        let capacity = linux_sensor().expect("limits").dns_map_max_entries as usize;
        let mut map = DnsCorrelationMap::new(capacity);
        assert_eq!(map.capacity(), capacity);
        for i in 0..capacity.saturating_add(16) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32.saturating_add(i as u32)));
            map.insert(ip, "host.example.invalid", 7, 10_000);
        }
        assert_eq!(map.len(), capacity);
        assert!(
            map.get(7, IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32)))
                .is_none()
        );
    }

    #[test]
    fn a_long_ttl_is_capped_by_the_limit() {
        let listener = listener();
        let pkt = sample_dns_response();
        let now_ns = 5_000_000_000;
        listener
            .record_response_packet(&pkt, 7, now_ns)
            .expect("record");
        let entry = listener
            .with_table(|table| {
                table
                    .get(7, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
                    .cloned()
            })
            .expect("table")
            .expect("entry");
        let cap_ns = u64::from(linux_sensor().expect("limits").dns_ttl_max_secs) * 1_000_000_000;
        assert_eq!(entry.expires_ns, now_ns + cap_ns);
        assert_eq!(entry.domain, "api.anthropic.com");
    }

    #[test]
    fn matched_response_checks_the_transaction_id_and_question_name() {
        let pkt = sample_dns_response();
        let parsed = parse_dns_response(&pkt).expect("parse");
        assert!(
            DnsInterposerListener::validate_matched_response(
                &pkt,
                parsed.tx_id,
                "api.anthropic.com"
            )
            .is_ok()
        );
        assert!(
            DnsInterposerListener::validate_matched_response(
                &pkt,
                parsed.tx_id ^ 1,
                "api.anthropic.com"
            )
            .is_err()
        );
        assert!(
            DnsInterposerListener::validate_matched_response(&pkt, parsed.tx_id, "evil.example")
                .is_err()
        );
    }

    #[test]
    fn a_query_that_is_no_dns_message_is_dropped_without_an_error() {
        let listener = listener();
        let address = listener.local_addr().expect("address");
        let client = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
        client.send_to(&[1, 2, 3], address).expect("send");
        assert_eq!(
            listener.forward_once(7, 0).expect("relay"),
            RelayOutcome::Dropped
        );
    }

    #[test]
    fn an_idle_wait_reports_idle_within_the_poll_wait_not_the_upstream_timeout() {
        let listener = listener();
        let started = Instant::now();
        assert_eq!(
            listener.forward_once(7, 0).expect("relay"),
            RelayOutcome::Idle
        );
        let limits = linux_sensor().expect("limits");
        assert!(limits.dns_listen_poll_ms < limits.dns_upstream_timeout_ms);
        assert!(
            started.elapsed() < Duration::from_millis(u64::from(limits.dns_upstream_timeout_ms))
        );
    }

    #[test]
    fn an_upstream_that_never_answers_fails_that_query_and_is_no_error() {
        let silent = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("upstream");
        let listener = DnsInterposerListener::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            silent.local_addr().expect("upstream address"),
        )
        .expect("listener");
        let client = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
        client
            .send_to(
                &sample_dns_response(),
                listener.local_addr().expect("address"),
            )
            .expect("send response as query");
        assert_eq!(
            listener.forward_once(7, 0).expect("relay"),
            RelayOutcome::Dropped
        );
        client
            .send_to(&sample_dns_query(), listener.local_addr().expect("address"))
            .expect("send valid query");
        assert_eq!(
            listener.forward_once(7, 0).expect("relay"),
            RelayOutcome::UpstreamFailed(UpstreamFailure::NoAnswer)
        );
    }

    struct RecordingDomains(Vec<(DomainPolicyKey, NetScopePolicyValue)>);

    impl DomainPolicySink for RecordingDomains {
        fn set_domain_rule(
            &mut self,
            key: DomainPolicyKey,
            value: NetScopePolicyValue,
        ) -> Result<(), SensorError> {
            self.0.push((key, value));
            Ok(())
        }
    }

    #[test]
    fn a_domain_rule_is_keyed_by_cgroup_and_the_normalised_name() {
        let mut sink = RecordingDomains(Vec::new());
        update_cgroup_domain_policy(&mut sink, 7, "API.Anthropic.com.", true, 0).expect("rule");
        let (key, value) = sink.0.first().copied().expect("one rule");
        assert_eq!(key.cgroup_id, 7);
        assert_eq!(key.domain_hash, fnv1a_64(b"api.anthropic.com"));
        assert_eq!(value.verdict_flags, NET_POLICY_FLAG_ALLOW);
    }

    struct RecordingDnsSink(Vec<(crate::kernel_abi::DnsMapKey, crate::kernel_abi::DnsMapValue)>);

    impl DnsSink for RecordingDnsSink {
        fn record_dns(
            &mut self,
            key: crate::kernel_abi::DnsMapKey,
            value: crate::kernel_abi::DnsMapValue,
        ) -> Result<(), SensorError> {
            self.0.push((key, value));
            Ok(())
        }
    }

    #[test]
    fn forward_once_with_sync_commits_bpf_delta_before_replying_to_client() {
        let upstream = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (_, src) = upstream.recv_from(&mut buf).expect("recv query");
            upstream
                .send_to(&sample_dns_response(), src)
                .expect("send response");
        });

        let listener =
            DnsInterposerListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), upstream_addr)
                .expect("listener");
        let client = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
        client.set_nonblocking(true).expect("nonblocking");
        client
            .send_to(&sample_dns_query(), listener.local_addr().expect("addr"))
            .expect("send query");

        let mut sink = RecordingDnsSink(Vec::new());
        let outcome = listener
            .forward_once_with_sync(7, 1_000, |table| {
                let mut probe = [0u8; 512];
                assert_eq!(
                    client.recv_from(&mut probe).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "client must not receive DNS reply before dns_map sync completes"
                );
                table.sync_pending_to_bpf_map(&mut sink)?;
                Ok(())
            })
            .expect("relay with sync");
        assert_eq!(outcome, RelayOutcome::Relayed(1));
        assert_eq!(sink.0.len(), 1);
        assert_eq!(sink.0[0].0.cgroup_id, 7);

        client.set_nonblocking(false).expect("blocking");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut reply = [0u8; 512];
        let (rlen, _) = client.recv_from(&mut reply).expect("recv relayed reply");
        assert_eq!(&reply[..rlen], sample_dns_response().as_slice());
        responder.join().expect("upstream responder");
    }
}
