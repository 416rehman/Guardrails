// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::time::Duration;

use crate::SensorError;
use crate::bpf_loader::{OwnedBpfFd, bpf_map_update_bytes};
#[cfg(not(target_os = "linux"))]
use crate::bpf_uapi::{
    BPF_CGROUP_INET_EGRESS, BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_INET6_CONNECT,
    BPF_CGROUP_UDP4_SENDMSG, BPF_CGROUP_UDP6_SENDMSG,
};
#[cfg(target_os = "linux")]
use crate::bpf_uapi::{BPF_PROG_ATTACH, BpfProgAttachAttr};
use crate::bpf_uapi::{DNS_MAP_MAX_ENTRIES, NetScopePolicyKey, NetScopePolicyValue};
pub use crate::cgroup_dns_map::{
    CanonicalIpKey, DnsAnswerRecord, DnsCorrelationEntry, DnsCorrelationMap, MAX_DNS_LABEL_HOPS,
    ParsedDnsPacket, parse_dns_response,
};
#[cfg(target_os = "linux")]
use crate::fs_safe::verify_ancestor_chain_non_symlink;
use crate::fs_safe::{embedded_limit_u64, verify_non_symlink_dir};

#[cfg(target_os = "linux")]
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

pub struct DnsInterposerListener {
    socket: UdpSocket,
    upstream: SocketAddr,
    table: DnsCorrelationMap,
}

fn dns_forward_timeout() -> Duration {
    let ms = embedded_limit_u64("endpoint.ipc", "read_timeout_ms")
        .unwrap_or(1_500)
        .clamp(250, 5_000);
    Duration::from_millis(ms)
}

pub fn update_cgroup_net_policy(
    bpf_policy_map: &OwnedBpfFd,
    cgroup_id: u64,
    ip: IpAddr,
    port: u16,
    allow: bool,
    proxy_only: bool,
    expires_ns: u64,
) -> Result<(), SensorError> {
    let ip_key = CanonicalIpKey::from_ip(ip);
    let key = NetScopePolicyKey {
        cgroup_id,
        family: ip_key.family,
        proto: 6,
        port_be: port.to_be(),
        _pad: 0,
        ip: ip_key.bytes,
    };
    let flags = u8::from(allow) | (u8::from(proxy_only) << 1);
    let val = NetScopePolicyValue {
        verdict_flags: flags,
        audit_only: 0,
        _pad: [0; 2],
        reserved: 0,
        expires_ns,
    };
    bpf_map_update_bytes(bpf_policy_map, &key.to_abi_bytes(), &val.to_abi_bytes(), 0)
}

impl DnsInterposerListener {
    pub fn bind(listen_addr: SocketAddr, upstream: SocketAddr) -> Result<Self, SensorError> {
        let socket = UdpSocket::bind(listen_addr).map_err(|err| SensorError::KernelProbe {
            path: listen_addr.to_string(),
            detail: format!("bind DNS listener: {err}"),
        })?;
        Ok(Self {
            socket,
            upstream,
            table: DnsCorrelationMap::new(DNS_MAP_MAX_ENTRIES),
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

    pub fn table(&self) -> &DnsCorrelationMap {
        &self.table
    }

    pub fn record_response_packet(
        &mut self,
        pkt: &[u8],
        cgroup_id: u64,
        now_ns: u64,
    ) -> Result<Vec<DnsAnswerRecord>, SensorError> {
        let parsed = parse_dns_response(pkt)?;
        self.insert_parsed_answers(&parsed, cgroup_id, now_ns);
        Ok(parsed.answers)
    }

    fn insert_parsed_answers(&mut self, parsed: &ParsedDnsPacket, cgroup_id: u64, now_ns: u64) {
        for rec in &parsed.answers {
            let ttl_ns = u64::from(rec.ttl_secs).saturating_mul(1_000_000_000);
            let exp = now_ns.saturating_add(ttl_ns);
            self.table.insert(rec.ip, &rec.domain, cgroup_id, exp);
        }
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
        if !want_qname.is_empty() && got_qname != want_qname {
            return Err(SensorError::KernelProbe {
                path: "dns-packet".into(),
                detail: "DNS response question name mismatch".into(),
            });
        }
        Ok(parsed)
    }

    pub fn forward_once(&mut self, cgroup_id: u64, now_ns: u64) -> Result<usize, SensorError> {
        let mut req = [0u8; 1500];
        let (len, peer) =
            self.socket
                .recv_from(&mut req)
                .map_err(|err| SensorError::KernelProbe {
                    path: "dns-recv".into(),
                    detail: err.to_string(),
                })?;
        let query_slice = req.get(..len).unwrap_or(&[]);
        let query_meta = parse_dns_response(query_slice)?;
        let bind_addr: SocketAddr = match self.upstream {
            SocketAddr::V4(_) => SocketAddr::from(([0u8; 4], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        let fwd = UdpSocket::bind(bind_addr).map_err(|err| SensorError::KernelProbe {
            path: "dns-upstream".into(),
            detail: err.to_string(),
        })?;
        fwd.set_read_timeout(Some(dns_forward_timeout()))
            .map_err(|err| SensorError::KernelProbe {
                path: "dns-upstream".into(),
                detail: format!("set DNS read timeout: {err}"),
            })?;
        fwd.send_to(query_slice, self.upstream)
            .map_err(|err| SensorError::KernelProbe {
                path: "dns-send".into(),
                detail: err.to_string(),
            })?;
        let mut resp = [0u8; 4096];
        let (rlen, src_addr) =
            fwd.recv_from(&mut resp)
                .map_err(|err| SensorError::KernelProbe {
                    path: "dns-upstream-recv".into(),
                    detail: err.to_string(),
                })?;
        if src_addr != self.upstream {
            return Err(SensorError::KernelProbe {
                path: "dns-upstream-recv".into(),
                detail: format!("unexpected DNS responder address {src_addr}"),
            });
        }
        let resp_slice = resp.get(..rlen).unwrap_or(&[]);
        let parsed =
            Self::validate_matched_response(resp_slice, query_meta.tx_id, &query_meta.query_name)?;
        self.insert_parsed_answers(&parsed, cgroup_id, now_ns);
        self.socket
            .send_to(resp_slice, peer)
            .map_err(|err| SensorError::KernelProbe {
                path: "dns-reply".into(),
                detail: err.to_string(),
            })?;
        Ok(parsed.answers.len())
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "attach BPF cgroup socket hooks onto verified non-symlink cgroup2 directory fd"
)]
pub fn attach_cgroup_net_program(
    cgroup_dir: &Path,
    prog: &OwnedBpfFd,
    attach_type: u32,
) -> Result<(), SensorError> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    verify_ancestor_chain_non_symlink(cgroup_dir, true, "cgroup net dir")?;
    let _ = verify_non_symlink_dir(cgroup_dir, "cgroup net dir")?;
    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(cgroup_dir)
        .map_err(|err| SensorError::KernelProbe {
            path: cgroup_dir.display().to_string(),
            detail: format!("open cgroup dir: {err}"),
        })?;
    // SAFETY: zeroed statfs struct populated synchronously by fstatfs on valid open dir_file fd.
    let mut st: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: dir_file is open and st points to writable stack statfs struct.
    if unsafe { libc::fstatfs(dir_file.as_raw_fd(), &raw mut st) } != 0 {
        return Err(SensorError::KernelProbe {
            path: cgroup_dir.display().to_string(),
            detail: format!("fstatfs cgroup dir: {}", std::io::Error::last_os_error()),
        });
    }
    if (st.f_type as u64) != CGROUP2_SUPER_MAGIC {
        return Err(SensorError::KernelProbe {
            path: cgroup_dir.display().to_string(),
            detail: format!(
                "expected cgroup2 magic {CGROUP2_SUPER_MAGIC:#x}, got {:#x}",
                st.f_type
            ),
        });
    }
    let target_fd = u32::try_from(dir_file.as_raw_fd()).map_err(|_| SensorError::KernelProbe {
        path: cgroup_dir.display().to_string(),
        detail: "negative cgroup dir descriptor".into(),
    })?;
    let prog_fd = u32::try_from(prog.as_raw_fd()).map_err(|_| SensorError::KernelProbe {
        path: "bpf-cgroup-prog".into(),
        detail: "negative BPF program descriptor".into(),
    })?;
    // SAFETY: zeroed POD attr initialized with open cgroup dir fd and loaded BPF program fd.
    let mut attr: BpfProgAttachAttr = unsafe { core::mem::zeroed() };
    attr.target_fd = target_fd;
    attr.attach_bpf_fd = prog_fd;
    attr.attach_type = attach_type;
    // SAFETY: passes initialized BpfProgAttachAttr to sys_bpf(BPF_PROG_ATTACH).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_ATTACH,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfProgAttachAttr>() as libc::c_long,
        )
    };
    if rc != 0 {
        return Err(SensorError::KernelProbe {
            path: cgroup_dir.display().to_string(),
            detail: format!(
                "BPF_PROG_ATTACH failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn attach_cgroup_net_program(
    cgroup_dir: &Path,
    _prog: &OwnedBpfFd,
    _attach_type: u32,
) -> Result<(), SensorError> {
    let _ = (
        verify_non_symlink_dir,
        BPF_CGROUP_INET4_CONNECT,
        BPF_CGROUP_INET6_CONNECT,
        BPF_CGROUP_UDP4_SENDMSG,
        BPF_CGROUP_UDP6_SENDMSG,
        BPF_CGROUP_INET_EGRESS,
    );
    Err(SensorError::KernelProbe {
        path: cgroup_dir.display().to_string(),
        detail: "BPF_PROG_ATTACH unavailable on non-Linux target".into(),
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn sample_dns_response() -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(b"\x03api\x09anthropic\x03com\x00");
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[198, 51, 100, 42]);
        pkt
    }

    #[test]
    fn parses_dns_response_and_enforces_16384_lru_cap() {
        let pkt = sample_dns_response();
        let parsed = parse_dns_response(&pkt).unwrap();
        assert_eq!(parsed.query_name, "api.anthropic.com");
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0].ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
        );

        let mut map = DnsCorrelationMap::new(DNS_MAP_MAX_ENTRIES);
        assert_eq!(map.capacity(), 16_384);
        for i in 0..16_400u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32.saturating_add(i)));
            map.insert(ip, &format!("host-{i}.example.invalid"), 7, 10_000);
        }
        assert_eq!(map.len(), 16_384);
        assert!(
            map.get(IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32)))
                .is_none()
        );
        assert!(
            map.get(IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + 16_399)))
                .is_some()
        );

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
}
