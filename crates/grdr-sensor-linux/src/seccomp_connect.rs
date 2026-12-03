// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! What a launched tree may reach with `connect(2)` and `sendto(2)`, and the checks on an address
//! it asks for. The kernel holds the call until [`serve_connect_notifications`] answers it. The
//! supervisor never lets the call continue: the tree can rewrite the address while it waits, so the
//! address is copied out once, checked, and the call is made on the tree's own socket (a duplicate
//! taken with `pidfd_getfd`) from that copy. A UNIX path is pinned with `openat2` before it is
//! checked, so the check and the connection are about the same inode. Every read of the tree's
//! memory is bracketed by `SECCOMP_IOCTL_NOTIF_ID_VALID`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use crate::seccomp_connect_sys::serve_connect_notifications;
pub use crate::seccomp_tree::probe_supervisor_prerequisites;

pub(crate) const AF_UNIX: u16 = 1;
pub(crate) const AF_INET: u16 = 2;
pub(crate) const AF_INET6: u16 = 10;
pub(crate) const SOCKADDR_INET6_LEN: usize = 28;
const SOCKADDR_UNIX_PATH_OFFSET: usize = 2;
pub(crate) const SOCKADDR_MAX_LEN: usize = 128;
const UNIX_PATH_MAX: usize = 108;

/// A UNIX socket the tree may reach: `<prefix><digits>/<file_name>`, for the bridge sockets one
/// launcher process creates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixSocketRule {
    pub prefix: PathBuf,
    pub file_name: String,
}

/// The sockets the launcher itself bound, by `(device, inode)`. A UNIX socket is allowed only when
/// it is one of them, so a socket of another origin that was hardlinked or copied to an allowed
/// path does not pass.
pub trait KnownSockets: std::fmt::Debug + Send + Sync {
    fn is_known(&self, device: u64, inode: u64) -> bool;
}

impl KnownSockets for BTreeSet<(u64, u64)> {
    fn is_known(&self, device: u64, inode: u64) -> bool {
        self.contains(&(device, inode))
    }
}

/// Where a tree may connect. Anything else fails with `EPERM`.
#[derive(Debug, Clone)]
pub struct ConnectPolicy {
    pub loopback_ports: Vec<u16>,
    pub unix_sockets: Vec<UnixSocketRule>,
    pub known_sockets: Arc<dyn KnownSockets>,
}

/// The address a tree asked to connect to, as far as the policy cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectTarget {
    Inet(SocketAddr),
    UnixPath(PathBuf),
    UnixAbstract,
    Other(u16),
}

impl ConnectPolicy {
    pub fn allows_inet(&self, addr: SocketAddr) -> bool {
        let loopback = match addr.ip() {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => {
                ip.is_loopback()
                    || ip
                        .to_ipv4_mapped()
                        .is_some_and(|mapped| mapped.is_loopback())
            }
        };
        loopback && self.loopback_ports.contains(&addr.port())
    }

    /// `resolved` must already be resolved, so a symlink cannot stand in for an allowed path.
    pub fn allows_unix(&self, resolved: &Path) -> bool {
        let (Some(dir), Some(name)) = (resolved.parent(), resolved.file_name()) else {
            return false;
        };
        self.unix_sockets.iter().any(|rule| {
            let tail = dir
                .to_str()
                .zip(rule.prefix.to_str())
                .and_then(|(dir, prefix)| dir.strip_prefix(prefix));
            name.to_str() == Some(rule.file_name.as_str())
                && tail.is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
                })
        })
    }
}

fn be_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let pair: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(pair))
}

/// Reads the `sockaddr` the tree passed. `None` means the bytes do not hold a whole address of
/// their family, which the kernel would refuse with `EINVAL`.
pub fn parse_sockaddr(bytes: &[u8]) -> Option<ConnectTarget> {
    let family = u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?);
    match family {
        AF_INET => {
            let _padding = bytes.get(8..16)?;
            let octets: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
            Some(ConnectTarget::Inet(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(octets)),
                be_u16(bytes, 2)?,
            )))
        }
        AF_INET6 => {
            let octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            bytes.get(24..SOCKADDR_INET6_LEN)?;
            Some(ConnectTarget::Inet(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                be_u16(bytes, 2)?,
            )))
        }
        AF_UNIX => {
            let path = bytes.get(SOCKADDR_UNIX_PATH_OFFSET..)?;
            match path.first()? {
                0 => Some(ConnectTarget::UnixAbstract),
                _ => {
                    let end = path
                        .iter()
                        .position(|byte| *byte == 0)
                        .unwrap_or(path.len());
                    let raw = path.get(..end)?;
                    let os = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(raw);
                    Some(ConnectTarget::UnixPath(PathBuf::from(os)))
                }
            }
        }
        other => Some(ConnectTarget::Other(other)),
    }
}

/// What the supervisor will use as the destination. An inet address has passed the policy; a UNIX
/// path is the one the tree named and still has to be pinned and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckedAddress {
    Inet(SocketAddr),
    Unix(PathBuf),
}

/// `Err` carries the errno the tree sees: `EINVAL` for bytes that are no address and `EPERM` for an
/// address the policy does not allow. A UNIX path is only required to be absolute here.
pub fn check_connect_target(
    target: Option<ConnectTarget>,
    policy: &ConnectPolicy,
) -> Result<CheckedAddress, i32> {
    match target {
        None => Err(libc::EINVAL),
        Some(ConnectTarget::Inet(addr)) if policy.allows_inet(addr) => {
            Ok(CheckedAddress::Inet(addr))
        }
        Some(ConnectTarget::UnixPath(path)) if path.is_absolute() => Ok(CheckedAddress::Unix(path)),
        Some(_) => Err(libc::EPERM),
    }
}

/// The bytes of the destination in the layout `connect(2)` and `sendto(2)` take, so the call is
/// made to what was checked and not to what the tree wrote.
pub fn encode_sockaddr(address: &CheckedAddress) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(SOCKADDR_MAX_LEN);
    match address {
        CheckedAddress::Inet(SocketAddr::V4(addr)) => {
            bytes.extend_from_slice(&AF_INET.to_ne_bytes());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&[0; 8]);
        }
        CheckedAddress::Inet(SocketAddr::V6(addr)) => {
            bytes.extend_from_slice(&AF_INET6.to_ne_bytes());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
            bytes.extend_from_slice(&addr.flowinfo().to_ne_bytes());
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&addr.scope_id().to_ne_bytes());
        }
        CheckedAddress::Unix(path) => {
            let raw = path.as_os_str().as_bytes();
            if raw.len() >= UNIX_PATH_MAX || raw.contains(&0) {
                return None;
            }
            bytes.extend_from_slice(&AF_UNIX.to_ne_bytes());
            bytes.extend_from_slice(raw);
            bytes.push(0);
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inet(port: u16, ip: [u8; 4]) -> Vec<u8> {
        let mut bytes = AF_INET.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&port.to_be_bytes());
        bytes.extend_from_slice(&ip);
        bytes.extend_from_slice(&[0; 8]);
        bytes
    }

    fn unix(path: &[u8]) -> Vec<u8> {
        let mut bytes = AF_UNIX.to_ne_bytes().to_vec();
        bytes.extend_from_slice(path);
        bytes.push(0);
        bytes
    }

    fn policy() -> ConnectPolicy {
        ConnectPolicy {
            loopback_ports: vec![18080],
            unix_sockets: vec![UnixSocketRule {
                prefix: PathBuf::from("/run/user/1000/grdr-bridge-42-"),
                file_name: "proxy.sock".into(),
            }],
            known_sockets: Arc::new(BTreeSet::new()),
        }
    }

    #[test]
    fn only_the_proxy_port_on_loopback_is_allowed() {
        let policy = policy();
        let allowed = |bytes: &[u8]| check_connect_target(parse_sockaddr(bytes), &policy);
        assert_eq!(
            allowed(&inet(18080, [127, 0, 0, 1])),
            Ok(CheckedAddress::Inet("127.0.0.1:18080".parse().unwrap()))
        );
        assert_eq!(allowed(&inet(18081, [127, 0, 0, 1])), Err(libc::EPERM));
        assert_eq!(allowed(&inet(18080, [93, 184, 216, 34])), Err(libc::EPERM));
        assert_eq!(allowed(&inet(18080, [0, 0, 0, 0])), Err(libc::EPERM));
        assert_eq!(
            allowed(inet(18080, [127, 0, 0, 1]).get(..8).expect("prefix")),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn a_mapped_loopback_address_follows_the_ipv4_rule() {
        let policy = policy();
        let mut bytes = AF_INET6.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&18080u16.to_be_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(&Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1).octets());
        bytes.extend_from_slice(&[0; 4]);
        assert!(matches!(
            check_connect_target(parse_sockaddr(&bytes), &policy),
            Ok(CheckedAddress::Inet(_))
        ));
        bytes.truncate(SOCKADDR_INET6_LEN - 1);
        assert_eq!(
            check_connect_target(parse_sockaddr(&bytes), &policy),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn abstract_and_relative_unix_paths_are_refused_and_an_absolute_one_waits_for_pinning() {
        let policy = policy();
        let mut abstract_name = AF_UNIX.to_ne_bytes().to_vec();
        abstract_name.extend_from_slice(b"\0abstract");
        for bytes in [abstract_name, unix(b"relative.sock")] {
            assert_eq!(
                check_connect_target(parse_sockaddr(&bytes), &policy),
                Err(libc::EPERM)
            );
        }
        assert_eq!(
            check_connect_target(parse_sockaddr(&unix(b"/run/x.sock")), &policy),
            Ok(CheckedAddress::Unix(PathBuf::from("/run/x.sock")))
        );
        assert_eq!(
            check_connect_target(parse_sockaddr(&[1]), &policy),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn an_encoded_address_parses_back_to_what_was_checked() {
        let v4 = CheckedAddress::Inet("127.0.0.1:18080".parse().unwrap());
        let v6 = CheckedAddress::Inet("[::1]:18080".parse().unwrap());
        for checked in [v4, v6] {
            let CheckedAddress::Inet(addr) = &checked else {
                panic!("built from an inet address");
            };
            let bytes = encode_sockaddr(&checked).unwrap();
            assert_eq!(parse_sockaddr(&bytes), Some(ConnectTarget::Inet(*addr)));
        }
        let path = PathBuf::from("/run/user/1/grdr-bridge-1-1/proxy.sock");
        let bytes = encode_sockaddr(&CheckedAddress::Unix(path.clone())).unwrap();
        assert_eq!(parse_sockaddr(&bytes), Some(ConnectTarget::UnixPath(path)));
    }

    #[test]
    fn a_unix_path_too_long_for_sockaddr_un_is_not_encoded() {
        let long = CheckedAddress::Unix(PathBuf::from(format!("/{}", "a".repeat(120))));
        assert_eq!(encode_sockaddr(&long), None);
    }

    #[test]
    fn a_bridge_socket_is_allowed_by_shape_and_not_by_a_lookalike() {
        let policy = policy();
        let allows = |path: &str| policy.allows_unix(Path::new(path));
        assert!(allows("/run/user/1000/grdr-bridge-42-7/proxy.sock"));
        assert!(!allows("/run/user/1000/grdr-bridge-42-/proxy.sock"));
        assert!(!allows("/run/user/1000/grdr-bridge-42-7x/proxy.sock"));
        assert!(!allows("/run/user/1000/grdr-bridge-42-7/other.sock"));
        assert!(!allows("/run/user/1000/grdr-bridge-42-7/x/proxy.sock"));
        assert!(!allows("/run/user/1000/grdr-bridge-43-7/proxy.sock"));
    }

    #[test]
    fn other_families_are_refused() {
        let netlink = 16u16.to_ne_bytes().to_vec();
        assert_eq!(
            check_connect_target(parse_sockaddr(&netlink), &policy()),
            Err(libc::EPERM)
        );
    }
}
