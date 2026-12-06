// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Holds a Unix IPC peer identity across channel admission.

use grdr_wire::peer_auth::UnixPeerClaims;

use crate::PeerError;
#[cfg(target_os = "macos")]
use crate::unix_peer::read_macos_peer_observation;
#[cfg(target_os = "linux")]
use crate::unix_peer::verify_linux_pidfd_matches_pid;

#[derive(Debug)]
pub struct UnixPeerHold {
    pub claims: UnixPeerClaims,
    pub(crate) chain_started_at_ticks: Option<u64>,
    #[cfg(target_os = "linux")]
    pub(crate) pidfd: Option<std::os::fd::OwnedFd>,
    /// The kernel pid version from the peer's audit token, absent only for an uninspectable root peer.
    #[cfg(target_os = "macos")]
    pub(crate) pidversion: Option<u32>,
}

impl UnixPeerHold {
    #[must_use]
    pub const fn chain_started_at_ticks(&self) -> Option<u64> {
        self.chain_started_at_ticks
    }

    pub fn verify_still_alive(&self) -> Result<(), PeerError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;

            let Some(peer_pid) = self.claims.pid else {
                return Err(PeerError::Unverifiable(
                    "missing unix peer pid for liveness check".to_string(),
                ));
            };
            let Some(pfd) = self.pidfd.as_ref() else {
                return Err(PeerError::Unverifiable(
                    "missing kernel pidfd for liveness check".to_string(),
                ));
            };
            verify_linux_pidfd_matches_pid(pfd.as_raw_fd(), peer_pid)
        }
        #[cfg(target_os = "macos")]
        {
            let Some(peer_pid) = self.claims.pid else {
                return Err(PeerError::Unverifiable(
                    "missing macOS peer pid for liveness check".to_string(),
                ));
            };
            let Some(expected_start) = self.chain_started_at_ticks else {
                return Err(PeerError::Unverifiable(
                    "missing macOS peer start time for liveness check".to_string(),
                ));
            };
            let obs = read_macos_peer_observation(peer_pid)?;
            let uid_matches = matches!(
                obs.credentials,
                crate::PeerCredentials::MacOs(ref tok) if tok.uid == self.claims.uid
            );
            if !uid_matches || obs.started_at_ticks != expected_start {
                return Err(PeerError::PidReuse);
            }
            let Some(pidversion) = self.pidversion else {
                return Err(PeerError::Unverifiable(
                    "missing macOS peer pid version for liveness check".to_string(),
                ));
            };
            let pid = libc::c_int::try_from(peer_pid)
                .map_err(|_| PeerError::Unverifiable("invalid macOS pid".to_string()))?;
            let live = crate::macos_proc::read_process_instance(pid)
                .map_err(|_| PeerError::ProcessExited(peer_pid))?;
            if live.pidversion != pidversion {
                return Err(PeerError::PidReuse);
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(PeerError::Unverifiable(
                "unix peer liveness re-check requires Linux or macOS".to_string(),
            ))
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;

    use grdr_os_clock::{Clock as _, SystemClock};

    use crate::PeerError;
    use crate::unix_peer::{UnixConnectStamp, read_unix_socket_peer};

    fn stamp() -> UnixConnectStamp {
        let clock = SystemClock::new();
        UnixConnectStamp {
            boot_uptime_ms: clock
                .boot_uptime()
                .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1)),
            wall_unix_us: clock
                .now_wall()
                .map_or(1, |t| u64::try_from(t.as_microsecond()).unwrap_or(1)),
        }
    }

    #[test]
    fn a_macos_peer_carries_its_audit_session_and_refuses_a_changed_pid_version() {
        let (ours, _theirs) = UnixStream::pair().expect("socketpair");
        let mut hold = read_unix_socket_peer(ours.as_fd(), stamp()).expect("peer");
        assert!(hold.claims.logon_session.is_some(), "{:?}", hold.claims);
        assert!(hold.claims.peer_started_at_ticks.is_some());
        assert!(hold.pidversion.is_some_and(|version| version != 0));
        hold.verify_still_alive()
            .expect("the peer is this live process");

        hold.pidversion = hold.pidversion.map(|version| version.wrapping_add(1));
        assert!(matches!(
            hold.verify_still_alive(),
            Err(PeerError::PidReuse)
        ));
    }
}
