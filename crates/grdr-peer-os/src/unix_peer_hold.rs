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
