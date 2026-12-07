// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-platform kernel peer process hold binding OS identity (`pid` + start time) to an open handle.

use crate::decision::ProcessKey;

#[derive(Debug)]
pub struct PeerProcessHold {
    key: ProcessKey,
    #[cfg(unix)]
    unix: Option<crate::unix_peer::UnixPeerHold>,
    #[cfg(windows)]
    windows: Option<std::os::windows::io::OwnedHandle>,
}

impl PeerProcessHold {
    /// Builds a key-only hold when no live OS process handle is attached (e.g. unit tests).
    #[must_use]
    pub const fn from_key(key: ProcessKey) -> Self {
        Self {
            key,
            #[cfg(unix)]
            unix: None,
            #[cfg(windows)]
            windows: None,
        }
    }

    #[cfg(unix)]
    #[must_use]
    pub fn from_unix(hold: crate::unix_peer::UnixPeerHold) -> Option<Self> {
        let pid = hold.claims.pid?;
        let started_at_ticks = hold
            .chain_started_at_ticks
            .or(hold.claims.peer_started_at_ticks)
            .unwrap_or(0);
        Some(Self {
            key: ProcessKey {
                pid,
                started_at_ticks,
            },
            unix: Some(hold),
        })
    }

    #[cfg(windows)]
    #[must_use]
    pub fn from_windows(
        pid: u32,
        started_at_ticks: u64,
        handle: std::os::windows::io::OwnedHandle,
    ) -> Self {
        Self {
            key: ProcessKey {
                pid,
                started_at_ticks,
            },
            windows: Some(handle),
        }
    }

    #[must_use]
    pub const fn process_key(&self) -> ProcessKey {
        self.key
    }

    #[cfg(unix)]
    #[must_use]
    pub fn unix_hold(&self) -> Option<&crate::unix_peer::UnixPeerHold> {
        self.unix.as_ref()
    }

    #[cfg(windows)]
    #[must_use]
    pub fn windows_handle(&self) -> Option<std::os::windows::io::BorrowedHandle<'_>> {
        use std::os::windows::io::AsHandle;
        self.windows.as_ref().map(|h| h.as_handle())
    }
}
