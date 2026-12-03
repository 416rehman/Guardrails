// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

#[cfg(windows)]
use std::collections::BTreeMap;

use crate::win_process::WindowsProcessKey;

/// What the process object says about a member a stop event names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitEvidence {
    /// The process is still running, so the stop event is not believed.
    StillRunning,
    /// The process object itself records this exit time.
    Observed(u64),
    /// No handle is held: only the event's own stamp, which anyone could have written.
    #[cfg_attr(
        not(windows),
        allow(
            dead_code,
            reason = "only the Windows handle table reports an exit without a handle"
        )
    )]
    Unverified(u64),
}

/// Handles on the processes a lineage tracks.
///
/// While a handle is open its pid cannot be reused, and the process object records the real
/// exit time, so a lineage never has to believe a lifetime an event supplies.
pub(crate) trait ProcessHandles: std::fmt::Debug + Send {
    /// Holds a handle on `key`. False means none could be held (over the cap, or the process
    /// cannot be opened), which the lineage treats as lost coverage.
    fn hold(&mut self, key: WindowsProcessKey) -> bool;

    /// Whether the process objects can say a process has exited. A source that only relays
    /// event timestamps cannot, so a rebuild keeps what it was told about.
    fn authoritative(&self) -> bool {
        true
    }

    /// Whether a handle is held on `key`, which pins its pid against reuse.
    fn holds(&self, key: &WindowsProcessKey) -> bool;

    /// Checks `key` for a stop event; `hinted_exit_100ns` is the event's own timestamp.
    fn evidence(&self, key: &WindowsProcessKey, hinted_exit_100ns: u64) -> ExitEvidence;

    fn release(&mut self, key: &WindowsProcessKey);
}

/// For hosts without process handles and for tests: trusts the stop event's timestamp.
#[derive(Debug, Default)]
pub(crate) struct TrustedHints;

impl ProcessHandles for TrustedHints {
    fn hold(&mut self, _key: WindowsProcessKey) -> bool {
        true
    }

    fn authoritative(&self) -> bool {
        false
    }

    fn holds(&self, _key: &WindowsProcessKey) -> bool {
        false
    }

    fn evidence(&self, _key: &WindowsProcessKey, hinted_exit_100ns: u64) -> ExitEvidence {
        ExitEvidence::Observed(hinted_exit_100ns)
    }

    fn release(&mut self, _key: &WindowsProcessKey) {}
}

#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct WindowsProcessHandles {
    held: BTreeMap<WindowsProcessKey, std::os::windows::io::OwnedHandle>,
    cap: usize,
}

#[cfg(windows)]
impl WindowsProcessHandles {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            held: BTreeMap::new(),
            cap,
        }
    }
}

#[cfg(windows)]
impl ProcessHandles for WindowsProcessHandles {
    fn hold(&mut self, key: WindowsProcessKey) -> bool {
        if self.held.contains_key(&key) {
            return true;
        }
        if self.held.len() >= self.cap {
            return false;
        }
        match crate::win_process::open_verified_process_handle(key) {
            Some(handle) => {
                self.held.insert(key, handle);
                true
            }
            None => false,
        }
    }

    fn holds(&self, key: &WindowsProcessKey) -> bool {
        self.held.contains_key(key)
    }

    fn evidence(&self, key: &WindowsProcessKey, hinted_exit_100ns: u64) -> ExitEvidence {
        use crate::win_process::{process_handle_still_active, read_process_exit_100ns};
        use crate::win_process_probe::{KeyLiveness, key_liveness};

        let Some(handle) = self.held.get(key) else {
            return match key_liveness(*key) {
                KeyLiveness::Running => ExitEvidence::StillRunning,
                KeyLiveness::Gone => ExitEvidence::Unverified(hinted_exit_100ns),
            };
        };
        if process_handle_still_active(handle) {
            return ExitEvidence::StillRunning;
        }
        read_process_exit_100ns(handle).map_or(
            ExitEvidence::Unverified(hinted_exit_100ns),
            ExitEvidence::Observed,
        )
    }

    fn release(&mut self, key: &WindowsProcessKey) {
        self.held.remove(key);
    }
}
