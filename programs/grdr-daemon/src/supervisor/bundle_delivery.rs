// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Whether a child holds the daemon's current policy bundle, tracked per link.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The health condition while the engine runs without the daemon's current bundle.
pub(crate) const ENGINE_POLICY_BEHIND: &str = "engine-policy-behind";

#[derive(Debug, Default)]
pub(crate) struct BundleDelivery {
    /// The epoch of the newest bundle written to the child.
    epoch: AtomicU64,
    /// Set when the newest bundle was not written, or the engine's snapshot after it was not
    /// saved, so supervision sends it again. A grant added or spent changes the bundle without
    /// moving the epoch, so the epoch alone cannot tell.
    missed: AtomicBool,
}

impl BundleDelivery {
    pub(crate) fn record_written(&self, epoch: u64) {
        self.epoch.fetch_max(epoch, Ordering::AcqRel);
        self.missed.store(false, Ordering::Release);
    }

    pub(crate) fn record_missed(&self) {
        self.missed.store(true, Ordering::Release);
    }

    #[must_use]
    pub(crate) fn written_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Whether the child lacks the bundle for `daemon_epoch`: the newest one was not written, or
    /// its heartbeat (`engine_epoch`) shows an older policy and no bundle for it was written.
    #[must_use]
    pub(crate) fn missing(&self, daemon_epoch: u64, engine_epoch: Option<u64>) -> bool {
        self.missed.load(Ordering::Acquire)
            || engine_epoch
                .is_some_and(|acked| acked < daemon_epoch && self.written_epoch() < daemon_epoch)
    }
}
