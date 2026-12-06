// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Whether a child holds the daemon's current policy bundle, tracked per link.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// The health condition while the engine runs without the daemon's current bundle.
pub(crate) const ENGINE_POLICY_BEHIND: &str = "engine-policy-behind";

#[derive(Debug, Default)]
pub(crate) struct BundleDelivery {
    record: Mutex<DeliveryRecord>,
}

#[derive(Debug, Default)]
struct DeliveryRecord {
    /// The epoch of the newest bundle queued on the link. The link records each one as written or
    /// missed, so a bundle still waiting in its queue is not owed.
    queued_epoch: u64,
    /// Numbers each bundle sent, so only the newest one clears `missed` once written: an older
    /// bundle still queued when its caller stopped waiting may be written after a newer one was
    /// refused.
    newest: u64,
    /// Set when the newest bundle was not written, or the engine's snapshot after it was not
    /// saved, so supervision sends it again. A grant added or spent changes the bundle without
    /// moving the epoch, so the epoch alone cannot tell.
    missed: bool,
}

impl BundleDelivery {
    fn record(&self) -> MutexGuard<'_, DeliveryRecord> {
        self.record.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Numbers a bundle about to be sent; it is now the newest.
    pub(crate) fn next_bundle(&self) -> u64 {
        let mut record = self.record();
        record.newest = record.newest.saturating_add(1);
        record.newest
    }

    pub(crate) fn record_queued(&self, epoch: u64) {
        let mut record = self.record();
        record.queued_epoch = record.queued_epoch.max(epoch);
    }

    /// Records bundle `number` as written; only the newest bundle settles what the child holds.
    pub(crate) fn record_written(&self, number: u64) {
        let mut record = self.record();
        if record.newest == number {
            record.missed = false;
        }
    }

    pub(crate) fn record_missed(&self) {
        self.record().missed = true;
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn queued_epoch(&self) -> u64 {
        self.record().queued_epoch
    }

    /// Whether the child lacks the bundle for `daemon_epoch`: the newest one was not written, or
    /// its heartbeat (`engine_epoch`) shows an older policy and no bundle for it was queued.
    #[must_use]
    pub(crate) fn missing(&self, daemon_epoch: u64, engine_epoch: Option<u64>) -> bool {
        let record = self.record();
        record.missed
            || engine_epoch
                .is_some_and(|acked| acked < daemon_epoch && record.queued_epoch < daemon_epoch)
    }
}
