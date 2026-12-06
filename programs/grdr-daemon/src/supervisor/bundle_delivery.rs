// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Whether a child holds the daemon's current trust keys, policy bundle, and saved snapshot,
//! tracked per link with bounded backoff.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The health condition while the engine runs without the daemon's current bundle.
pub(crate) const ENGINE_POLICY_BEHIND: &str = "engine-policy-behind";

/// What supervision should do when checking an engine child's bundle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResendAction {
    None,
    Wait,
    SendNow,
    Escalate,
}

#[derive(Debug, Default)]
pub(crate) struct BundleDelivery {
    record: Mutex<DeliveryRecord>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum BundleWrite {
    #[default]
    Idle,
    Queued {
        number: u64,
    },
    Missed,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Confirmation {
    #[default]
    Synced,
    NeedsExport,
    NeedsTrustKeys {
        export_after: bool,
    },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ResendSchedule {
    #[default]
    Ready,
    Backoff {
        failures: u32,
        next_attempt_at: Instant,
    },
    Exhausted,
}

#[derive(Debug, Default)]
struct DeliveryRecord {
    /// The epoch of the newest bundle queued on the link.
    queued_epoch: u64,
    /// Numbers each bundle sent, so an older queued bundle settling late never clears a newer miss.
    newest: u64,
    /// Highest bundle number already settled by the I/O thread, preventing fast-path races with
    /// `record_queued`.
    settled: u64,
    write: BundleWrite,
    confirmation: Confirmation,
    resend: ResendSchedule,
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

    pub(crate) fn record_queued(&self, epoch: u64, number: u64) {
        let mut record = self.record();
        record.queued_epoch = record.queued_epoch.max(epoch);
        if record.newest == number && record.settled < number {
            record.write = BundleWrite::Queued { number };
        }
    }

    /// Records bundle `number` as written; only the newest bundle settles the pipe write state.
    /// Whether snapshot export is still owed lives in `confirmation`.
    pub(crate) fn record_written(&self, number: u64) {
        let mut record = self.record();
        record.settled = record.settled.max(number);
        if record.newest == number {
            record.write = BundleWrite::Idle;
        }
    }

    pub(crate) fn record_missed(&self) {
        self.record().write = BundleWrite::Missed;
    }

    pub(crate) fn record_missed_bundle(&self, number: u64) {
        let mut record = self.record();
        record.settled = record.settled.max(number);
        if record.newest == number {
            record.write = BundleWrite::Missed;
        }
    }

    pub(crate) fn record_export_owed(&self) {
        let mut record = self.record();
        record.confirmation = match record.confirmation {
            Confirmation::Synced | Confirmation::NeedsExport => Confirmation::NeedsExport,
            Confirmation::NeedsTrustKeys { .. } => {
                Confirmation::NeedsTrustKeys { export_after: true }
            }
        };
    }

    pub(crate) fn record_trust_keys_owed(&self, export_after: bool) {
        let mut record = self.record();
        record.confirmation = match record.confirmation {
            Confirmation::Synced => Confirmation::NeedsTrustKeys { export_after },
            Confirmation::NeedsExport => Confirmation::NeedsTrustKeys { export_after: true },
            Confirmation::NeedsTrustKeys { export_after: prev } => Confirmation::NeedsTrustKeys {
                export_after: prev || export_after,
            },
        };
    }

    pub(crate) fn record_trust_keys_synced(&self) {
        let mut record = self.record();
        record.confirmation = match record.confirmation {
            Confirmation::NeedsTrustKeys { export_after: true } => Confirmation::NeedsExport,
            Confirmation::NeedsTrustKeys {
                export_after: false,
            }
            | Confirmation::Synced => Confirmation::Synced,
            Confirmation::NeedsExport => Confirmation::NeedsExport,
        };
    }

    #[must_use]
    pub(crate) fn needs_trust_keys(&self) -> bool {
        matches!(
            self.record().confirmation,
            Confirmation::NeedsTrustKeys { .. }
        )
    }

    pub(crate) fn record_confirmed(&self) {
        let mut record = self.record();
        record.confirmation = Confirmation::Synced;
        record.resend = ResendSchedule::Ready;
    }

    pub(crate) fn record_resend_failed(
        &self,
        initial_backoff: Duration,
        max_backoff: Duration,
        max_attempts: u32,
        now: Instant,
    ) {
        let mut record = self.record();
        let failures = match record.resend {
            ResendSchedule::Ready => 1,
            ResendSchedule::Backoff { failures, .. } => failures.saturating_add(1),
            ResendSchedule::Exhausted => return,
        };
        if failures >= max_attempts.max(1) {
            record.resend = ResendSchedule::Exhausted;
            return;
        }
        let shift = failures.saturating_sub(1).min(30);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let delay = initial_backoff.saturating_mul(mult).min(max_backoff);
        let next_attempt_at = now.checked_add(delay).unwrap_or(now);
        record.resend = ResendSchedule::Backoff {
            failures,
            next_attempt_at,
        };
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn queued_epoch(&self) -> u64 {
        self.record().queued_epoch
    }

    /// Whether the child lacks the current trust keys, bundle, or saved snapshot for
    /// `daemon_epoch`.
    #[must_use]
    pub(crate) fn missing(&self, daemon_epoch: u64, engine_epoch: Option<u64>) -> bool {
        let record = self.record();
        missing_locked(&record, daemon_epoch, engine_epoch)
    }

    /// What supervision should do for this link at `now`: wait for an in-queue write or backoff
    /// timer, send now, or escalate to a child restart once retries are exhausted.
    #[must_use]
    pub(crate) fn resend_action(
        &self,
        daemon_epoch: u64,
        engine_epoch: Option<u64>,
        now: Instant,
    ) -> ResendAction {
        let record = self.record();
        if !missing_locked(&record, daemon_epoch, engine_epoch) {
            return ResendAction::None;
        }
        if matches!(record.write, BundleWrite::Queued { .. }) {
            return ResendAction::Wait;
        }
        match record.resend {
            ResendSchedule::Ready => ResendAction::SendNow,
            ResendSchedule::Backoff {
                next_attempt_at, ..
            } if now >= next_attempt_at => ResendAction::SendNow,
            ResendSchedule::Backoff { .. } => ResendAction::Wait,
            ResendSchedule::Exhausted => ResendAction::Escalate,
        }
    }
}

fn missing_locked(record: &DeliveryRecord, daemon_epoch: u64, engine_epoch: Option<u64>) -> bool {
    record.write == BundleWrite::Missed
        || record.confirmation != Confirmation::Synced
        || engine_epoch
            .is_some_and(|acked| acked < daemon_epoch && record.queued_epoch < daemon_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_io_write_before_record_queued_does_not_leave_write_stuck_queued() {
        let delivery = BundleDelivery::default();
        let n = delivery.next_bundle();
        delivery.record_written(n);
        delivery.record_queued(2, n);
        delivery.record_export_owed();
        assert_eq!(
            delivery.resend_action(2, Some(2), Instant::now()),
            ResendAction::SendNow
        );
    }

    #[test]
    fn resend_backoff_doubles_up_to_cap_then_escalates_and_resets_on_confirm() {
        let delivery = BundleDelivery::default();
        delivery.record_export_owed();
        let t0 = Instant::now();
        let init = Duration::from_secs(1);
        let max = Duration::from_secs(3);

        assert_eq!(
            delivery.resend_action(2, Some(2), t0),
            ResendAction::SendNow
        );

        delivery.record_resend_failed(init, max, 4, t0);
        assert_eq!(
            delivery.resend_action(2, Some(2), t0 + Duration::from_millis(999)),
            ResendAction::Wait
        );
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(
            delivery.resend_action(2, Some(2), t1),
            ResendAction::SendNow
        );

        delivery.record_resend_failed(init, max, 4, t1);
        assert_eq!(
            delivery.resend_action(2, Some(2), t1 + Duration::from_millis(1999)),
            ResendAction::Wait
        );
        let t2 = t1 + Duration::from_secs(2);
        assert_eq!(
            delivery.resend_action(2, Some(2), t2),
            ResendAction::SendNow
        );

        delivery.record_resend_failed(init, max, 4, t2);
        assert_eq!(
            delivery.resend_action(2, Some(2), t2 + Duration::from_millis(2999)),
            ResendAction::Wait
        );
        let t3 = t2 + Duration::from_secs(3);
        assert_eq!(
            delivery.resend_action(2, Some(2), t3),
            ResendAction::SendNow
        );

        delivery.record_resend_failed(init, max, 4, t3);
        assert_eq!(
            delivery.resend_action(2, Some(2), t3),
            ResendAction::Escalate
        );

        delivery.record_confirmed();
        assert_eq!(delivery.resend_action(2, Some(2), t3), ResendAction::None);
    }
}
