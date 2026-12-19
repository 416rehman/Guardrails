// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The data-lane retry window a 429 or 503 opens (`docs/design/22` section 2.7, `D-22`).

use crate::backoff::{BackoffClass, SplitMix64};
use crate::error::UplinkError;
use crate::schedule::ScheduleManager;

/// Whether the data lanes may send, or must wait until the server's flow control lifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataBackoff {
    Clear,
    Waiting {
        not_before_mono_ms: u64,
        status: u16,
    },
}

impl DataBackoff {
    /// The deferral to report, without sending, while the window is still open.
    pub(crate) fn pending(self, now_mono_ms: u64) -> Option<UplinkError> {
        match self {
            Self::Waiting {
                not_before_mono_ms,
                status,
            } if now_mono_ms < not_before_mono_ms => Some(UplinkError::retry_later(
                status,
                Some(not_before_mono_ms.saturating_sub(now_mono_ms)),
            )),
            Self::Clear | Self::Waiting { .. } => None,
        }
    }

    /// Opens the window for the next full-jitter data backoff, with `Retry-After` as its floor.
    pub(crate) fn open(
        schedule: &mut ScheduleManager,
        prng: &mut SplitMix64,
        status: u16,
        retry_after_ms: Option<u64>,
        now_mono_ms: u64,
    ) -> Self {
        let delay_ms = schedule.next_backoff_delay_ms(
            BackoffClass::Data,
            retry_after_ms,
            prng.next_unit_f64(),
        );
        Self::Waiting {
            not_before_mono_ms: now_mono_ms.saturating_add(delay_ms),
            status,
        }
    }

    /// Closes the window after the server accepts a batch.
    pub(crate) fn clear(schedule: &mut ScheduleManager) -> Self {
        schedule.reset_backoff(BackoffClass::Data);
        Self::Clear
    }
}

#[cfg(test)]
mod tests {
    use super::DataBackoff;
    use crate::backoff::SplitMix64;
    use crate::schedule::ScheduleManager;

    #[test]
    fn the_window_never_closes_before_retry_after() {
        for seed in 0..64 {
            let mut schedule = ScheduleManager::with_unix_ms(b"dev-backoff".to_vec(), 0);
            let mut prng = SplitMix64::from_seed(seed);
            let window = DataBackoff::open(&mut schedule, &mut prng, 429, Some(5_000), 100);
            assert!(window.pending(100).is_some());
            assert!(window.pending(5_099).is_some(), "seed {seed}");
        }
    }

    #[test]
    fn a_clear_window_defers_nothing() {
        let mut schedule = ScheduleManager::with_unix_ms(b"dev-backoff".to_vec(), 0);
        assert!(DataBackoff::clear(&mut schedule).pending(0).is_none());
    }
}
