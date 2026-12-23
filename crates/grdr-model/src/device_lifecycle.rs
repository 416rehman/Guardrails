// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where an enrolled device stands, worked out from facts the server holds. Nothing stores the
//! lifecycle: a device that goes silent turns stale by the clock and a retirement is one fact.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceLifecycle {
    /// Enrolled and waiting for an administrator to approve it.
    Pending,
    /// Approved and checking in within the stale threshold.
    Active,
    /// Approved but silent for longer than the stale threshold.
    Stale,
    /// Retired: its credentials no longer work.
    Retired,
}

/// What the server records about a device's enrolment, apart from when it last checked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStanding {
    Retired,
    Revoked,
    ReenrolmentAllowed,
    AwaitingApproval,
    Approved,
}

impl DeviceLifecycle {
    #[must_use]
    pub fn of(
        standing: DeviceStanding,
        last_seen: Timestamp,
        now: Timestamp,
        stale_after: SignedDuration,
    ) -> Self {
        match standing {
            DeviceStanding::Retired
            | DeviceStanding::Revoked
            | DeviceStanding::ReenrolmentAllowed => Self::Retired,
            DeviceStanding::AwaitingApproval => Self::Pending,
            DeviceStanding::Approved if now.duration_since(last_seen) > stale_after => Self::Stale,
            DeviceStanding::Approved => Self::Active,
        }
    }

    /// Whether the device counts toward active totals.
    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_second(secs).expect("timestamp")
    }

    const DAY: SignedDuration = SignedDuration::from_hours(24);

    #[test]
    fn approved_device_turns_stale_only_past_the_threshold() {
        let of = |last: i64, now: i64| {
            DeviceLifecycle::of(DeviceStanding::Approved, at(last), at(now), DAY)
        };
        assert_eq!(of(0, 86_400), DeviceLifecycle::Active);
        assert_eq!(of(0, 86_401), DeviceLifecycle::Stale);
    }

    #[test]
    fn retired_revoked_reenrolment_and_pending_ignore_the_clock() {
        let long = at(10_000_000);
        for standing in [
            DeviceStanding::Retired,
            DeviceStanding::Revoked,
            DeviceStanding::ReenrolmentAllowed,
        ] {
            assert_eq!(
                DeviceLifecycle::of(standing, at(0), long, DAY),
                DeviceLifecycle::Retired
            );
        }
        assert_eq!(
            DeviceLifecycle::of(DeviceStanding::AwaitingApproval, at(0), long, DAY),
            DeviceLifecycle::Pending
        );
    }

    #[test]
    fn only_pending_and_active_count_as_active() {
        assert!(DeviceLifecycle::Pending.is_active());
        assert!(DeviceLifecycle::Active.is_active());
        assert!(!DeviceLifecycle::Stale.is_active());
        assert!(!DeviceLifecycle::Retired.is_active());
    }
}
