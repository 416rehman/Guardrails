// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use grdr_windows_wire::wsl_stream::WslStreamError;

use crate::win_wsl_host::WslGuestStreamRecord;

/// Which guest a coverage line is about: the distribution name once the guest enrolled, the
/// WSL session until then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslGuestCoverage {
    pub guest: String,
    pub health: WslGuestHealth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslGuestHealth {
    Streaming,
    /// Streaming, but the host had no room for this many of the guest's events.
    EventsDropped(u64),
    Missing(WslGuestGap),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslGuestGap {
    /// The plug-in asked for a token and no guest has enrolled with it.
    AwaitingEnrolment,
    /// The guest enrolled and has not sent a frame yet.
    AwaitingHeartbeat,
    /// The connection is open and has been silent for longer than the heartbeat timeout.
    HeartbeatLost,
    Ended(StreamEnd),
}

/// Why a guest connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    GuestClosed,
    Silent,
    Stalled,
    Protocol(WslStreamError),
    WrongSession { expected: u32, got: u32 },
    OverBudget,
    MalformedEvent,
    HostStopped,
}

/// Bounds of the registry, from `contracts/limits.toml`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RegistryBudget {
    pub heartbeat_timeout: Duration,
    pub retention: Duration,
    pub max_guests: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GuestIdentity {
    distro: String,
    vm_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GuestPhase {
    Expected {
        since: Instant,
    },
    Enrolled {
        who: GuestIdentity,
        since: Instant,
    },
    Streaming {
        who: GuestIdentity,
        last_frame: Instant,
        dropped: u64,
    },
    Ended {
        who: Option<GuestIdentity>,
        at: Instant,
        why: StreamEnd,
    },
}

/// What the host knows about each WSL guest it expects or has accepted, keyed by WSL session.
/// A guest is covered only while its heartbeat is fresh; every other state reports a gap.
pub struct WslGuestRegistry {
    guests: Mutex<BTreeMap<u32, GuestPhase>>,
    budget: RegistryBudget,
}

impl std::fmt::Display for StreamEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GuestClosed => f.write_str("the guest closed the connection"),
            Self::Silent => f.write_str("the guest sent nothing within the heartbeat timeout"),
            Self::Stalled => f.write_str("the guest stalled in the middle of a frame"),
            Self::Protocol(err) => write!(f, "{err}"),
            Self::WrongSession { expected, got } => {
                write!(
                    f,
                    "a frame named session {got} on the connection of session {expected}"
                )
            }
            Self::OverBudget => f.write_str("the guest exceeded its frame budget"),
            Self::MalformedEvent => f.write_str("the guest sent an event the host cannot read"),
            Self::HostStopped => f.write_str("the host stopped serving guests"),
        }
    }
}

impl std::fmt::Display for WslGuestGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AwaitingEnrolment => f.write_str("no guest has enrolled yet"),
            Self::AwaitingHeartbeat => f.write_str("the guest enrolled but sent no heartbeat yet"),
            Self::HeartbeatLost => f.write_str("the guest heartbeat is overdue"),
            Self::Ended(why) => write!(f, "{why}"),
        }
    }
}

impl GuestPhase {
    fn identity(&self) -> Option<&GuestIdentity> {
        match self {
            Self::Expected { .. } => None,
            Self::Enrolled { who, .. } | Self::Streaming { who, .. } => Some(who),
            Self::Ended { who, .. } => who.as_ref(),
        }
    }

    fn is_streaming(&self) -> bool {
        matches!(self, Self::Streaming { .. })
    }

    fn settled_at(&self) -> Option<Instant> {
        match self {
            Self::Expected { since } => Some(*since),
            Self::Ended { at, .. } => Some(*at),
            Self::Enrolled { .. } | Self::Streaming { .. } => None,
        }
    }
}

impl WslGuestRegistry {
    pub(crate) fn new(budget: RegistryBudget) -> Self {
        Self {
            guests: Mutex::new(BTreeMap::new()),
            budget,
        }
    }

    /// The plug-in was given a token for `session`: a guest is due, and until it streams the
    /// host reports it missing.
    pub fn expect_guest(&self, session: u32, now: Instant) {
        let mut guests = self.lock();
        if guests.get(&session).is_some_and(GuestPhase::is_streaming) {
            return;
        }
        Self::make_room(&mut guests, self.budget.max_guests, session);
        guests.insert(session, GuestPhase::Expected { since: now });
    }

    /// The host accepted `record` and told the guest. Older entries of the same distribution
    /// that are not streaming are superseded by it.
    pub fn guest_enrolled(&self, record: &WslGuestStreamRecord, now: Instant) {
        let who = GuestIdentity {
            distro: record.distro_name.clone(),
            vm_id: record.vm_id.clone(),
        };
        let mut guests = self.lock();
        guests.retain(|session, phase| {
            *session == record.session_id
                || phase.is_streaming()
                || phase
                    .identity()
                    .is_none_or(|other| other.distro != who.distro)
        });
        Self::make_room(&mut guests, self.budget.max_guests, record.session_id);
        guests.insert(record.session_id, GuestPhase::Enrolled { who, since: now });
    }

    /// A valid frame arrived on the connection of `session`.
    pub fn frame_received(&self, session: u32, now: Instant) {
        let mut guests = self.lock();
        let Some(phase) = guests.get_mut(&session) else {
            return;
        };
        match phase {
            GuestPhase::Enrolled { who, .. } => {
                *phase = GuestPhase::Streaming {
                    who: who.clone(),
                    last_frame: now,
                    dropped: 0,
                };
            }
            GuestPhase::Streaming { last_frame, .. } => *last_frame = now,
            GuestPhase::Expected { .. } | GuestPhase::Ended { .. } => {}
        }
    }

    /// The host had no room for an event of `session`.
    pub fn event_dropped(&self, session: u32) {
        if let Some(GuestPhase::Streaming { dropped, .. }) = self.lock().get_mut(&session) {
            *dropped = dropped.saturating_add(1);
        }
    }

    pub fn guest_ended(&self, session: u32, why: StreamEnd, now: Instant) {
        let mut guests = self.lock();
        let who = guests
            .get(&session)
            .and_then(|phase| phase.identity().cloned());
        guests.insert(session, GuestPhase::Ended { who, at: now, why });
    }

    /// Coverage of every guest the host still tracks; forgets the ones whose gap outlived the
    /// retention.
    pub fn coverage(&self, now: Instant) -> Vec<WslGuestCoverage> {
        let mut guests = self.lock();
        let retention = self.budget.retention;
        guests.retain(|_, phase| {
            phase
                .settled_at()
                .is_none_or(|at| now.saturating_duration_since(at) <= retention)
        });
        guests
            .iter()
            .map(|(session, phase)| self.coverage_of(*session, phase, now))
            .collect()
    }

    fn coverage_of(&self, session: u32, phase: &GuestPhase, now: Instant) -> WslGuestCoverage {
        let named = |who: &GuestIdentity| who.distro.clone();
        let (guest, health) = match phase {
            GuestPhase::Expected { .. } => (
                format!("session-{session}"),
                WslGuestHealth::Missing(WslGuestGap::AwaitingEnrolment),
            ),
            GuestPhase::Enrolled { who, .. } => (
                named(who),
                WslGuestHealth::Missing(WslGuestGap::AwaitingHeartbeat),
            ),
            GuestPhase::Streaming {
                who,
                last_frame,
                dropped,
            } => {
                let overdue =
                    now.saturating_duration_since(*last_frame) > self.budget.heartbeat_timeout;
                let health = if overdue {
                    WslGuestHealth::Missing(WslGuestGap::HeartbeatLost)
                } else if *dropped > 0 {
                    WslGuestHealth::EventsDropped(*dropped)
                } else {
                    WslGuestHealth::Streaming
                };
                (named(who), health)
            }
            GuestPhase::Ended { who, why, .. } => (
                who.as_ref()
                    .map_or_else(|| format!("session-{session}"), named),
                WslGuestHealth::Missing(WslGuestGap::Ended(*why)),
            ),
        };
        WslGuestCoverage { guest, health }
    }

    /// Keeps the registry within `max_guests` by forgetting the oldest settled entry other
    /// than `keep`; guests with a live connection are never forgotten.
    fn make_room(guests: &mut BTreeMap<u32, GuestPhase>, max_guests: usize, keep: u32) {
        while guests.len() >= max_guests && !guests.contains_key(&keep) {
            let oldest = guests
                .iter()
                .filter_map(|(session, phase)| phase.settled_at().map(|at| (at, *session)))
                .min();
            match oldest {
                Some((_, session)) => guests.remove(&session),
                None => return,
            };
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<u32, GuestPhase>> {
        self.guests.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(15);

    fn registry(max_guests: usize) -> WslGuestRegistry {
        WslGuestRegistry::new(RegistryBudget {
            heartbeat_timeout: TIMEOUT,
            retention: Duration::from_secs(60),
            max_guests,
        })
    }

    fn record(session: u32, distro: &str) -> WslGuestStreamRecord {
        WslGuestStreamRecord {
            session_id: session,
            vm_id: format!("vm-{session}"),
            pid_namespace: 1,
            distro_name: distro.to_string(),
            payload: Vec::new(),
        }
    }

    fn only(registry: &WslGuestRegistry, now: Instant) -> WslGuestCoverage {
        let mut all = registry.coverage(now);
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    #[test]
    fn a_guest_is_missing_until_its_first_heartbeat_then_covered() {
        let registry = registry(8);
        let t0 = Instant::now();
        registry.expect_guest(5, t0);
        let gap = only(&registry, t0);
        assert_eq!(gap.guest, "session-5");
        assert_eq!(
            gap.health,
            WslGuestHealth::Missing(WslGuestGap::AwaitingEnrolment)
        );

        registry.guest_enrolled(&record(5, "Ubuntu"), t0);
        let gap = only(&registry, t0);
        assert_eq!(gap.guest, "Ubuntu");
        assert_eq!(
            gap.health,
            WslGuestHealth::Missing(WslGuestGap::AwaitingHeartbeat)
        );

        registry.frame_received(5, t0);
        assert_eq!(only(&registry, t0).health, WslGuestHealth::Streaming);
    }

    #[test]
    fn a_silent_connection_becomes_a_gap_without_the_guest_saying_so() {
        let registry = registry(8);
        let t0 = Instant::now();
        registry.guest_enrolled(&record(5, "Ubuntu"), t0);
        registry.frame_received(5, t0);
        let late = t0 + TIMEOUT + Duration::from_secs(1);
        assert_eq!(
            only(&registry, late).health,
            WslGuestHealth::Missing(WslGuestGap::HeartbeatLost)
        );
        registry.frame_received(5, late);
        assert_eq!(only(&registry, late).health, WslGuestHealth::Streaming);
    }

    #[test]
    fn an_ended_guest_stays_a_gap_until_the_retention_passes() {
        let registry = registry(8);
        let t0 = Instant::now();
        registry.guest_enrolled(&record(5, "Ubuntu"), t0);
        registry.frame_received(5, t0);
        registry.guest_ended(5, StreamEnd::GuestClosed, t0);
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Missing(WslGuestGap::Ended(StreamEnd::GuestClosed))
        );
        assert!(registry.coverage(t0 + Duration::from_secs(61)).is_empty());
    }

    #[test]
    fn a_new_session_of_the_same_distro_supersedes_the_gap_of_the_old_one() {
        let registry = registry(8);
        let t0 = Instant::now();
        registry.guest_enrolled(&record(5, "Ubuntu"), t0);
        registry.guest_ended(5, StreamEnd::Silent, t0);
        registry.guest_enrolled(&record(6, "Ubuntu"), t0);
        registry.frame_received(6, t0);
        assert_eq!(only(&registry, t0).health, WslGuestHealth::Streaming);
    }

    #[test]
    fn dropped_events_reduce_coverage_but_do_not_hide_the_guest() {
        let registry = registry(8);
        let t0 = Instant::now();
        registry.guest_enrolled(&record(5, "Ubuntu"), t0);
        registry.frame_received(5, t0);
        registry.event_dropped(5);
        registry.event_dropped(5);
        assert_eq!(only(&registry, t0).health, WslGuestHealth::EventsDropped(2));
    }

    #[test]
    fn the_registry_is_bounded_and_keeps_live_connections() {
        let registry = registry(2);
        let t0 = Instant::now();
        registry.guest_enrolled(&record(1, "A"), t0);
        registry.frame_received(1, t0);
        registry.expect_guest(2, t0);
        registry.expect_guest(3, t0 + Duration::from_secs(1));
        let sessions: Vec<String> = registry
            .coverage(t0 + Duration::from_secs(1))
            .into_iter()
            .map(|c| c.guest)
            .collect();
        assert_eq!(sessions, ["A", "session-3"]);
    }

    #[test]
    fn a_frame_for_an_unknown_session_creates_nothing() {
        let registry = registry(8);
        registry.frame_received(99, Instant::now());
        assert!(registry.coverage(Instant::now()).is_empty());
    }
}
