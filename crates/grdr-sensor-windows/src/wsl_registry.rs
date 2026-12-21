// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use grdr_windows_wire::wsl_stream::{GuestHealthState, WslGuestStatus, WslStreamError};

use crate::win_wsl_host::WslGuestStreamRecord;

/// Coverage line of one WSL guest, uniquely keyed by `(vm_id, session_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslGuestCoverage {
    pub vm_id: Option<String>,
    pub session_id: u32,
    pub guest: String,
    pub health: WslGuestHealth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslGuestHealth {
    Streaming,
    /// Streaming, with host/guest drops or a reduced guest sensor.
    Degraded {
        host_dropped: u64,
        guest_dropped: u64,
        reason: String,
    },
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
    /// The guest reported that its own sensors are unavailable.
    GuestSensorUnavailable(String),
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
        last_drop_at: Option<Instant>,
        guest_status: Option<WslGuestStatus>,
    },
    Ended {
        who: Option<GuestIdentity>,
        at: Instant,
        why: StreamEnd,
    },
}

/// What the host knows about each WSL guest it expects or has accepted, keyed by WSL session.
/// A guest is covered only while its heartbeat is fresh and its sensors are healthy.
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
            Self::GuestSensorUnavailable(reason) => {
                if reason.is_empty() {
                    f.write_str("the guest sensor reported unavailable")
                } else {
                    write!(f, "the guest sensor reported unavailable: {reason}")
                }
            }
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

    /// Registers an expected guest before the plug-in receives its token; never clobbers an
    /// existing entry for the same session.
    pub fn expect_guest(&self, session: u32, now: Instant) {
        let mut guests = self.lock();
        if guests.contains_key(&session) {
            return;
        }
        Self::make_room(&mut guests, self.budget.max_guests, session);
        guests.insert(session, GuestPhase::Expected { since: now });
    }

    /// Removes an expected placeholder if writing the token to the plug-in failed.
    pub fn cancel_expected(&self, session: u32) {
        let mut guests = self.lock();
        if matches!(guests.get(&session), Some(GuestPhase::Expected { .. })) {
            guests.remove(&session);
        }
    }

    /// Records `record` unless `session_id` is already streaming. Supersedes only non-streaming
    /// entries from the same VM and distribution.
    pub fn guest_enrolled(&self, record: &WslGuestStreamRecord, now: Instant) -> bool {
        let who = GuestIdentity {
            distro: record.distro_name.clone(),
            vm_id: record.vm_id.clone(),
        };
        let mut guests = self.lock();
        if guests
            .get(&record.session_id)
            .is_some_and(GuestPhase::is_streaming)
        {
            return false;
        }
        guests.retain(|session, phase| {
            *session == record.session_id
                || phase.is_streaming()
                || phase
                    .identity()
                    .is_none_or(|other| other.vm_id != who.vm_id || other.distro != who.distro)
        });
        Self::make_room(&mut guests, self.budget.max_guests, record.session_id);
        guests.insert(record.session_id, GuestPhase::Enrolled { who, since: now });
        true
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
                    last_drop_at: None,
                    guest_status: None,
                };
            }
            GuestPhase::Streaming { last_frame, .. } => *last_frame = now,
            GuestPhase::Expected { .. } | GuestPhase::Ended { .. } => {}
        }
    }

    /// Updates the guest-reported sensor status and refreshes its heartbeat timestamp.
    pub fn status_received(&self, session: u32, status: WslGuestStatus, now: Instant) {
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
                    last_drop_at: None,
                    guest_status: Some(status),
                };
            }
            GuestPhase::Streaming {
                last_frame,
                guest_status,
                ..
            } => {
                *last_frame = now;
                *guest_status = Some(status);
            }
            GuestPhase::Expected { .. } | GuestPhase::Ended { .. } => {}
        }
    }

    /// The host had no room for an event of `session`.
    pub fn event_dropped(&self, session: u32, now: Instant) {
        if let Some(GuestPhase::Streaming {
            dropped,
            last_drop_at,
            ..
        }) = self.lock().get_mut(&session)
        {
            *dropped = dropped.saturating_add(1);
            *last_drop_at = Some(now);
        }
    }

    pub fn guest_ended(&self, session: u32, why: StreamEnd, now: Instant) {
        let mut guests = self.lock();
        let who = guests
            .get(&session)
            .and_then(|phase| phase.identity().cloned());
        guests.insert(session, GuestPhase::Ended { who, at: now, why });
    }

    /// Coverage of every guest the host still tracks; forgets entries past retention and clears
    /// stale host drop counters after a healthy interval without new drops.
    pub fn coverage(&self, now: Instant) -> Vec<WslGuestCoverage> {
        let mut guests = self.lock();
        let retention = self.budget.retention;
        let drop_recovery = self.budget.heartbeat_timeout.saturating_mul(2);
        guests.retain(|_, phase| {
            phase
                .settled_at()
                .is_none_or(|at| now.saturating_duration_since(at) <= retention)
        });
        for phase in guests.values_mut() {
            if let GuestPhase::Streaming {
                dropped,
                last_drop_at,
                ..
            } = phase
                && last_drop_at.is_some_and(|at| now.saturating_duration_since(at) > drop_recovery)
            {
                *dropped = 0;
                *last_drop_at = None;
            }
        }
        guests
            .iter()
            .map(|(session, phase)| self.coverage_of(*session, phase, now))
            .collect()
    }

    fn coverage_of(&self, session: u32, phase: &GuestPhase, now: Instant) -> WslGuestCoverage {
        let (vm_id, guest, health) = match phase {
            GuestPhase::Expected { .. } => (
                None,
                format!("session-{session}"),
                WslGuestHealth::Missing(WslGuestGap::AwaitingEnrolment),
            ),
            GuestPhase::Enrolled { who, .. } => (
                Some(who.vm_id.clone()),
                who.distro.clone(),
                WslGuestHealth::Missing(WslGuestGap::AwaitingHeartbeat),
            ),
            GuestPhase::Streaming {
                who,
                last_frame,
                dropped,
                guest_status,
                ..
            } => {
                let overdue =
                    now.saturating_duration_since(*last_frame) > self.budget.heartbeat_timeout;
                let health = streaming_health(overdue, *dropped, guest_status.as_ref());
                (Some(who.vm_id.clone()), who.distro.clone(), health)
            }
            GuestPhase::Ended { who, why, .. } => (
                who.as_ref().map(|w| w.vm_id.clone()),
                who.as_ref()
                    .map_or_else(|| format!("session-{session}"), |w| w.distro.clone()),
                WslGuestHealth::Missing(WslGuestGap::Ended(*why)),
            ),
        };
        WslGuestCoverage {
            vm_id,
            session_id: session,
            guest,
            health,
        }
    }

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

fn streaming_health(
    overdue: bool,
    host_dropped: u64,
    guest_status: Option<&WslGuestStatus>,
) -> WslGuestHealth {
    if overdue {
        return WslGuestHealth::Missing(WslGuestGap::HeartbeatLost);
    }
    let guest_dropped = guest_status.map_or(0, |s| s.dropped_events);
    match guest_status.map(|s| s.state) {
        Some(GuestHealthState::Unavailable) => {
            let reason = guest_status.map_or_else(String::new, |s| s.reason.clone());
            WslGuestHealth::Missing(WslGuestGap::GuestSensorUnavailable(reason))
        }
        Some(GuestHealthState::Reduced) => {
            let reason = guest_status.map_or_else(String::new, |s| s.reason.clone());
            WslGuestHealth::Degraded {
                host_dropped,
                guest_dropped,
                reason,
            }
        }
        Some(GuestHealthState::Full) | None => {
            if host_dropped > 0 || guest_dropped > 0 {
                WslGuestHealth::Degraded {
                    host_dropped,
                    guest_dropped,
                    reason: format!("host_dropped={host_dropped},guest_dropped={guest_dropped}"),
                }
            } else {
                WslGuestHealth::Streaming
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    const TIMEOUT: Duration = Duration::from_secs(15);

    fn registry(max_guests: usize) -> WslGuestRegistry {
        WslGuestRegistry::new(RegistryBudget {
            heartbeat_timeout: TIMEOUT,
            retention: Duration::from_secs(60),
            max_guests,
        })
    }

    fn record_in(session: u32, vm: &str, distro: &str) -> WslGuestStreamRecord {
        WslGuestStreamRecord {
            session_id: session,
            vm_id: vm.to_string(),
            pid_namespace: 1,
            distro_name: distro.to_string(),
            payload: Zeroizing::new(Vec::new()),
        }
    }

    fn record(session: u32, distro: &str) -> WslGuestStreamRecord {
        record_in(session, &format!("vm-{session}"), distro)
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
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Missing(WslGuestGap::AwaitingEnrolment)
        );
        assert!(registry.guest_enrolled(&record(5, "Ubuntu"), t0));
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Missing(WslGuestGap::AwaitingHeartbeat)
        );
        registry.frame_received(5, t0);
        assert_eq!(only(&registry, t0).health, WslGuestHealth::Streaming);
    }

    #[test]
    fn expect_guest_never_clobbers_enrolled_or_ended_entries_and_cancel_only_removes_expected() {
        let registry = registry(8);
        let t0 = Instant::now();
        registry.expect_guest(5, t0);
        registry.cancel_expected(5);
        assert!(registry.coverage(t0).is_empty());

        registry.expect_guest(5, t0);
        assert!(registry.guest_enrolled(&record(5, "Ubuntu"), t0));
        registry.expect_guest(5, t0 + Duration::from_secs(1));
        registry.cancel_expected(5);
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Missing(WslGuestGap::AwaitingHeartbeat)
        );
        registry.guest_ended(5, StreamEnd::GuestClosed, t0);
        registry.expect_guest(5, t0 + Duration::from_secs(2));
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Missing(WslGuestGap::Ended(StreamEnd::GuestClosed))
        );
    }

    #[test]
    fn cross_vm_enrolment_never_supersedes_another_vm_or_overwrites_streaming_session() {
        let registry = registry(8);
        let t0 = Instant::now();
        assert!(registry.guest_enrolled(&record_in(5, "vm-a", "Ubuntu"), t0));
        registry.guest_ended(5, StreamEnd::Silent, t0);
        assert!(registry.guest_enrolled(&record_in(6, "vm-b", "Ubuntu"), t0));
        assert_eq!(registry.coverage(t0).len(), 2);

        assert!(registry.guest_enrolled(&record_in(7, "vm-a", "Ubuntu"), t0));
        assert_eq!(registry.coverage(t0).len(), 2);

        registry.frame_received(7, t0);
        assert!(!registry.guest_enrolled(&record_in(7, "vm-b", "Evil"), t0));
        let coverage = registry.coverage(t0);
        let active = coverage.iter().find(|c| c.session_id == 7).expect("active");
        assert_eq!(active.vm_id.as_deref(), Some("vm-a"));
        assert_eq!(active.guest, "Ubuntu");
    }

    #[test]
    fn dropped_events_degrade_and_recover_after_healthy_window() {
        let registry = registry(8);
        let t0 = Instant::now();
        assert!(registry.guest_enrolled(&record(5, "Ubuntu"), t0));
        registry.frame_received(5, t0);
        registry.event_dropped(5, t0);
        registry.event_dropped(5, t0);
        assert!(matches!(
            only(&registry, t0).health,
            WslGuestHealth::Degraded {
                host_dropped: 2,
                guest_dropped: 0,
                ..
            }
        ));
        let t1 = t0 + TIMEOUT + Duration::from_secs(1);
        registry.frame_received(5, t1);
        let t2 = t1 + TIMEOUT + Duration::from_secs(1);
        registry.frame_received(5, t2);
        assert_eq!(only(&registry, t2).health, WslGuestHealth::Streaming);
    }

    #[test]
    fn guest_status_downgrades_coverage_when_sensors_degrade_or_fail() {
        let registry = registry(8);
        let t0 = Instant::now();
        assert!(registry.guest_enrolled(&record(5, "Ubuntu"), t0));
        registry.status_received(
            5,
            WslGuestStatus {
                state: GuestHealthState::Unavailable,
                dropped_events: 0,
                reason: "no sensors".into(),
            },
            t0,
        );
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Missing(WslGuestGap::GuestSensorUnavailable("no sensors".into()))
        );
        registry.status_received(
            5,
            WslGuestStatus {
                state: GuestHealthState::Reduced,
                dropped_events: 3,
                reason: "procfs slow".into(),
            },
            t0,
        );
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Degraded {
                host_dropped: 0,
                guest_dropped: 3,
                reason: "procfs slow".into(),
            }
        );
    }

    #[test]
    fn a_silent_connection_becomes_a_gap_without_the_guest_saying_so() {
        let registry = registry(8);
        let t0 = Instant::now();
        assert!(registry.guest_enrolled(&record(5, "Ubuntu"), t0));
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
        assert!(registry.guest_enrolled(&record(5, "Ubuntu"), t0));
        registry.frame_received(5, t0);
        registry.guest_ended(5, StreamEnd::GuestClosed, t0);
        assert_eq!(
            only(&registry, t0).health,
            WslGuestHealth::Missing(WslGuestGap::Ended(StreamEnd::GuestClosed))
        );
        assert!(registry.coverage(t0 + Duration::from_secs(61)).is_empty());
    }

    #[test]
    fn the_registry_is_bounded_and_keeps_live_connections() {
        let registry = registry(2);
        let t0 = Instant::now();
        assert!(registry.guest_enrolled(&record(1, "A"), t0));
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
