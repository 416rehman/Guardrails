// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Byte budget for bodies the MITM holds whole (requests under inspection, decoded bodies,
//! unary responses) and for the in-flight bytes of streamed responses. One process-wide pool is
//! sized by `body_budget_mib` in the `[endpoint.proxy_mitm]` section of `contracts/limits.toml`;
//! each agent session may hold only a capped share of it, so one session (or one stalled stream)
//! cannot starve the rest. Work that scans or decodes a body runs on a small fixed number of
//! blocking slots, so queued work cannot grow without bound.

use std::sync::Arc;
use std::time::Duration;

use grdr_schema::limits::LimitsConfig;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ProxyError;
use crate::router::MAX_UPSTREAM_RESPONSE_BYTES;
use crate::session_pools::SessionPools;

#[derive(Debug, Clone)]
pub struct MitmBudgetConfig {
    pub total_bytes: usize,
    /// Most bytes one agent session may hold at once, across all its connections and streams.
    pub session_cap_bytes: usize,
    pub blocking_slots: usize,
    pub read_deadline: Duration,
    pub read_idle: Duration,
    pub response_delivery_deadline: Duration,
    pub upstream_request_deadline: Duration,
    /// Size of the slices a buffered body is handed to hyper in.
    pub delivery_slice_bytes: usize,
    pub h2_max_concurrent_streams: u32,
    pub h2_stream_window: u32,
    pub h2_connection_window: u32,
    /// Frames a streamed response may queue between the upstream and the agent.
    pub stream_channel_frames: usize,
    pub max_tunnels: usize,
    pub max_tunnels_per_session: usize,
}

#[derive(Debug, Clone)]
pub struct MitmBodyBudget {
    shared: Arc<BudgetShared>,
}

#[derive(Debug)]
struct BudgetShared {
    config: MitmBudgetConfig,
    bytes: Arc<Semaphore>,
    blocking: Arc<Semaphore>,
    sessions: SessionPools,
}

/// One agent session's view of the budget: its own capped pool in front of the shared one.
#[derive(Debug, Clone)]
pub(crate) struct SessionBudget {
    budget: MitmBodyBudget,
    own_bytes: Arc<Semaphore>,
}

/// Bytes held against the budget; released when dropped.
#[derive(Debug, Default)]
pub(crate) struct BodyReservation {
    shared: Option<OwnedSemaphorePermit>,
    own: Option<OwnedSemaphorePermit>,
}

pub(crate) enum BufferError {
    /// The budget is full right now; the same request may fit later.
    Busy,
    /// The request alone is more than a session may ever hold.
    TooLarge,
    TimedOut,
    Rejected(ProxyError),
}

impl MitmBudgetConfig {
    /// A session must be able to hold the largest upstream response and its wire form at once.
    const SESSION_ROOM_FACTOR: usize = 2;

    pub fn from_limits(limits: &LimitsConfig) -> Result<Self, ProxyError> {
        let mitm = &limits.endpoint.proxy_mitm;
        let total_bytes = mib_to_bytes(mitm.body_budget_mib, "body_budget_mib")?;
        let session_cap_bytes = total_bytes
            .checked_mul(usize::from(mitm.session_budget_pct))
            .and_then(|scaled| scaled.checked_div(100))
            .filter(|cap| {
                *cap >= MAX_UPSTREAM_RESPONSE_BYTES.saturating_mul(Self::SESSION_ROOM_FACTOR)
            })
            .ok_or_else(|| {
                ProxyError::Transport(
                    "limits.toml endpoint.proxy_mitm.session_budget_pct of body_budget_mib leaves \
                     a session less room than the largest upstream response twice over"
                        .into(),
                )
            })?;
        let config = Self {
            total_bytes,
            session_cap_bytes,
            blocking_slots: mitm.blocking_slots,
            read_deadline: Duration::from_secs(mitm.body_read_deadline_s),
            read_idle: Duration::from_secs(mitm.body_read_idle_s),
            response_delivery_deadline: Duration::from_secs(mitm.response_delivery_deadline_s),
            upstream_request_deadline: Duration::from_secs(mitm.upstream_request_deadline_s),
            delivery_slice_bytes: kib_to_bytes(mitm.delivery_slice_kib, "delivery_slice_kib")?,
            h2_max_concurrent_streams: mitm.h2_max_concurrent_streams,
            h2_stream_window: window_bytes(mitm.h2_stream_window_kib, "h2_stream_window_kib")?,
            h2_connection_window: window_bytes(
                mitm.h2_connection_window_kib,
                "h2_connection_window_kib",
            )?,
            stream_channel_frames: mitm.stream_channel_frames,
            max_tunnels: mitm.max_tunnels,
            max_tunnels_per_session: mitm.max_tunnels_per_session,
        };
        let all_streams = config.stream_flow_bytes().saturating_mul(
            usize::try_from(config.h2_max_concurrent_streams).unwrap_or(usize::MAX),
        );
        if all_streams > config.session_cap_bytes {
            return Err(ProxyError::Transport(
                "limits.toml endpoint.proxy_mitm: the streams one connection may open need more \
                 than one session may hold"
                    .into(),
            ));
        }
        Ok(config)
    }

    /// Bytes one streamed response can have in flight: its upstream receive window, the slices
    /// queued for the agent and hyper's send buffer.
    #[must_use]
    pub fn stream_flow_bytes(&self) -> usize {
        let queued = self
            .stream_channel_frames
            .saturating_mul(self.delivery_slice_bytes);
        usize::try_from(self.h2_stream_window)
            .unwrap_or(usize::MAX)
            .saturating_add(queued)
            .saturating_add(self.delivery_slice_bytes)
    }
}

fn kib_to_bytes(kib: usize, key: &str) -> Result<usize, ProxyError> {
    kib.checked_mul(1024).ok_or_else(|| {
        ProxyError::Transport(format!(
            "limits.toml endpoint.proxy_mitm.{key} is out of range"
        ))
    })
}

fn mib_to_bytes(mib: usize, key: &str) -> Result<usize, ProxyError> {
    mib.checked_mul(1024 * 1024).ok_or_else(|| {
        ProxyError::Transport(format!(
            "limits.toml endpoint.proxy_mitm.{key} is out of range"
        ))
    })
}

fn window_bytes(kib: u32, key: &str) -> Result<u32, ProxyError> {
    kib.checked_mul(1024).ok_or_else(|| {
        ProxyError::Transport(format!(
            "limits.toml endpoint.proxy_mitm.{key} is out of range"
        ))
    })
}

impl MitmBodyBudget {
    #[must_use]
    pub fn new(config: MitmBudgetConfig) -> Self {
        Self {
            shared: Arc::new(BudgetShared {
                bytes: Arc::new(Semaphore::new(config.total_bytes)),
                blocking: Arc::new(Semaphore::new(config.blocking_slots)),
                sessions: SessionPools::new(config.session_cap_bytes),
                config,
            }),
        }
    }

    #[must_use]
    pub fn available_bytes(&self) -> usize {
        self.shared.bytes.available_permits()
    }

    #[must_use]
    pub fn config(&self) -> &MitmBudgetConfig {
        &self.shared.config
    }

    pub(crate) fn session(&self, session_id: &str) -> SessionBudget {
        SessionBudget {
            budget: self.clone(),
            own_bytes: self.shared.sessions.pool(session_id),
        }
    }

    /// Runs CPU-bound work on the blocking pool, at most `blocking_slots` at a time. The slot
    /// is held until the work ends even if the caller stops waiting.
    pub(crate) async fn run_blocking<T, F>(&self, work: F) -> Result<T, ProxyError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let slot = Arc::clone(&self.shared.blocking)
            .acquire_owned()
            .await
            .map_err(|_| ProxyError::Transport("blocking work gate closed".into()))?;
        tokio::task::spawn_blocking(move || {
            let out = work();
            drop(slot);
            out
        })
        .await
        .map_err(|e| ProxyError::Transport(format!("blocking work failed: {e}")))
    }
}

impl SessionBudget {
    pub(crate) fn config(&self) -> &MitmBudgetConfig {
        self.budget.config()
    }

    pub(crate) async fn run_blocking<T, F>(&self, work: F) -> Result<T, ProxyError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.budget.run_blocking(work).await
    }
}

impl BodyReservation {
    pub(crate) fn grow(&mut self, budget: &SessionBudget, bytes: usize) -> Result<(), BufferError> {
        let config = budget.config();
        let ceiling = config.session_cap_bytes.min(config.total_bytes);
        let held = self
            .own
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits);
        let wanted = u32::try_from(bytes).map_err(|_| BufferError::TooLarge)?;
        if held.saturating_add(bytes) > ceiling {
            return Err(BufferError::TooLarge);
        }
        let own = Arc::clone(&budget.own_bytes)
            .try_acquire_many_owned(wanted)
            .map_err(|_| BufferError::Busy)?;
        let shared = Arc::clone(&budget.budget.shared.bytes)
            .try_acquire_many_owned(wanted)
            .map_err(|_| BufferError::Busy)?;
        merge_into(&mut self.own, own);
        merge_into(&mut self.shared, shared);
        Ok(())
    }

    /// Gives back everything above `keep` bytes.
    pub(crate) fn shrink_to(&mut self, keep: usize) {
        for held in [self.own.as_mut(), self.shared.as_mut()]
            .into_iter()
            .flatten()
        {
            let excess = held.num_permits().saturating_sub(keep);
            drop(held.split(excess));
        }
    }
}

fn merge_into(slot: &mut Option<OwnedSemaphorePermit>, extra: OwnedSemaphorePermit) {
    match slot.as_mut() {
        Some(held) => held.merge(extra),
        None => *slot = Some(extra),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(total: usize, session_cap: usize) -> MitmBodyBudget {
        MitmBodyBudget::new(MitmBudgetConfig {
            total_bytes: total,
            session_cap_bytes: session_cap,
            blocking_slots: 2,
            read_deadline: Duration::from_secs(1),
            read_idle: Duration::from_secs(1),
            response_delivery_deadline: Duration::from_secs(1),
            upstream_request_deadline: Duration::from_secs(1),
            delivery_slice_bytes: 16,
            h2_max_concurrent_streams: 4,
            h2_stream_window: 64,
            h2_connection_window: 256,
            stream_channel_frames: 2,
            max_tunnels: 4,
            max_tunnels_per_session: 2,
        })
    }

    #[test]
    fn reservations_draw_from_one_budget_and_release_on_drop() {
        let pool = budget(100, 100);
        let session = pool.session("a");
        let mut first = BodyReservation::default();
        first.grow(&session, 60).ok().unwrap();
        let mut second = BodyReservation::default();
        assert!(matches!(second.grow(&session, 50), Err(BufferError::Busy)));
        second.grow(&session, 40).ok().unwrap();
        assert_eq!(pool.available_bytes(), 0);
        drop(first);
        assert_eq!(pool.available_bytes(), 60);
        drop(second);
        assert_eq!(pool.available_bytes(), 100);
    }

    #[test]
    fn a_session_cannot_hold_more_than_its_cap_and_others_keep_the_rest() {
        let pool = budget(100, 40);
        let greedy = pool.session("greedy");
        let mut held = BodyReservation::default();
        held.grow(&greedy, 40).ok().unwrap();
        let mut more = BodyReservation::default();
        assert!(matches!(more.grow(&greedy, 1), Err(BufferError::Busy)));
        assert_eq!(pool.available_bytes(), 60);

        let other = pool.session("other");
        let mut theirs = BodyReservation::default();
        theirs.grow(&other, 40).ok().unwrap();
        assert_eq!(pool.available_bytes(), 20);
    }

    #[test]
    fn the_shipped_limits_leave_a_session_room_for_a_response_and_its_wire_form() {
        use grdr_schema::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml};

        let config = MitmBudgetConfig::from_limits(&load_embedded_limits().unwrap()).unwrap();
        assert!(config.session_cap_bytes >= 2 * MAX_UPSTREAM_RESPONSE_BYTES);
        assert!(config.session_cap_bytes <= config.total_bytes);

        let too_small =
            EMBEDDED_LIMITS_TOML.replace("session_budget_pct = 55", "session_budget_pct = 40");
        let refused = MitmBudgetConfig::from_limits(&parse_limits_toml(&too_small).unwrap());
        assert!(refused.is_err());

        let many_streams = EMBEDDED_LIMITS_TOML.replace(
            "h2_max_concurrent_streams = 32",
            "h2_max_concurrent_streams = 200",
        );
        let refused = MitmBudgetConfig::from_limits(&parse_limits_toml(&many_streams).unwrap());
        assert!(
            refused.is_err(),
            "streams that cannot all be charged to one session"
        );
    }

    #[test]
    fn a_request_that_alone_exceeds_the_session_cap_is_too_large_not_busy() {
        let pool = budget(100, 40);
        let session = pool.session("a");
        let mut held = BodyReservation::default();
        assert!(matches!(
            held.grow(&session, 41),
            Err(BufferError::TooLarge)
        ));
        held.grow(&session, 30).ok().unwrap();
        assert!(matches!(
            held.grow(&session, 11),
            Err(BufferError::TooLarge)
        ));
        let mut other = BodyReservation::default();
        assert!(matches!(other.grow(&session, 11), Err(BufferError::Busy)));
        assert_eq!(pool.available_bytes(), 70);
    }

    #[test]
    fn a_refused_grow_leaves_no_bytes_held_in_either_pool() {
        let pool = budget(50, 100);
        let session = pool.session("a");
        let mut held = BodyReservation::default();
        assert!(held.grow(&session, 80).is_err());
        assert_eq!(pool.available_bytes(), 50);
        held.grow(&session, 50).ok().unwrap();
        assert!(held.grow(&session, 1).is_err());
        drop(held);
        let mut again = BodyReservation::default();
        again.grow(&session, 50).ok().unwrap();
    }

    #[test]
    fn connections_of_one_session_share_one_cap_and_it_is_forgotten_when_they_close() {
        let pool = budget(100, 30);
        let first = pool.session("a");
        let second = pool.session("a");
        let mut one = BodyReservation::default();
        one.grow(&first, 30).ok().unwrap();
        let mut two = BodyReservation::default();
        assert!(two.grow(&second, 1).is_err());
        drop((one, two, first, second));
        let fresh = pool.session("a");
        let mut again = BodyReservation::default();
        again.grow(&fresh, 30).ok().unwrap();
        pool.session("b");
        let tracked = pool.shared.sessions.tracked();
        assert!(tracked <= 2);
    }

    #[test]
    fn shrinking_returns_the_excess_to_both_pools() {
        let pool = budget(100, 100);
        let session = pool.session("a");
        let mut held = BodyReservation::default();
        held.grow(&session, 90).ok().unwrap();
        held.shrink_to(25);
        assert_eq!(pool.available_bytes(), 75);
        held.shrink_to(1000);
        assert_eq!(pool.available_bytes(), 75);
        let mut more = BodyReservation::default();
        more.grow(&session, 75).ok().unwrap();
    }

    #[tokio::test]
    async fn blocking_work_never_runs_on_more_slots_than_configured() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let pool = budget(10, 10);
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let pool = pool.clone();
            let running = Arc::clone(&running);
            let peak = Arc::clone(&peak);
            tasks.push(tokio::spawn(async move {
                pool.run_blocking(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    running.fetch_sub(1, Ordering::SeqCst);
                })
                .await
                .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= 2);
    }
}
