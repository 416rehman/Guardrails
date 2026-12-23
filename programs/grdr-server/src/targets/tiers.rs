// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use grdr_schema::limits::{ServerTierLimits, TierLimits};
use tokio::runtime::{Builder, EnterGuard, Handle, Runtime};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::declaration::Tier;

pub(crate) const CODE_TIER_START: &str = "GRDR-TIER-0003";
pub(crate) const CODE_TIER_SATURATED: &str = "GRDR-TIER-0001";
pub(crate) const CODE_TIER_HANDLER_FAILED: &str = "GRDR-TIER-0002";

/// One runtime per tier, each with its own atomic admission budget. A request admitted to a tier
/// runs its whole handler there, so a tier that is saturated queues and refuses its own requests
/// and never takes a worker thread from another tier.
pub(crate) struct TierRuntimes {
    tiers: [TierRuntime; 3],
}

struct TierRuntime {
    runtime: Mutex<Option<Runtime>>,
    handle: Handle,
    admission: Admission,
}

struct BudgetState {
    slots_used: usize,
    memory_used: u64,
}

struct Budget {
    max_in_flight: usize,
    memory_budget_bytes: u64,
    state: Mutex<BudgetState>,
    notify: Notify,
}

struct Admission {
    budget: Arc<Budget>,
    wait: Duration,
}

/// What a request holds while its handler and request body run; both are returned when it drops.
pub(crate) struct Admitted {
    budget: Arc<Budget>,
    tier: Tier,
    reserved: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No slot or memory freed within the tier's `admission_wait_ms`.
    Saturated { tier: Tier, retry_after_secs: u64 },
    /// The request alone is larger than the tier's memory budget.
    ExceedsBudget(Tier),
}

/// A task running on a tier's runtime that stops when the request waiting on it goes away.
pub(crate) struct TierTask<T> {
    join: JoinHandle<T>,
}

impl TierRuntimes {
    pub(crate) fn start(limits: &ServerTierLimits) -> io::Result<Self> {
        Ok(Self {
            tiers: [
                TierRuntime::start(Tier::Zero, &limits.tier0)?,
                TierRuntime::start(Tier::One, &limits.tier1)?,
                TierRuntime::start(Tier::Two, &limits.tier2)?,
            ],
        })
    }

    fn tier(&self, tier: Tier) -> Option<&TierRuntime> {
        self.tiers.get(tier.index())
    }

    /// Makes `tokio::spawn` on this thread start tasks on the tier's runtime.
    pub(crate) fn enter(&self, tier: Tier) -> Option<EnterGuard<'_>> {
        self.tier(tier).map(|runtime| runtime.handle.enter())
    }

    pub(crate) async fn admit(&self, tier: Tier, body_bytes: u64) -> Result<Admitted, Refusal> {
        match self.tier(tier) {
            Some(runtime) => runtime.admission.admit(tier, body_bytes).await,
            None => Err(Refusal::Saturated {
                tier,
                retry_after_secs: 1,
            }),
        }
    }

    pub(crate) fn retry_after_secs(&self, tier: Tier) -> u64 {
        self.tier(tier)
            .map_or(1, |runtime| retry_after_from_wait(runtime.admission.wait))
    }

    pub(crate) fn spawn<F>(&self, tier: Tier, work: F) -> Option<TierTask<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tier(tier).map(|runtime| TierTask {
            join: runtime.handle.spawn(work),
        })
    }

    /// Drains tier-owned runtimes up to `drain` on blocking threads so stopping does not abort
    /// in-flight tasks immediately.
    pub(crate) async fn shutdown_async(&self, drain: Duration) {
        let mut runtimes = Vec::with_capacity(self.tiers.len());
        for tier in &self.tiers {
            if let Some(runtime) = tier
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                runtimes.push(runtime);
            }
        }
        if runtimes.is_empty() {
            return;
        }
        let deadline = std::time::Instant::now().checked_add(drain);
        let tasks: Vec<_> = runtimes
            .into_iter()
            .map(|runtime| {
                tokio::task::spawn_blocking(move || {
                    let remaining = deadline
                        .map(|end| end.saturating_duration_since(std::time::Instant::now()))
                        .unwrap_or(drain);
                    runtime.shutdown_timeout(remaining);
                })
            })
            .collect();
        let _ = futures_util::future::join_all(tasks).await;
    }
}

impl TierRuntime {
    fn start(tier: Tier, limits: &TierLimits) -> io::Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(limits.worker_threads)
            .max_blocking_threads(limits.max_blocking_threads)
            .thread_name(format!("grdr-tier{}", tier.index()))
            .enable_all()
            .build()?;
        Ok(Self {
            handle: runtime.handle().clone(),
            runtime: Mutex::new(Some(runtime)),
            admission: Admission::new(limits),
        })
    }
}

impl Drop for TierRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            runtime.shutdown_background();
        }
    }
}

impl Admission {
    fn new(limits: &TierLimits) -> Self {
        Self {
            budget: Arc::new(Budget {
                max_in_flight: limits.max_in_flight,
                memory_budget_bytes: limits.memory_budget_bytes,
                state: Mutex::new(BudgetState {
                    slots_used: 0,
                    memory_used: 0,
                }),
                notify: Notify::new(),
            }),
            wait: Duration::from_millis(limits.admission_wait_ms),
        }
    }

    async fn admit(&self, tier: Tier, body_bytes: u64) -> Result<Admitted, Refusal> {
        if body_bytes > self.budget.memory_budget_bytes {
            return Err(Refusal::ExceedsBudget(tier));
        }
        let retry_after_secs = retry_after_from_wait(self.wait);
        let deadline = tokio::time::Instant::now() + self.wait;
        loop {
            // Pin and enable the waiter before checking state so a release between check and await is not missed.
            let notified = self.budget.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.try_reserve(body_bytes) {
                return Ok(Admitted {
                    budget: Arc::clone(&self.budget),
                    tier,
                    reserved: AtomicU64::new(body_bytes),
                });
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(Refusal::Saturated {
                    tier,
                    retry_after_secs,
                });
            }
        }
    }

    fn try_reserve(&self, body_bytes: u64) -> bool {
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(next_memory) = state.memory_used.checked_add(body_bytes) else {
            return false;
        };
        if state.slots_used >= self.budget.max_in_flight
            || next_memory > self.budget.memory_budget_bytes
        {
            return false;
        }
        state.slots_used = state.slots_used.saturating_add(1);
        state.memory_used = next_memory;
        true
    }
}

impl Admitted {
    /// Atomically charges additional streamed request-body bytes against the tier's budget.
    pub(crate) fn reserve_additional(&self, extra_bytes: u64) -> Result<(), Refusal> {
        if extra_bytes == 0 {
            return Ok(());
        }
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(next_memory) = state.memory_used.checked_add(extra_bytes) else {
            return Err(Refusal::ExceedsBudget(self.tier));
        };
        if next_memory > self.budget.memory_budget_bytes {
            return Err(Refusal::ExceedsBudget(self.tier));
        }
        state.memory_used = next_memory;
        self.reserved.fetch_add(extra_bytes, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let reserved = self.reserved.load(Ordering::Relaxed);
        {
            let mut state = self
                .budget
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.slots_used = state.slots_used.saturating_sub(1);
            state.memory_used = state.memory_used.saturating_sub(reserved);
        }
        self.budget.notify.notify_waiters();
    }
}

fn retry_after_from_wait(wait: Duration) -> u64 {
    u64::try_from(wait.as_millis())
        .unwrap_or(u64::MAX)
        .div_ceil(1_000)
        .max(1)
}

impl<T> TierTask<T> {
    pub(crate) async fn finish(mut self) -> Result<T, tokio::task::JoinError> {
        (&mut self.join).await
    }
}

impl<T> Drop for TierTask<T> {
    fn drop(&mut self) {
        self.join.abort();
    }
}
