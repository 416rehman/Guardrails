// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use grdr_schema::limits::{ServerTierLimits, TierLimits};
use tokio::runtime::{Builder, EnterGuard, Handle, Runtime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use super::declaration::Tier;

pub(crate) const CODE_TIER_START: &str = "GRDR-TIER-0003";
pub(crate) const CODE_TIER_SATURATED: &str = "GRDR-TIER-0001";
pub(crate) const CODE_TIER_HANDLER_FAILED: &str = "GRDR-TIER-0002";

const MEMORY_UNIT_BYTES: u64 = 1024;

/// One runtime per tier, each with its own admission budget. A request admitted to a tier runs
/// its whole handler there, so a tier that is saturated queues and refuses its own requests and
/// never takes a worker thread from another tier.
pub(crate) struct TierRuntimes {
    tiers: [TierRuntime; 3],
}

struct TierRuntime {
    runtime: Option<Runtime>,
    handle: Handle,
    admission: Admission,
}

struct Admission {
    slots: Arc<Semaphore>,
    memory: Arc<Semaphore>,
    memory_units: u32,
    wait: Duration,
}

/// What a request holds while its handler runs; both are returned when it drops.
pub(crate) struct Admitted {
    _slot: OwnedSemaphorePermit,
    _memory: OwnedSemaphorePermit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No slot or memory freed within the tier's `admission_wait_ms`.
    Saturated(Tier),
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
            None => Err(Refusal::Saturated(tier)),
        }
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
            runtime: Some(runtime),
            admission: Admission::new(limits)?,
        })
    }
}

impl Drop for TierRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Admission {
    fn new(limits: &TierLimits) -> io::Result<Self> {
        let units = limits.memory_budget_bytes / MEMORY_UNIT_BYTES;
        let memory_units = u32::try_from(units).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "tier memory budget is too large",
            )
        })?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(limits.max_in_flight)),
            memory: Arc::new(Semaphore::new(
                usize::try_from(memory_units).unwrap_or(usize::MAX),
            )),
            memory_units,
            wait: Duration::from_millis(limits.admission_wait_ms),
        })
    }

    async fn admit(&self, tier: Tier, body_bytes: u64) -> Result<Admitted, Refusal> {
        let cost = u32::try_from(body_bytes.div_ceil(MEMORY_UNIT_BYTES).max(1)).unwrap_or(u32::MAX);
        if cost > self.memory_units {
            return Err(Refusal::ExceedsBudget(tier));
        }
        let acquire = async {
            let slot = Arc::clone(&self.slots).acquire_owned().await.ok()?;
            let memory = Arc::clone(&self.memory)
                .acquire_many_owned(cost)
                .await
                .ok()?;
            Some(Admitted {
                _slot: slot,
                _memory: memory,
            })
        };
        match tokio::time::timeout(self.wait, acquire).await {
            Ok(Some(admitted)) => Ok(admitted),
            Ok(None) | Err(_) => Err(Refusal::Saturated(tier)),
        }
    }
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
