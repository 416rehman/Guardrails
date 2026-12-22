// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The event-store writer lease (design 20 section 2). One server process at a time holds
//! it; a background thread renews it, and the holder writes only while its last renewal
//! is recent enough on its own monotonic clock. A process that finds it held stands by and
//! refuses store writes until it takes the lease over.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{FencingToken, JobPort, LeaseAcquireOutcome, LeaseState};

use super::{STORE_CONSUMER_GROUP, ServerBus};

pub(crate) const CODE_STORE_WRITER_STANDBY: &str = "GRDR-STORE-0005";
const REPLICA_NAME_VARS: [&str; 2] = ["HOSTNAME", "COMPUTERNAME"];
const REPLICA_NAME_MAX: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StoreWriter {
    /// May write with `fence` until `valid_until`, one renewal interval before the lease
    /// could lapse for the other processes.
    Holding {
        fence: FencingToken,
        valid_until: Instant,
    },
    Standby,
    /// The process is stopping; the lease is released and never renewed again.
    Released,
}

/// Whether opening a store waits for a lease another process left to expire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseStart {
    /// Waits up to one expiry, so the process that boots the server writes at once.
    AwaitExpiry,
    /// Stands by at once; the renewal thread takes the lease once it is free.
    Standby,
}

/// Who writes the event store and for how long a renewal lets it.
#[derive(Debug, Clone)]
pub(crate) struct LeaseConfig {
    pub(crate) holder: String,
    pub(crate) ttl: Duration,
    pub(crate) renew: Duration,
    pub(crate) start: LeaseStart,
}

pub(super) type LeaseAcquiredCallback = Arc<dyn Fn(&str, FencingToken) + Send + Sync>;

/// Which lease one organisation's store writes under, and the event stream it consumes.
pub(super) struct LeaseScope {
    pub(super) name: String,
    pub(super) stream: String,
    pub(super) on_acquired: Option<LeaseAcquiredCallback>,
}

pub(super) struct WriterLease {
    jobs: Arc<dyn JobPort + Send + Sync>,
    bus: Arc<ServerBus>,
    config: LeaseConfig,
    scope: LeaseScope,
    renew_op: Mutex<()>,
    renewer: Mutex<Option<thread::JoinHandle<()>>>,
    state: Mutex<StoreWriter>,
    stopped: Mutex<bool>,
    wake: Condvar,
}

impl LeaseConfig {
    /// One process per directory lock: the holder name is the same across restarts, so a
    /// restart after a crash takes the lease over at once.
    pub(crate) fn exclusive(limits: &grdr_schema::limits::LimitsConfig) -> Self {
        Self::with_holder(format!("grdr-server/{}", replica_name()), limits)
    }

    /// A replica sharing the lease with others: `grdr-server/<replica>/<process uuid>`
    /// tells an operator which replica holds it, and the uuid keeps two processes apart.
    pub(crate) fn shared(limits: &grdr_schema::limits::LimitsConfig) -> Self {
        Self::with_holder(
            format!("grdr-server/{}/{}", replica_name(), Uuid::new_v4()),
            limits,
        )
    }

    fn with_holder(holder: String, limits: &grdr_schema::limits::LimitsConfig) -> Self {
        let relational = &limits.server.relational;
        Self {
            holder,
            ttl: Duration::from_millis(relational.writer_lease_ttl_ms),
            renew: Duration::from_millis(relational.writer_lease_renew_ms),
            start: LeaseStart::AwaitExpiry,
        }
    }

    pub(crate) fn with_start(self, start: LeaseStart) -> Self {
        Self { start, ..self }
    }
}

impl WriterLease {
    /// Takes the lease, waiting up to one expiry for a lease a crashed process left when
    /// `config.start` asks it to, and starts renewing it. A process that still finds it held
    /// starts as a standby.
    pub(super) fn start(
        jobs: Arc<dyn JobPort + Send + Sync>,
        bus: Arc<ServerBus>,
        config: LeaseConfig,
        scope: LeaseScope,
    ) -> Result<Arc<Self>, CodedError> {
        let lease = Arc::new(Self {
            jobs,
            bus,
            scope,
            renew_op: Mutex::new(()),
            renewer: Mutex::new(None),
            state: Mutex::new(StoreWriter::Standby),
            stopped: Mutex::new(false),
            wake: Condvar::new(),
            config,
        });
        let deadline = Instant::now()
            .checked_add(lease.config.ttl.saturating_add(lease.config.renew))
            .unwrap_or_else(Instant::now);
        lease.renew()?;
        while lease.config.start == LeaseStart::AwaitExpiry
            && !lease.holds()
            && Instant::now() < deadline
        {
            thread::sleep(lease.config.renew);
            lease.renew()?;
        }
        let weak = Arc::downgrade(&lease);
        let handle = thread::Builder::new()
            .name("grdr-store-lease".into())
            .spawn(move || renew_until_stopped(&weak))
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed starting the event-store lease renewal: {e}"),
                    "Restart the server.",
                )
            })?;
        if let Ok(mut slot) = lease.renewer.lock() {
            *slot = Some(handle);
        }
        Ok(lease)
    }

    /// Takes or renews the lease once. Only a failure to reach the lease store returns an
    /// error, and then the current state stands until its own deadline passes.
    pub(super) fn renew(&self) -> Result<(), CodedError> {
        let _op = self.renew_op.lock().map_err(|_| poisoned())?;
        if *self.lock()? == StoreWriter::Released {
            return Ok(());
        }
        let started = Instant::now();
        let ttl_ms = i64::try_from(self.config.ttl.as_millis()).unwrap_or(i64::MAX);
        let outcome = self.jobs.acquire_lease(
            &self.scope.name,
            &self.config.holder,
            Timestamp::now().as_millisecond(),
            ttl_ms,
        )?;
        let mut state = self.lock()?;
        let held = match outcome {
            LeaseAcquireOutcome::Acquired(record) => match record.state {
                LeaseState::Held {
                    fence, expiry_ms, ..
                } => Some((fence, expiry_ms)),
                LeaseState::Vacant | LeaseState::Expired { .. } => None,
            },
            LeaseAcquireOutcome::Contended { .. } => None,
        };
        let Some((fence, expiry_ms)) = held else {
            if *state != StoreWriter::Released {
                *state = StoreWriter::Standby;
            }
            return Ok(());
        };
        if *state == StoreWriter::Released {
            drop(state);
            let _ = self
                .jobs
                .release_lease(&self.scope.name, &self.config.holder, fence);
            return Ok(());
        }
        self.bus.subscribe(
            STORE_CONSUMER_GROUP,
            &self.scope.stream,
            0,
            &self.config.holder,
            fence,
            expiry_ms,
        )?;
        let usable = self.config.ttl.saturating_sub(self.config.renew);
        *state = StoreWriter::Holding {
            fence,
            valid_until: started.checked_add(usable).unwrap_or(started),
        };
        drop(state);
        if let Some(callback) = &self.scope.on_acquired {
            callback(&self.config.holder, fence);
        }
        Ok(())
    }

    /// The fence to write with, or `GRDR-STORE-0005` while another process holds the lease
    /// or this one has not renewed it in time.
    pub(super) fn fence(state: &StoreWriter) -> Result<FencingToken, CodedError> {
        match *state {
            StoreWriter::Holding { fence, valid_until } if Instant::now() < valid_until => {
                Ok(fence)
            }
            StoreWriter::Holding { .. } | StoreWriter::Standby | StoreWriter::Released => {
                Err(standby_error())
            }
        }
    }

    /// Holding the guard keeps event-store appends in offset order and the fence fixed.
    pub(super) fn lock(&self) -> Result<MutexGuard<'_, StoreWriter>, CodedError> {
        self.state.lock().map_err(|_| poisoned())
    }

    pub(super) fn holds(&self) -> bool {
        self.lock().is_ok_and(|state| Self::fence(&state).is_ok())
    }

    /// Stops renewing and frees the lease, so the next process takes it at once.
    pub(super) fn release(&self) {
        self.stop_renewal();
        let Ok(_op) = self.renew_op.lock() else {
            return;
        };
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let StoreWriter::Holding { fence, .. } = *state {
            // A failed release only delays the next writer until the lease lapses.
            let _ = self
                .jobs
                .release_lease(&self.scope.name, &self.config.holder, fence);
        }
        *state = StoreWriter::Released;
    }

    #[cfg(test)]
    pub(super) fn stop_renewing_without_release_for_test(&self) {
        self.stop_renewal();
        let Ok(_op) = self.renew_op.lock() else {
            return;
        };
        if let Ok(mut state) = self.state.lock() {
            *state = StoreWriter::Released;
        }
    }

    fn stop_renewal(&self) {
        if let Ok(mut stopped) = self.stopped.lock() {
            *stopped = true;
        }
        self.wake.notify_all();
        let handle = self.renewer.lock().ok().and_then(|mut slot| slot.take());
        if let Some(handle) = handle
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }

    #[cfg(test)]
    pub(super) fn set_for_test(&self, writer: StoreWriter) {
        if let Ok(mut state) = self.state.lock() {
            *state = writer;
        }
    }

    pub(super) fn holder(&self) -> &str {
        &self.config.holder
    }

    #[cfg(test)]
    pub(super) fn config(&self) -> &LeaseConfig {
        &self.config
    }

    fn wait_for_next_renewal(&self, delay: Duration) -> bool {
        let Ok(stopped) = self.stopped.lock() else {
            return false;
        };
        if delay.is_zero() {
            return !*stopped;
        }
        match self
            .wake
            .wait_timeout_while(stopped, delay, |stopped| !*stopped)
        {
            Ok((stopped, _)) => !*stopped,
            Err(_) => false,
        }
    }
}

fn renew_until_stopped(lease: &Weak<WriterLease>) {
    let mut last_duration = Duration::ZERO;
    loop {
        let Some(current) = lease.upgrade() else {
            return;
        };
        let delay = current.config.renew.saturating_sub(last_duration);
        if !current.wait_for_next_renewal(delay) {
            return;
        }
        let started = Instant::now();
        last_duration = match current.renew() {
            Ok(()) if current.holds() => started.elapsed(),
            Ok(()) => Duration::ZERO,
            Err(err) => {
                tracing::warn!(
                    code = %err.code,
                    message = %err.message,
                    "Event-store lease renewal failed; writes stop if it keeps failing"
                );
                Duration::ZERO
            }
        };
    }
}

fn replica_name() -> String {
    REPLICA_NAME_VARS
        .iter()
        .find_map(|var| std::env::var(var).ok())
        .map(|name| sanitise_replica_name(&name))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "local".into())
}

fn sanitise_replica_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        .take(REPLICA_NAME_MAX)
        .collect()
}

fn standby_error() -> CodedError {
    CodedError::new(
        CODE_STORE_WRITER_STANDBY,
        "Another server process is writing the event store, so this one did not record the request.",
        "Retry the request; it succeeds once this process takes over the event store.",
    )
}

fn poisoned() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The event-store writer state is unavailable.",
        "Restart the server.",
    )
}

#[cfg(test)]
#[path = "persistence_lease_tests.rs"]
mod tests;
