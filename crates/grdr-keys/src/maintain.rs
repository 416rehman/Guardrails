// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Background KEK cache maintenance: refreshes keys past their jittered soft lifetime off the
//! request path, wipes keys past their hard lifetime even for idle organisations, and holds
//! the cache to `kek_cache_max_entries` by dropping the least recently used keys.

use std::sync::{Arc, Weak, mpsc};
use std::thread;
use std::time::Duration;

use grdr_ports::{KeyError, OrgId};

use crate::keyring::{Inner, KeyRing};
use crate::slot::OrgSlot;

/// What one maintenance pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaintenanceReport {
    pub refreshed: usize,
    pub refresh_failed_or_skipped: usize,
    pub expired: usize,
    pub evicted_over_capacity: usize,
}

/// Runs maintenance passes every `kek_maintenance_interval_s` until dropped.
pub struct Maintenance {
    stop: Option<mpsc::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl KeyRing {
    /// One maintenance pass; `start_maintenance` runs these on a timer.
    pub fn maintain(&self) -> Result<MaintenanceReport, KeyError> {
        self.inner.maintain()
    }

    pub fn start_maintenance(&self) -> Result<Maintenance, KeyError> {
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let interval = Duration::from_secs(self.inner.limits.kek_maintenance_interval_s);
        let (stop, stopped) = mpsc::channel::<()>();
        let worker = thread::Builder::new()
            .name("grdr-keys-maintain".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(interval) {
                    let Some(inner) = weak.upgrade() else {
                        return;
                    };
                    let _ = inner.maintain();
                }
            })
            .map_err(|e| {
                KeyError::unavailable(
                    format!("Cannot start KEK cache maintenance: {e}"),
                    "Check the server's thread limits.",
                )
            })?;
        Ok(Maintenance {
            stop: Some(stop),
            worker: Some(worker),
        })
    }
}

impl Inner {
    pub(crate) fn maintain(&self) -> Result<MaintenanceReport, KeyError> {
        let now = self.clock.now_timestamp();
        let slots = self.all_slots()?;
        let mut report = MaintenanceReport::default();
        let mut due: Vec<(Arc<OrgSlot>, _)> = Vec::new();
        for (_, slot) in &slots {
            report.expired = report.expired.saturating_add(slot.sweep(now)?);
            for record in slot.due(now)? {
                due.push((Arc::clone(slot), record));
            }
        }
        let width = usize::try_from(self.limits.kek_refresh_concurrency)
            .unwrap_or(1)
            .max(1);
        for batch in due.chunks(width) {
            let outcomes: Vec<bool> = thread::scope(|scope| {
                let handles: Vec<_> = batch
                    .iter()
                    .map(|(slot, record)| {
                        scope.spawn(move || self.refresh(slot, record).unwrap_or(false))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or(false))
                    .collect()
            });
            for ok in outcomes {
                if ok {
                    report.refreshed = report.refreshed.saturating_add(1);
                } else {
                    report.refresh_failed_or_skipped =
                        report.refresh_failed_or_skipped.saturating_add(1);
                }
            }
        }
        report.evicted_over_capacity = self.hold_to_capacity(&slots)?;
        Ok(report)
    }

    fn hold_to_capacity(&self, slots: &[(OrgId, Arc<OrgSlot>)]) -> Result<usize, KeyError> {
        let cap = usize::try_from(self.limits.kek_cache_max_entries).unwrap_or(usize::MAX);
        let mut all = Vec::new();
        for (index, (_, slot)) in slots.iter().enumerate() {
            for (last_used, version) in slot.usage()? {
                all.push((last_used, index, version));
            }
        }
        let excess = all.len().saturating_sub(cap);
        if excess == 0 {
            return Ok(0);
        }
        all.sort_unstable();
        for (_, index, version) in all.into_iter().take(excess) {
            if let Some((_, slot)) = slots.get(index) {
                slot.remove(version)?;
            }
        }
        Ok(excess)
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
