// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Monthly token budget tracking and RAII cleanup handles for in-flight judge evaluations.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_model::CodedError;
use grdr_ports::{JudgeCacheKey, JudgeVerdictCacheRepo, OrgId, SingleCtx};

/// Bounded per-(org, UTC month) token budget ledger.
pub(crate) struct BudgetTracker {
    monthly_limit: u64,
    max_tracked_entries: usize,
    used: Mutex<BTreeMap<(OrgId, i64), u64>>,
}

impl BudgetTracker {
    pub(crate) fn new(monthly_limit: u64, max_tracked_entries: usize) -> Self {
        Self {
            monthly_limit,
            max_tracked_entries,
            used: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn reserve(
        self: &Arc<Self>,
        org_id: &OrgId,
        bucket: i64,
        amount: u64,
    ) -> Option<ReservationHandle> {
        let mut used = self.used.lock().ok()?;
        let key = (org_id.clone(), bucket);
        if !used.contains_key(&key) && used.len() >= self.max_tracked_entries {
            used.retain(|(_, entry_bucket), _| *entry_bucket >= bucket);
            if used.len() >= self.max_tracked_entries {
                return None;
            }
        }
        let current = used.get(&key).copied().unwrap_or(0);
        let next = current.checked_add(amount)?;
        if next > self.monthly_limit {
            return None;
        }
        used.insert(key, next);
        Some(ReservationHandle {
            tracker: Arc::clone(self),
            org_id: org_id.clone(),
            bucket,
            reserved: amount,
            active: true,
        })
    }

    fn settle(&self, org_id: &OrgId, bucket: i64, reserved: u64, actual: u64) {
        if let Ok(mut used) = self.used.lock() {
            let key = (org_id.clone(), bucket);
            let current = used.get(&key).copied().unwrap_or(0);
            let base = current.saturating_sub(reserved);
            used.insert(key, base.saturating_add(actual));
        }
    }
}

/// Refunds reserved tokens on drop unless explicitly settled.
pub(crate) struct ReservationHandle {
    tracker: Arc<BudgetTracker>,
    org_id: OrgId,
    bucket: i64,
    reserved: u64,
    active: bool,
}

impl ReservationHandle {
    pub(crate) fn settle(mut self, actual: u64) {
        self.active = false;
        self.tracker
            .settle(&self.org_id, self.bucket, self.reserved, actual);
    }
}

impl Drop for ReservationHandle {
    fn drop(&mut self) {
        if self.active {
            self.tracker
                .settle(&self.org_id, self.bucket, self.reserved, 0);
        }
    }
}

/// Releases a claimed pending cache entry on drop (cancellation or panic) unless disarmed after
/// `store_verdict` or released explicitly so callers can propagate cleanup errors.
pub(crate) struct PendingClaimHandle {
    cache: Arc<dyn JudgeVerdictCacheRepo>,
    ctx: SingleCtx,
    key: JudgeCacheKey,
    started_at_ms: i64,
    active: bool,
}

impl PendingClaimHandle {
    pub(crate) fn new(
        cache: Arc<dyn JudgeVerdictCacheRepo>,
        ctx: SingleCtx,
        key: JudgeCacheKey,
        started_at_ms: i64,
    ) -> Self {
        Self {
            cache,
            ctx,
            key,
            started_at_ms,
            active: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.active = false;
    }

    pub(crate) fn release(mut self) -> Result<bool, CodedError> {
        self.active = false;
        self.cache
            .release_pending(&self.ctx, &self.key, self.started_at_ms)
    }
}

impl Drop for PendingClaimHandle {
    fn drop(&mut self) {
        if self.active {
            // Best-effort cleanup on cancellation; pending_lease_ms bounds recovery if this fails.
            let _ = self
                .cache
                .release_pending(&self.ctx, &self.key, self.started_at_ms);
        }
    }
}

pub(crate) fn utc_month_bucket(now_ms: i64) -> i64 {
    let secs = now_ms.div_euclid(1_000);
    let z = secs.div_euclid(86_400).saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = doe
        .saturating_sub(doe.div_euclid(1_460))
        .saturating_add(doe.div_euclid(36_524))
        .saturating_sub(doe.div_euclid(146_096))
        .div_euclid(365);
    let year = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.div_euclid(4))
            .saturating_sub(yoe.div_euclid(100)),
    );
    let mp = doy.saturating_mul(5).saturating_add(2).div_euclid(153);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let adj_year = if month <= 2 {
        year.saturating_add(1)
    } else {
        year
    };
    adj_year.saturating_mul(100).saturating_add(month)
}
