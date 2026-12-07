// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Connect quotas (design/23 section 12, R10): one budget per principal and rate class, and one
//! for the whole organisation, over fixed windows of `server.rest.rate_limit_window_secs`. Each
//! organisation keeps its own buckets, so a full limiter drops the least recently seen
//! organisation or principal and never refuses a caller of another organisation. The budgets are
//! exactly the `[server.rpc]` values; nothing is shed below them.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use tokio::sync::Mutex;

use grdr_proto::common::RateClass;
use grdr_schema::limits::LimitsConfig;

use crate::routes::rest::rate_limit::{RateDecision, TrafficClass};

const PRINCIPAL_EXCEEDED: &str = "RATE_LIMIT_EXCEEDED";
const ORGANISATION_EXCEEDED: &str = "ORGANISATION_RATE_LIMIT_EXCEEDED";

#[derive(Clone)]
pub(crate) struct RpcQuota {
    organisations: Arc<Mutex<BTreeMap<String, OrganisationQuota>>>,
}

#[derive(Default)]
struct OrganisationQuota {
    total: Window,
    principals: BTreeMap<(String, TrafficClass), Window>,
    last_seen: i64,
}

#[derive(Default, Clone, Copy)]
struct Window {
    started: i64,
    used: u32,
    last_seen: i64,
}

/// One budget check: how much is left and when the window turns over.
#[derive(Clone, Copy)]
struct Budget {
    limit: u32,
    remaining: u32,
    reset: i64,
}

impl Window {
    fn roll(&mut self, now: i64, window: i64) {
        if now.saturating_sub(self.started) >= window {
            self.started = now;
            self.used = 0;
        }
        self.last_seen = now;
    }

    fn budget(&self, limit: u32, now: i64, window: i64) -> Budget {
        Budget {
            limit,
            remaining: limit.saturating_sub(self.used),
            reset: window
                .saturating_sub(now.saturating_sub(self.started))
                .max(1),
        }
    }
}

impl RpcQuota {
    pub(crate) fn new() -> Self {
        Self {
            organisations: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Takes one call from the principal's budget for `class` and from its organisation's
    /// budget. `None` is a class that is never throttled.
    pub(crate) async fn take(
        &self,
        limits: &LimitsConfig,
        organisation: &str,
        principal: &str,
        class: RateClass,
    ) -> Option<RateDecision> {
        let (class, class_limit) = class_budget(limits, class)?;
        let rpc = &limits.server.rpc;
        let window = i64::try_from(limits.server.rest.rate_limit_window_secs)
            .unwrap_or(i64::MAX)
            .max(1);
        let now = Timestamp::now().as_second();
        let mut organisations = self.organisations.lock().await;
        if !organisations.contains_key(organisation) {
            evict_oldest(&mut organisations, rpc.organisations_tracked, |q| {
                q.last_seen
            });
        }
        let org = organisations.entry(organisation.to_owned()).or_default();
        org.last_seen = now;
        let key = (principal.to_owned(), class);
        if !org.principals.contains_key(&key) {
            evict_oldest(&mut org.principals, rpc.buckets_per_organisation, |w| {
                w.last_seen
            });
        }
        org.total.roll(now, window);
        let mine = org.principals.entry(key).or_default();
        mine.roll(now, window);

        let own = mine.budget(class_limit, now, window);
        let shared = org.total.budget(rpc.organisation_per_window, now, window);
        let (binding, reason) = if own.remaining <= shared.remaining {
            (own, PRINCIPAL_EXCEEDED)
        } else {
            (shared, ORGANISATION_EXCEEDED)
        };
        if binding.remaining == 0 {
            return Some(decision(binding, false, reason));
        }
        mine.used = mine.used.saturating_add(1);
        org.total.used = org.total.used.saturating_add(1);
        Some(decision(
            Budget {
                remaining: binding.remaining.saturating_sub(1),
                ..binding
            },
            true,
            "OK",
        ))
    }
}

/// The quota class and its budget per window. Health checks and ingest have none: a liveness
/// probe is never refused, and ingest of verdicts, findings and audit is never throttled (D-68).
fn class_budget(limits: &LimitsConfig, class: RateClass) -> Option<(TrafficClass, u32)> {
    let rpc = &limits.server.rpc;
    match class {
        RateClass::Health | RateClass::Ingest => None,
        RateClass::Interactive => Some((TrafficClass::Interactive, rpc.interactive_per_window)),
        RateClass::Critical => Some((TrafficClass::Critical, rpc.critical_per_window)),
        RateClass::Bulk => Some((TrafficClass::Bulk, rpc.bulk_per_window)),
        RateClass::Standard | RateClass::Unspecified => {
            Some((TrafficClass::Standard, rpc.standard_per_window))
        }
    }
}

/// Makes room for one more entry by dropping the least recently seen ones.
fn evict_oldest<K: Ord + Clone, V>(
    map: &mut BTreeMap<K, V>,
    cap: usize,
    last_seen: impl Fn(&V) -> i64,
) {
    while map.len() >= cap.max(1) {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| last_seen(v))
            .map(|(k, _)| k.clone())
        else {
            return;
        };
        map.remove(&oldest);
    }
}

fn decision(budget: Budget, allowed: bool, reason: &'static str) -> RateDecision {
    RateDecision {
        allowed,
        limit: budget.limit,
        remaining: budget.remaining,
        reset_seconds: budget.reset,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(edit: impl FnOnce(&mut LimitsConfig)) -> LimitsConfig {
        let mut limits = grdr_schema::limits::load_embedded_limits().unwrap();
        edit(&mut limits);
        limits
    }

    async fn spend(
        quota: &RpcQuota,
        limits: &LimitsConfig,
        org: &str,
        who: &str,
        class: RateClass,
        calls: u32,
    ) -> Vec<RateDecision> {
        let mut out = Vec::new();
        for _ in 0..calls {
            out.push(quota.take(limits, org, who, class).await.unwrap());
        }
        out
    }

    #[tokio::test]
    async fn standard_and_bulk_budgets_are_the_configured_values_without_shedding() {
        let limits = limits(|l| {
            l.server.rpc.standard_per_window = 10;
            l.server.rpc.bulk_per_window = 4;
        });
        for (class, budget) in [(RateClass::Standard, 10), (RateClass::Bulk, 4)] {
            let quota = RpcQuota::new();
            let taken = spend(&quota, &limits, "org-a", "alice", class, budget + 1).await;
            for (i, d) in taken.iter().take(budget as usize).enumerate() {
                assert!(d.allowed, "{class:?} call {i} is inside the budget");
                assert_eq!(d.limit, budget);
                assert_eq!(d.remaining, budget - 1 - i as u32);
            }
            let refused = taken.last().unwrap();
            assert!(!refused.allowed);
            assert_eq!(refused.reason, PRINCIPAL_EXCEEDED);
            assert_eq!(refused.remaining, 0);
        }
    }

    #[tokio::test]
    async fn the_organisation_budget_caps_all_its_principals_together() {
        let limits = limits(|l| l.server.rpc.organisation_per_window = 3);
        let quota = RpcQuota::new();
        for who in ["a", "b", "c"] {
            assert!(spend(&quota, &limits, "org-a", who, RateClass::Standard, 1).await[0].allowed);
        }
        let refused = &spend(&quota, &limits, "org-a", "d", RateClass::Standard, 1).await[0];
        assert!(!refused.allowed);
        assert_eq!(refused.reason, ORGANISATION_EXCEEDED);
        assert_eq!(refused.limit, 3);
        let other = &spend(&quota, &limits, "org-b", "a", RateClass::Standard, 1).await[0];
        assert!(other.allowed, "another organisation keeps its budget");
    }

    #[tokio::test]
    async fn a_full_limiter_never_refuses_another_organisation() {
        let limits = limits(|l| {
            l.server.rpc.organisations_tracked = 2;
            l.server.rpc.buckets_per_organisation = 2;
            l.server.rpc.critical_per_window = 1;
        });
        let quota = RpcQuota::new();
        for who in ["a", "b", "c", "d"] {
            spend(&quota, &limits, "org-noisy", who, RateClass::Critical, 2).await;
        }
        spend(&quota, &limits, "org-second", "x", RateClass::Critical, 2).await;
        let fresh = &spend(&quota, &limits, "org-quiet", "q", RateClass::Critical, 1).await[0];
        assert!(fresh.allowed, "a new organisation is admitted, not refused");
        let organisations = quota.organisations.lock().await;
        assert!(organisations.len() <= 2);
        assert!(organisations.values().all(|o| o.principals.len() <= 2));
    }

    #[tokio::test]
    async fn health_and_ingest_are_never_counted() {
        let limits = limits(|_| {});
        let quota = RpcQuota::new();
        assert!(
            quota
                .take(&limits, "o", "p", RateClass::Health)
                .await
                .is_none()
        );
        assert!(
            quota
                .take(&limits, "o", "p", RateClass::Ingest)
                .await
                .is_none()
        );
    }
}
