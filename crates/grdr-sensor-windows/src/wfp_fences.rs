// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Session fences the daemon keeps in force across daemon and Base Filtering Engine
//! restarts.
//!
//! Session fences are non-persistent filters under the dynamic Guardrails provider, so they
//! vanish when the Base Filtering Engine (BFE) restarts. The registry remembers each live
//! session's plan; `reconcile` enumerates the filters BFE holds, removes those no live
//! session owns, and re-creates every fence with a filter missing. It runs at daemon start
//! and whenever the BFE watch reports that the engine is running again (08 section 3.4).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
use crate::wfp::WfpSublayerPlan;
use crate::win_wfp::AppliedWfpRules;

/// What the daemon needs from the filtering engine to keep fences in force.
pub trait WfpFenceEngine {
    /// Ids of every filter under the dynamic Guardrails provider.
    fn session_filter_ids(&self) -> Result<BTreeSet<u64>, WindowsSensorError>;
    fn apply(&self, plan: &WfpSublayerPlan) -> Result<AppliedWfpRules, WindowsSensorError>;
    fn remove(&self, filter_ids: &[u64]) -> Result<usize, WindowsSensorError>;
}

/// A state change of the Base Filtering Engine service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BfeTransition {
    /// The engine is running again after a stop; every session fence is gone.
    Restarted,
    Stopped,
}

/// Observed lifecycle state of the Base Filtering Engine watch across notifications and
/// client-lag recoveries.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BfeWatchPhase {
    /// Initial BFE state has not been observed yet.
    Unknown,
    /// Last notification observed BFE running.
    Running,
    /// Last notification observed BFE stopped; awaiting restart.
    Stopped,
    /// Client lag occurred after a running state, so a stop/restart may have happened
    /// before re-arming.
    LagAfterRunning,
}

/// The repair `reconcile` makes for a set of filters BFE reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpReconcilePlan {
    /// Fences with at least one filter missing, to be removed and re-created whole.
    pub reapply: Vec<String>,
    /// Filters no intact fence owns: ended sessions and partial survivors.
    pub remove: Vec<u64>,
}

/// What one reconcile pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpReconcileReport {
    pub reapplied: Vec<String>,
    pub removed_filters: usize,
    /// Fences that could not be re-created. Their sessions must end (08 section 3.4).
    pub failed: Vec<String>,
}

struct Fence {
    plan: WfpSublayerPlan,
    filter_ids: Vec<u64>,
}

/// Live session fences keyed by session id.
pub struct WfpFenceRegistry<E: WfpFenceEngine> {
    engine: E,
    fences: BTreeMap<String, Fence>,
}

/// Compares the filters each fence installed with the filters BFE still holds.
pub fn plan_reconciliation<'a>(
    fences: impl IntoIterator<Item = (&'a str, &'a [u64])>,
    present: &BTreeSet<u64>,
) -> WfpReconcilePlan {
    let mut plan = WfpReconcilePlan::default();
    let mut kept = BTreeSet::new();
    for (key, ids) in fences {
        if !ids.is_empty() && ids.iter().all(|id| present.contains(id)) {
            kept.extend(ids.iter().copied());
        } else {
            plan.reapply.push(key.to_string());
        }
    }
    plan.remove = present.difference(&kept).copied().collect();
    plan
}

/// The transition a BFE notification reports, given the state seen before it.
pub const fn bfe_transition(was_running: Option<bool>, running: bool) -> Option<BfeTransition> {
    match (was_running, running) {
        (Some(false), true) => Some(BfeTransition::Restarted),
        (Some(true), false) => Some(BfeTransition::Stopped),
        _ => None,
    }
}

#[cfg(any(windows, test))]
impl BfeWatchPhase {
    pub(crate) const fn on_client_lag(self) -> Self {
        match self {
            Self::Unknown => Self::Unknown,
            Self::Stopped => Self::Stopped,
            Self::Running | Self::LagAfterRunning => Self::LagAfterRunning,
        }
    }

    pub(crate) const fn advance(self, running: bool) -> (Self, Option<BfeTransition>) {
        let was_running = match (self, running) {
            (Self::Unknown, _) => None,
            (Self::Running, _) => Some(true),
            (Self::Stopped, _) => Some(false),
            (Self::LagAfterRunning, true) => Some(false),
            (Self::LagAfterRunning, false) => Some(true),
        };
        let next = if running {
            Self::Running
        } else {
            Self::Stopped
        };
        (next, bfe_transition(was_running, running))
    }

    #[cfg(test)]
    pub(crate) const fn was_running(self) -> Option<bool> {
        match self {
            Self::Unknown => None,
            Self::Running | Self::LagAfterRunning => Some(true),
            Self::Stopped => Some(false),
        }
    }
}

impl<E: WfpFenceEngine> WfpFenceRegistry<E> {
    pub fn new(engine: E) -> Self {
        Self {
            engine,
            fences: BTreeMap::new(),
        }
    }

    /// Installs a session fence and remembers it under `session_id`.
    pub fn install(
        &mut self,
        session_id: &str,
        plan: WfpSublayerPlan,
    ) -> Result<AppliedWfpRules, WindowsSensorError> {
        if plan.rules.iter().any(|rule| rule.persistent) {
            return Err(WindowsSensorError::Wfp(format!(
                "session fence `{session_id}` must not carry persistent filters"
            )));
        }
        if self.fences.contains_key(session_id) {
            return Err(WindowsSensorError::Wfp(format!(
                "session fence `{session_id}` is already installed"
            )));
        }
        let applied = self.engine.apply(&plan)?;
        if applied.applied {
            self.fences.insert(
                session_id.to_string(),
                Fence {
                    plan,
                    filter_ids: applied.filter_ids.clone(),
                },
            );
        }
        Ok(applied)
    }

    /// Removes a session's fence; returns how many filters went.
    pub fn release(&mut self, session_id: &str) -> Result<usize, WindowsSensorError> {
        match self.fences.remove(session_id) {
            Some(fence) => self.engine.remove(&fence.filter_ids),
            None => Ok(0),
        }
    }

    pub fn session_ids(&self) -> impl Iterator<Item = &str> {
        self.fences.keys().map(String::as_str)
    }

    /// Brings BFE back in line with the registry. A fence that cannot be re-created is
    /// dropped from the registry and named in `failed`.
    pub fn reconcile(&mut self) -> Result<WfpReconcileReport, WindowsSensorError> {
        let present = self.engine.session_filter_ids()?;
        let plan = plan_reconciliation(
            self.fences
                .iter()
                .map(|(key, fence)| (key.as_str(), fence.filter_ids.as_slice())),
            &present,
        );
        let mut report = WfpReconcileReport {
            removed_filters: if plan.remove.is_empty() {
                0
            } else {
                self.engine.remove(&plan.remove)?
            },
            ..WfpReconcileReport::default()
        };
        for key in plan.reapply {
            let Some(fence) = self.fences.get_mut(&key) else {
                continue;
            };
            match self.engine.apply(&fence.plan) {
                Ok(applied) if applied.applied => {
                    fence.filter_ids = applied.filter_ids;
                    report.reapplied.push(key);
                }
                _ => {
                    self.fences.remove(&key);
                    report.failed.push(key);
                }
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wfp::{WfpPrincipalKey, plan_service_wfp_filters, plan_session_wfp_filters};
    use std::cell::RefCell;

    /// An in-memory filtering engine whose filter table a test can wipe like a BFE restart.
    #[derive(Default)]
    struct MemoryEngine {
        filters: RefCell<BTreeSet<u64>>,
        next_id: RefCell<u64>,
        refuse_apply: RefCell<bool>,
    }

    impl MemoryEngine {
        fn restart(&self) {
            self.filters.borrow_mut().clear();
        }
    }

    impl WfpFenceEngine for &MemoryEngine {
        fn session_filter_ids(&self) -> Result<BTreeSet<u64>, WindowsSensorError> {
            Ok(self.filters.borrow().clone())
        }

        fn apply(&self, plan: &WfpSublayerPlan) -> Result<AppliedWfpRules, WindowsSensorError> {
            if *self.refuse_apply.borrow() {
                return Ok(AppliedWfpRules {
                    applied: false,
                    filter_ids: Vec::new(),
                    detail: "denied".into(),
                });
            }
            let mut ids = Vec::new();
            for _ in &plan.rules {
                let mut next = self.next_id.borrow_mut();
                *next = next.saturating_add(1);
                ids.push(*next);
                self.filters.borrow_mut().insert(*next);
            }
            Ok(AppliedWfpRules {
                applied: true,
                filter_ids: ids,
                detail: String::new(),
            })
        }

        fn remove(&self, filter_ids: &[u64]) -> Result<usize, WindowsSensorError> {
            let mut filters = self.filters.borrow_mut();
            Ok(filter_ids.iter().filter(|id| filters.remove(id)).count())
        }
    }

    fn fence(sid: &str) -> WfpSublayerPlan {
        plan_session_wfp_filters(
            WfpPrincipalKey::SandboxSid { sid: sid.into() },
            28_080,
            Some(28_191),
        )
        .unwrap()
    }

    #[test]
    fn a_simulated_bfe_restart_re_creates_every_fence() {
        let engine = MemoryEngine::default();
        let mut registry = WfpFenceRegistry::new(&engine);
        let first = registry
            .install("sess-a", fence("S-1-5-21-1-2-3-1001"))
            .unwrap();
        registry
            .install("sess-b", fence("S-1-5-21-1-2-3-1002"))
            .unwrap();
        assert_eq!(
            registry.reconcile().unwrap(),
            WfpReconcileReport::default(),
            "nothing to repair while BFE holds every filter"
        );

        engine.restart();
        assert_eq!(
            bfe_transition(Some(false), true),
            Some(BfeTransition::Restarted)
        );
        let report = registry.reconcile().unwrap();
        assert_eq!(report.reapplied, vec!["sess-a", "sess-b"]);
        assert!(report.failed.is_empty());
        let present = engine.filters.borrow().clone();
        assert_eq!(present.len(), first.filter_ids.len().saturating_mul(2));
        assert!(first.filter_ids.iter().all(|id| !present.contains(id)));
    }

    #[test]
    fn stale_and_partial_filters_are_removed_and_unrecoverable_fences_reported() {
        let engine = MemoryEngine::default();
        let mut registry = WfpFenceRegistry::new(&engine);
        let applied = registry
            .install("sess-a", fence("S-1-5-21-1-2-3-1001"))
            .unwrap();
        engine.filters.borrow_mut().insert(9_999);
        let lost = applied.filter_ids[0];
        engine.filters.borrow_mut().remove(&lost);

        *engine.refuse_apply.borrow_mut() = true;
        let report = registry.reconcile().unwrap();
        assert_eq!(report.failed, vec!["sess-a"]);
        assert_eq!(report.removed_filters, applied.filter_ids.len());
        assert!(engine.filters.borrow().is_empty());
        assert_eq!(registry.session_ids().count(), 0);
    }

    #[test]
    fn release_removes_the_fence_and_persistent_plans_are_refused() {
        let engine = MemoryEngine::default();
        let mut registry = WfpFenceRegistry::new(&engine);
        let applied = registry
            .install("sess-a", fence("S-1-5-21-1-2-3-1001"))
            .unwrap();
        assert!(
            registry
                .install("sess-a", fence("S-1-5-21-1-2-3-1001"))
                .is_err()
        );
        assert_eq!(
            registry.release("sess-a").unwrap(),
            applied.filter_ids.len()
        );
        assert_eq!(registry.release("sess-a").unwrap(), 0);
        let service = plan_service_wfp_filters(&["S-1-5-80-99".into()]).unwrap();
        assert!(registry.install("svc", service).is_err());
    }

    #[test]
    fn transitions_need_a_known_prior_state() {
        assert_eq!(bfe_transition(None, true), None);
        assert_eq!(bfe_transition(Some(true), true), None);
        assert_eq!(
            bfe_transition(Some(true), false),
            Some(BfeTransition::Stopped)
        );
    }

    #[test]
    fn client_lag_retains_restart_detection_and_triggers_reconciliation() {
        let engine = MemoryEngine::default();
        let mut registry = WfpFenceRegistry::new(&engine);
        let first = registry
            .install("sess-a", fence("S-1-5-21-1-2-3-1001"))
            .unwrap();

        let (phase, initial) = BfeWatchPhase::Unknown.advance(true);
        assert_eq!(initial, None);
        assert_eq!(phase, BfeWatchPhase::Running);

        let (phase, stopped) = phase.advance(false);
        assert_eq!(stopped, Some(BfeTransition::Stopped));
        assert_eq!(phase, BfeWatchPhase::Stopped);

        let lagged_stopped = phase.on_client_lag();
        assert_eq!(lagged_stopped, BfeWatchPhase::Stopped);
        engine.restart();

        let (recovered_phase, restarted) = lagged_stopped.advance(true);
        assert_eq!(restarted, Some(BfeTransition::Restarted));
        assert_eq!(recovered_phase, BfeWatchPhase::Running);

        let report = registry.reconcile().unwrap();
        assert_eq!(report.reapplied, vec!["sess-a"]);
        assert!(report.failed.is_empty());
        assert!(
            first
                .filter_ids
                .iter()
                .all(|id| !engine.filters.borrow().contains(id))
        );

        let lagged_running = recovered_phase.on_client_lag();
        assert_eq!(lagged_running, BfeWatchPhase::LagAfterRunning);
        let (after_missed_bounce, missed_bounce_transition) = lagged_running.advance(true);
        assert_eq!(missed_bounce_transition, Some(BfeTransition::Restarted));
        assert_eq!(after_missed_bounce, BfeWatchPhase::Running);

        let (after_lag_stop, lag_stop_transition) =
            BfeWatchPhase::Running.on_client_lag().advance(false);
        assert_eq!(lag_stop_transition, Some(BfeTransition::Stopped));
        assert_eq!(after_lag_stop, BfeWatchPhase::Stopped);

        let (after_unknown_lag, unknown_lag_transition) =
            BfeWatchPhase::Unknown.on_client_lag().advance(true);
        assert_eq!(unknown_lag_transition, None);
        assert_eq!(after_unknown_lag, BfeWatchPhase::Running);
    }
}
