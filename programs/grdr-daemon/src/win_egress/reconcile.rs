// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Retry loop and stale-state cleanup for child WFP permit reconciliation after BFE restarts.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use grdr_sensor_windows::{WfpFenceEngine, WfpFenceRegistry, WfpSublayerPlan};
use grdr_wire::windows_identity::WindowsChildRole;

use super::{VerifiedChildTarget, role_from_key, role_key, should_release_for_generation};

const RECONCILE_BASE_BACKOFF_MS: u64 = 250;
const BACKOFF_SLICE_MS: u64 = 50;

pub(super) type PendingPermits = BTreeMap<WindowsChildRole, (u64, WfpSublayerPlan)>;

pub(super) struct PermitTables<'a, E: WfpFenceEngine> {
    pub(super) registry: &'a mut WfpFenceRegistry<E>,
    pub(super) generations: &'a mut BTreeMap<WindowsChildRole, u64>,
    pub(super) verified: &'a mut BTreeMap<WindowsChildRole, VerifiedChildTarget>,
}

pub(super) fn sleep_interruptible(total: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now().checked_add(total);
    loop {
        if stop.load(Ordering::SeqCst) {
            return true;
        }
        let Some(end) = deadline else {
            return false;
        };
        let Some(remaining) = end.checked_duration_since(Instant::now()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(BACKOFF_SLICE_MS)));
    }
}

pub(super) fn reconcile_step<E: WfpFenceEngine>(
    tables: &mut PermitTables<'_, E>,
    needs_reset: &mut bool,
    pending: &mut PendingPermits,
    mut reset_session: impl FnMut() -> Result<(), String>,
    mut verify_target: impl FnMut(&VerifiedChildTarget) -> bool,
) -> Result<(), String> {
    if *needs_reset {
        reset_session()?;
        *needs_reset = false;
    }
    let roles: Vec<WindowsChildRole> = tables.verified.keys().copied().collect();
    for role in roles {
        let Some(target) = tables.verified.get(&role) else {
            continue;
        };
        if !verify_target(target) {
            tracing::warn!(
                role = %role_key(role),
                "refusing to reapply child WFP permit after binary verification failed"
            );
            tables.verified.remove(&role);
            tables.generations.remove(&role);
            pending.remove(&role);
            let _ = tables.registry.release(role_key(role));
        }
    }
    let retry_roles: Vec<WindowsChildRole> = pending.keys().copied().collect();
    for role in retry_roles {
        let Some((snap_gen, plan)) = pending.get(&role).cloned() else {
            continue;
        };
        if !should_release_for_generation(tables.generations.get(&role).copied(), snap_gen) {
            pending.remove(&role);
            continue;
        }
        if matches!(tables.registry.install(role_key(role), plan), Ok(a) if a.applied) {
            pending.remove(&role);
        }
    }
    let snap: PendingPermits = tables
        .verified
        .iter()
        .filter_map(|(&r, t)| {
            tables
                .generations
                .get(&r)
                .copied()
                .map(|g| (r, (g, t.plan.clone())))
        })
        .collect();
    let report = match tables.registry.reconcile() {
        Ok(report) => report,
        Err(err) => {
            *needs_reset = true;
            return Err(format!("WFP reconcile: {err}"));
        }
    };
    for key in report.failed {
        if let Some(role) = role_from_key(&key)
            && let Some((snap_gen, plan)) = snap.get(&role).cloned()
            && should_release_for_generation(tables.generations.get(&role).copied(), snap_gen)
        {
            pending.insert(role, (snap_gen, plan));
        }
    }
    if pending.is_empty() {
        tracing::info!(
            reapplied = ?report.reapplied,
            removed = report.removed_filters,
            "reconciled child WFP egress permits after BFE restart"
        );
    }
    Ok(())
}

pub(super) fn clear_unrecovered_permits<E: WfpFenceEngine>(
    tables: &mut PermitTables<'_, E>,
    pending: &PendingPermits,
) {
    for (&role, (snap_gen, _)) in pending {
        if should_release_for_generation(tables.generations.get(&role).copied(), *snap_gen) {
            tracing::warn!(
                role = %role_key(role),
                "clearing unrecovered child WFP permit state after exhausting reconcile retries"
            );
            tables.verified.remove(&role);
            tables.generations.remove(&role);
            let _ = tables.registry.release(role_key(role));
        }
    }
}

pub(super) fn run_reconcile_retries(
    max_attempts: u32,
    stop: &AtomicBool,
    mut step: impl FnMut(&mut bool, &mut PendingPermits) -> Option<Result<(), String>>,
    mut sleep: impl FnMut(Duration, &AtomicBool) -> bool,
) -> Option<PendingPermits> {
    let mut needs_reset = true;
    let mut pending = PendingPermits::new();
    for attempt in 0..max_attempts {
        if stop.load(Ordering::SeqCst) {
            return None;
        }
        let outcome = step(&mut needs_reset, &mut pending)?;
        if outcome.is_ok() && pending.is_empty() {
            return None;
        }
        if attempt.saturating_add(1) < max_attempts {
            let delay_ms = RECONCILE_BASE_BACKOFF_MS.saturating_mul(1u64 << attempt.min(4));
            if let Err(ref err) = outcome {
                tracing::warn!(
                    error = %err,
                    attempt = attempt.saturating_add(1),
                    delay_ms,
                    "child WFP reconcile failed; retrying"
                );
            } else {
                tracing::warn!(
                    pending = pending.len(),
                    attempt = attempt.saturating_add(1),
                    delay_ms,
                    "child WFP permits failed apply during reconcile; retrying"
                );
            }
            if sleep(Duration::from_millis(delay_ms), stop) {
                return None;
            }
        }
    }
    (!pending.is_empty()).then_some(pending)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use grdr_sensor_windows::{
        AppliedWfpRules, WindowsSensorError, plan_daemon_child_egress_permit,
    };

    use super::*;

    struct FlakyPermitEngine {
        filters: RefCell<BTreeSet<u64>>,
        fail_applies: Cell<u32>,
        next_id: Cell<u64>,
    }

    impl FlakyPermitEngine {
        fn new() -> Self {
            Self {
                filters: RefCell::new(BTreeSet::new()),
                fail_applies: Cell::new(0),
                next_id: Cell::new(0),
            }
        }
    }

    impl WfpFenceEngine for &FlakyPermitEngine {
        fn session_filter_ids(&self) -> Result<BTreeSet<u64>, WindowsSensorError> {
            Ok(self.filters.borrow().clone())
        }

        fn apply(&self, plan: &WfpSublayerPlan) -> Result<AppliedWfpRules, WindowsSensorError> {
            let rem = self.fail_applies.get();
            if rem > 0 {
                self.fail_applies.set(rem.saturating_sub(1));
                return Ok(AppliedWfpRules {
                    applied: false,
                    filter_ids: Vec::new(),
                    detail: "transient BFE failure".into(),
                });
            }
            let mut ids = Vec::with_capacity(plan.rules.len());
            for _ in &plan.rules {
                let id = self.next_id.get().saturating_add(1);
                self.next_id.set(id);
                self.filters.borrow_mut().insert(id);
                ids.push(id);
            }
            Ok(AppliedWfpRules {
                applied: true,
                filter_ids: ids,
                detail: String::new(),
            })
        }

        fn remove(&self, filter_ids: &[u64]) -> Result<usize, WindowsSensorError> {
            let mut set = self.filters.borrow_mut();
            Ok(filter_ids.iter().filter(|id| set.remove(id)).count())
        }
    }

    fn uplink_plan() -> WfpSublayerPlan {
        plan_daemon_child_egress_permit(
            "S-1-5-80-123456-789",
            WindowsChildRole::Uplink,
            Path::new(r"C:\Program Files\Guardrails ADR\grdr-uplink.exe"),
        )
        .expect("permit plan")
    }

    fn uplink_target(plan: &WfpSublayerPlan) -> VerifiedChildTarget {
        VerifiedChildTarget {
            bin_path: PathBuf::from(r"C:\Program Files\Guardrails ADR\grdr-uplink.exe"),
            protected_profile: true,
            sha256: [7u8; 32],
            plan: plan.clone(),
        }
    }

    #[test]
    fn reconcile_retries_transient_apply_failure_and_clears_permanent_failure() {
        let plan = uplink_plan();
        let stop = AtomicBool::new(false);

        let transient = FlakyPermitEngine::new();
        let mut reg = WfpFenceRegistry::new(&transient);
        reg.install(role_key(WindowsChildRole::Uplink), plan.clone())
            .expect("initial install");
        let mut gens = BTreeMap::from([(WindowsChildRole::Uplink, 1u64)]);
        let mut verified = BTreeMap::from([(WindowsChildRole::Uplink, uplink_target(&plan))]);
        transient.filters.borrow_mut().clear();
        transient.fail_applies.set(1);

        let unrecovered = run_reconcile_retries(
            3,
            &stop,
            |needs_reset, pending| {
                let mut tables = PermitTables {
                    registry: &mut reg,
                    generations: &mut gens,
                    verified: &mut verified,
                };
                Some(reconcile_step(
                    &mut tables,
                    needs_reset,
                    pending,
                    || Ok(()),
                    |_| true,
                ))
            },
            |_, _| false,
        );
        assert!(
            unrecovered.is_none(),
            "transient failure should recover on attempt 2"
        );
        assert_eq!(transient.filters.borrow().len(), plan.rules.len());
        assert_eq!(gens.get(&WindowsChildRole::Uplink), Some(&1));
        assert!(verified.contains_key(&WindowsChildRole::Uplink));

        let permanent = FlakyPermitEngine::new();
        let mut reg2 = WfpFenceRegistry::new(&permanent);
        reg2.install(role_key(WindowsChildRole::Uplink), plan.clone())
            .expect("initial install");
        let mut gens2 = BTreeMap::from([(WindowsChildRole::Uplink, 2u64)]);
        let mut verified2 = BTreeMap::from([(WindowsChildRole::Uplink, uplink_target(&plan))]);
        permanent.filters.borrow_mut().clear();
        permanent.fail_applies.set(10);

        let unrecovered2 = run_reconcile_retries(
            3,
            &stop,
            |needs_reset, pending| {
                let mut tables = PermitTables {
                    registry: &mut reg2,
                    generations: &mut gens2,
                    verified: &mut verified2,
                };
                Some(reconcile_step(
                    &mut tables,
                    needs_reset,
                    pending,
                    || Ok(()),
                    |_| true,
                ))
            },
            |_, _| false,
        );
        let pending2 = unrecovered2.expect("permanent failure must return unrecovered permits");
        let mut tables2 = PermitTables {
            registry: &mut reg2,
            generations: &mut gens2,
            verified: &mut verified2,
        };
        clear_unrecovered_permits(&mut tables2, &pending2);
        assert!(!gens2.contains_key(&WindowsChildRole::Uplink));
        assert!(!verified2.contains_key(&WindowsChildRole::Uplink));
        assert!(permanent.filters.borrow().is_empty());
    }
}
