// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Live ceiling propagation and periodic background sync across open organisations (`D-11`).

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use grdr_model::CodedError;

use crate::aip::revision::RevisionTable;

use super::super::operator_state::OperatorPlaneState;
use super::super::surfaces_types::OperatorConfigSnapshot;
use super::super::{AppState, CODE_STORE_IO, LiveAppState, StoreData};
use super::{
    CeilingSnapshot, CeilingTransition, HeldCeiling, OperatorCeiling, apply_transition,
    bump_narrowed_revisions, decide_commit_transition, snapshot_digest,
};

struct TargetCeilingSnapshot {
    inner: Arc<tokio::sync::RwLock<StoreData>>,
    revisions: Arc<RevisionTable>,
    before: CeilingSnapshot,
}

pub(crate) struct CommitCeilingSnapshot {
    plane: CeilingSnapshot,
    targets: Vec<TargetCeilingSnapshot>,
}

impl OperatorPlaneState {
    pub(crate) fn ceiling_snapshot(&self) -> CeilingSnapshot {
        let held = self
            .ceiling
            .read()
            .map_or(HeldCeiling::Unread, |guard| *guard);
        CeilingSnapshot {
            held,
            epoch: self.ceiling_epoch.load(Ordering::Acquire),
        }
    }

    pub(crate) async fn commit_ceiling_snapshot(
        &self,
        single_target: Option<&AppState>,
    ) -> CommitCeilingSnapshot {
        let plane = self.ceiling_snapshot();
        let handles: Vec<(Arc<tokio::sync::RwLock<StoreData>>, Arc<RevisionTable>)> =
            match single_target {
                Some(app) => vec![(Arc::clone(&app.inner), Arc::clone(&app.revisions))],
                None => self
                    .ceiling_targets
                    .lock()
                    .map(|mut guard| {
                        guard.retain(|(data, revs)| {
                            data.strong_count() > 0 && revs.strong_count() > 0
                        });
                        guard
                            .iter()
                            .filter_map(|(data, revs)| Some((data.upgrade()?, revs.upgrade()?)))
                            .collect()
                    })
                    .unwrap_or_default(),
            };
        let mut targets = Vec::with_capacity(handles.len());
        for (inner, revisions) in handles {
            let guard = inner.read().await;
            let before = CeilingSnapshot {
                held: guard.held_ceiling,
                epoch: guard.ceiling_epoch,
            };
            targets.push(TargetCeilingSnapshot {
                inner: Arc::clone(&inner),
                revisions,
                before,
            });
        }
        CommitCeilingSnapshot { plane, targets }
    }

    pub(crate) async fn refresh_ceiling_after_commit(
        &self,
        apply_to_plane: bool,
        snapshot: CommitCeilingSnapshot,
        version: u64,
        current: &OperatorConfigSnapshot,
    ) {
        let ceiling = OperatorCeiling::from_snapshot(current);
        let digest = snapshot_digest(current);
        if apply_to_plane {
            self.apply_plane_transition(version, |held, epoch| {
                decide_commit_transition(snapshot.plane, held, epoch, version, ceiling, digest)
            });
        }
        for target in snapshot.targets {
            let changed = {
                let mut guard = target.inner.write().await;
                let transition = decide_commit_transition(
                    target.before,
                    guard.held_ceiling,
                    guard.ceiling_epoch,
                    version,
                    ceiling,
                    digest,
                );
                let mut held = guard.held_ceiling;
                let mut epoch = guard.ceiling_epoch;
                let changed = apply_transition(&mut held, &mut epoch, version, transition);
                guard.held_ceiling = held;
                guard.ceiling_epoch = epoch;
                changed
            };
            if changed {
                bump_narrowed_revisions(&target.revisions);
            }
        }
    }

    fn apply_plane_transition(
        &self,
        version: u64,
        decide: impl FnOnce(HeldCeiling, u64) -> CeilingTransition,
    ) {
        if let Ok(mut guard) = self.ceiling.write() {
            let mut held = *guard;
            let mut epoch = self.ceiling_epoch.load(Ordering::Acquire);
            let transition = decide(held, epoch);
            let changed = apply_transition(&mut held, &mut epoch, version, transition);
            *guard = held;
            self.ceiling_epoch.store(epoch, Ordering::Release);
            if changed {
                bump_narrowed_revisions(&self.revisions);
            }
        }
    }

    fn sync_from_snapshot(
        &self,
        start: CeilingSnapshot,
        cancelled: &AtomicBool,
        version: u64,
        snapshot: &OperatorConfigSnapshot,
    ) {
        if cancelled.load(Ordering::Acquire) {
            return;
        }
        let ceiling = OperatorCeiling::from_snapshot(snapshot);
        let digest = snapshot_digest(snapshot);
        if matches!(
            start.held.apply_read(version, ceiling, digest),
            CeilingTransition::NoChange
        ) {
            return;
        }
        self.apply_plane_transition(version, |held, epoch| {
            if cancelled.load(Ordering::Acquire) || epoch != start.epoch {
                return CeilingTransition::NoChange;
            }
            held.apply_read(version, ceiling, digest)
        });
    }

    fn mark_ceiling_stale(&self) {
        let held = self
            .ceiling
            .read()
            .map_or(HeldCeiling::Unread, |guard| *guard);
        let HeldCeiling::Current { version, .. } = held else {
            return;
        };
        self.apply_plane_transition(version, |h, _| h.stale());
    }
}

/// Keeps every live tenant store and the operator plane on the applied operator ceiling (`D-11`).
pub(crate) async fn run_operator_ceiling_sync(live: LiveAppState) {
    let operator = live.operator_plane().limits.server.operator.clone();
    let live_stale = live.clone();
    keep_ceiling_loop(
        &operator,
        || {
            let live = live_stale.clone();
            async move {
                live.operator_plane().mark_ceiling_stale();
                for app in live.active_apps().await {
                    app.mark_operator_ceiling_stale().await;
                }
            }
        },
        move |cancelled| {
            let live = live.clone();
            async move { sync_live_ceiling(&live, &cancelled).await }
        },
    )
    .await;
}

async fn sync_live_ceiling(live: &LiveAppState, cancelled: &AtomicBool) -> Result<(), CodedError> {
    if cancelled.load(Ordering::Acquire) {
        return Ok(());
    }
    let plane = Arc::clone(live.operator_plane());
    let plane_start = plane.ceiling_snapshot();
    let apps = live.active_apps().await;
    let mut app_starts = Vec::with_capacity(apps.len());
    for app in apps {
        let start = app.ceiling_snapshot().await;
        app_starts.push((app, start));
    }
    let read_plane = Arc::clone(&plane);
    let (version, governance) =
        tokio::task::spawn_blocking(move || read_plane.realm.snapshot_governance(&read_plane.kv))
            .await
            .map_err(|err| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Operator ceiling read did not finish: {err}"),
                    "Retry.",
                )
            })??;
    plane.sync_from_snapshot(plane_start, cancelled, version, &governance.current);
    for (app, start) in app_starts {
        app.apply_ceiling_snapshot(start, cancelled, version, &governance.current)
            .await;
    }
    Ok(())
}

#[cfg(test)]
pub(super) async fn keep_ceiling_current<F, R>(state: &AppState, read: F)
where
    F: Fn(Arc<AtomicBool>) -> R,
    R: Future<Output = Result<(), CodedError>> + Send + 'static,
{
    let operator = state.limits.server.operator.clone();
    keep_ceiling_loop(&operator, || state.mark_operator_ceiling_stale(), read).await;
}

async fn keep_ceiling_loop<S, SFut, F, R>(
    limits: &grdr_schema::limits::ServerOperatorLimits,
    mark_stale: S,
    read: F,
) where
    S: Fn() -> SFut,
    SFut: Future<Output = ()>,
    F: Fn(Arc<AtomicBool>) -> R,
    R: Future<Output = Result<(), CodedError>> + Send + 'static,
{
    let stale_after = std::time::Duration::from_millis(limits.ceiling_stale_after_ms);
    let mut interval = tokio::time::interval(std::time::Duration::from_millis(
        limits.ceiling_refresh_interval_ms,
    ));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_read = tokio::time::Instant::now();
    let mut timed_out: Option<tokio::task::JoinHandle<Result<(), CodedError>>> = None;
    loop {
        interval.tick().await;
        let remaining = stale_after.saturating_sub(last_read.elapsed());
        if remaining.is_zero() {
            mark_stale().await;
        }
        if timed_out.as_ref().is_some_and(|task| !task.is_finished()) {
            tracing::warn!("Operator ceiling refresh skipped: the previous read is still running");
        } else {
            timed_out = None;
            let budget = if remaining.is_zero() {
                stale_after
            } else {
                remaining
            };
            let cancelled = Arc::new(AtomicBool::new(false));
            let mut task = tokio::spawn(read(Arc::clone(&cancelled)));
            match tokio::time::timeout(budget, &mut task).await {
                Ok(Ok(Ok(()))) => last_read = tokio::time::Instant::now(),
                Ok(Ok(Err(err))) => {
                    tracing::warn!(code = %err.code, message = %err.message, "Operator ceiling refresh failed");
                }
                Ok(Err(err)) => tracing::warn!(error = %err, "Operator ceiling refresh stopped"),
                Err(_) => {
                    cancelled.store(true, Ordering::Release);
                    tracing::warn!("Operator ceiling refresh did not finish in time");
                    timed_out = Some(task);
                }
            }
        }
        if last_read.elapsed() >= stale_after {
            mark_stale().await;
        }
    }
}
