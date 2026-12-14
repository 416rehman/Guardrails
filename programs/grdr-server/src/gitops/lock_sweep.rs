// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Settles two-operator GitOps operations left `Applying` past their approval window. Their
//! outcome write failed, so the change may or may not have taken effect; the server records that
//! as `OutcomeUnrecorded` instead of leaving them looking like an apply still in progress.

use jiff::Timestamp;

use crate::connect_error::ApiError;
use crate::store::kv::Expect;
use crate::store::{AppState, SERVER_ACTOR};

use super::lock_ops::audit_operation;
use super::store::{GitopsStore, NS_OPERATIONS};
use super::types::{GitopsOperation, GitopsOperationState};

impl GitopsStore {
    pub(super) fn window_ended(&self, op: &GitopsOperation, now: i64) -> bool {
        let age = now.saturating_sub(op.created_unix);
        u64::try_from(age).is_ok_and(|age| age >= self.limits.server.rest.edit_anyway_ttl_secs)
    }

    /// Settles every operation left `Applying` past its window and returns how many settled.
    /// Budget: one listing of the operations namespace per sweep.
    pub(crate) async fn settle_stuck_operations(
        &self,
        app_state: &AppState,
    ) -> Result<usize, ApiError> {
        let now = Timestamp::now().as_second();
        let _gate = self.op_kv.lock().await;
        let stuck = self.stuck_operations(now)?;
        Ok(self.settle_all_stuck(app_state, stuck).await)
    }

    pub(super) fn stuck_operations(&self, now: i64) -> Result<Vec<GitopsOperation>, ApiError> {
        Ok(self
            .op_kv
            .list::<GitopsOperation>(NS_OPERATIONS, "")?
            .into_iter()
            .map(|(_, stored)| GitopsOperation {
                version: stored.version,
                ..stored.value
            })
            .filter(|op| op.state == GitopsOperationState::Applying && self.window_ended(op, now))
            .collect())
    }

    pub(super) async fn settle_all_stuck(
        &self,
        app_state: &AppState,
        stuck: Vec<GitopsOperation>,
    ) -> usize {
        let mut settled: usize = 0;
        for op in stuck {
            let op_id = op.id.clone();
            match self.settle_stale(app_state, op).await {
                Ok(()) => settled = settled.saturating_add(1),
                Err(err) => tracing::warn!(
                    operation = %op_id,
                    reason = err.reason(),
                    "Failed settling stuck GitOps operation; continuing sweep"
                ),
            }
        }
        settled
    }

    /// The server, not the operator who happened to load the operation, settles it.
    pub(super) async fn settle_stale(
        &self,
        app_state: &AppState,
        mut op: GitopsOperation,
    ) -> Result<(), ApiError> {
        let intent = audit_operation(
            app_state,
            SERVER_ACTOR,
            "policy.gitops.operation.settled_stale",
            "A two-operator GitOps change was left applying and its outcome was never recorded; \
             it may or may not have taken effect",
            &op.id,
        )
        .await?;
        op.state = GitopsOperationState::OutcomeUnrecorded;
        if let Err(err) = self
            .op_kv
            .put(NS_OPERATIONS, &op.id, Expect::Version(op.version), &op)
        {
            app_state.record_operator_abort(&intent).await;
            return Err(err.into());
        }
        Ok(())
    }
}

pub(super) async fn sweep_stuck_operations_tick(store: &GitopsStore, state: &AppState) {
    if !state.holds_store_writer() {
        return;
    }
    if let Err(err) = store.settle_stuck_operations(state).await {
        tracing::warn!(reason = err.reason(), "GitOps operation sweep failed");
    }
}

/// Sweeps once per approval window, so an operation nobody loads again is settled at most two
/// windows after it was requested.
pub(crate) async fn run_stuck_operation_sweep(live: crate::store::LiveAppState) {
    let window = std::time::Duration::from_secs(
        live.limits_config().server.rest.edit_anyway_ttl_secs.max(1),
    );
    let mut interval = tokio::time::interval(window);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let Ok(state) = live.resolve().await else {
            continue;
        };
        let store = GitopsStore::new(&state);
        sweep_stuck_operations_tick(&store, &state).await;
    }
}
