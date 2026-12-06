// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Settles two-operator GitOps operations left `Applying` past their approval window. Their
//! outcome write failed, so the change may or may not have taken effect; the server records that
//! as `OutcomeUnrecorded` instead of leaving them looking like an apply still in progress.

use jiff::Timestamp;

use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::Expect;

use super::lock_ops::audit_operation;
use super::store::{GitopsStore, NS_OPERATIONS};
use super::types::{GitopsOperation, GitopsOperationState};

const SERVER_ACTOR: &str = "server";

impl GitopsStore {
    pub(super) fn window_ended(&self, op: &GitopsOperation, now: i64) -> bool {
        let age = now.saturating_sub(op.created_unix);
        u64::try_from(age).is_ok_and(|age| age >= self.limits.server.rest.edit_anyway_ttl_secs)
    }

    /// Settles every operation left `Applying` past its window and returns how many. Budget: one
    /// listing of the operations namespace per sweep.
    pub(crate) async fn settle_stuck_operations(
        &self,
        app_state: &AppState,
    ) -> Result<usize, ApiError> {
        let now = Timestamp::now().as_second();
        let _gate = self.op_kv.lock().await;
        let stuck: Vec<GitopsOperation> = self
            .op_kv
            .list::<GitopsOperation>(NS_OPERATIONS, "")?
            .into_iter()
            .map(|(_, stored)| GitopsOperation {
                version: stored.version,
                ..stored.value
            })
            .filter(|op| op.state == GitopsOperationState::Applying && self.window_ended(op, now))
            .collect();
        let count = stuck.len();
        for op in stuck {
            self.settle_stale(app_state, op).await?;
        }
        Ok(count)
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

/// Sweeps once per approval window, so an operation nobody loads again is settled at most two
/// windows after it was requested.
pub(crate) async fn run_stuck_operation_sweep(state: AppState) {
    let store = GitopsStore::new(&state);
    let window =
        std::time::Duration::from_secs(state.limits.server.rest.edit_anyway_ttl_secs.max(1));
    let mut interval = tokio::time::interval(window);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if let Err(err) = store.settle_stuck_operations(&state).await {
            tracing::warn!(reason = err.reason(), "GitOps operation sweep failed");
        }
    }
}
