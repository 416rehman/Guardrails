// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::error::{CODE_CONFLICT, CODE_POLICY_DENIED};
use grdr_model::eval::FourBucketSummary;
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobState, OrgId, SingleCtx};
use grdr_proto::common::ErrorClass;
use jiff::Timestamp;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};

use crate::store::operations::{OperationJournal, journal_org};

use super::binding::invalid_arg;
use super::store::GitopsStore;
use super::types::GitopsBinding;

impl GitopsStore {
    pub async fn get_operation(
        &self,
        auth: &AuthContext,
        job_id: &str,
    ) -> Result<Option<Value>, ApiError> {
        Ok(OperationJournal::new(&self.kv, &self.limits)
            .get(&auth.tenant_id, job_id)?
            .map(|job| serde_json::to_value(job).unwrap_or_else(|_| json!({}))))
    }

    pub async fn cancel_operation(
        &self,
        auth: &AuthContext,
        job_id: &str,
    ) -> Result<Value, ApiError> {
        let job = OperationJournal::new(&self.kv, &self.limits)
            .cancel(auth, job_id)
            .await?;
        Ok(serde_json::to_value(job).unwrap_or_else(|_| json!({})))
    }

    pub(crate) fn record_simulation_job(
        &self,
        tenant_id: &str,
        change_id: &str,
        summary: &FourBucketSummary,
    ) -> Result<Option<String>, ApiError> {
        let journal = self.kv.jobs_journal();
        let org = OrgId::new(journal_org(tenant_id)).map_err(ApiError::from_coded)?;
        let ctx = SingleCtx::new(org);
        let now_ms = Timestamp::now().as_millisecond();
        let payload_json = serde_json::to_string(summary)
            .map_err(|e| invalid_arg("SUMMARY_NOT_SERIALISABLE", &e.to_string()))?;
        let req = JobEnqueueRequest {
            kind: "policy_change.simulate".into(),
            idempotency_key: format!("sim:{change_id}:{}", Uuid::now_v7().simple()),
            payload_json,
            not_before_ms: now_ms,
        };
        let job_id = match journal.enqueue(&ctx, &req).map_err(ApiError::from_coded)? {
            JobEnqueueOutcome::Enqueued(job) | JobEnqueueOutcome::AlreadyExists(job) => job.id,
        };
        if let Some(claimed) = journal
            .claim(
                &ctx,
                &["policy_change.simulate"],
                "grdr-server",
                now_ms,
                60_000,
            )
            .map_err(ApiError::from_coded)?
            && let JobState::Running { fence, .. } = claimed.state
        {
            journal
                .record_step(
                    &ctx,
                    &claimed.id,
                    0,
                    "replay_4bucket",
                    fence,
                    &req.payload_json,
                    now_ms,
                )
                .map_err(ApiError::from_coded)?;
            journal
                .complete(&ctx, &claimed.id, fence, now_ms)
                .map_err(ApiError::from_coded)?;
        }
        Ok(Some(job_id))
    }
}

pub(crate) fn agent_propose_only_err(message: &str, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_POLICY_DENIED.into(),
        reason: "AGENT_SESSION_PROPOSE_ONLY".into(),
        class: ErrorClass::Permission,
        message: message.into(),
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}

pub(crate) fn gitops_locked_err(binding: &GitopsBinding) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_CONFLICT.into(),
        reason: "GITOPS_LOCKED".into(),
        class: ErrorClass::Conflict,
        message: format!(
            "Policy store is locked to {:?} GitOps source ({}).",
            binding.source, binding.repo_url
        ),
        fix: "Submit a pull request to the GitOps repository or use dual-approver edit-anyway."
            .into(),
        metadata: BTreeMap::new(),
    })
}
