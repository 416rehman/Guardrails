// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Long-running server work as AIP-151 operations (design/23 section 3): the organisation's
//! jobs in the job journal, with each cancellation kept in the durable store so a job still
//! queued or running reads as cancelled from the moment a person stops it.

use std::collections::BTreeMap;

use grdr_model::error::CODE_NOT_FOUND;
use grdr_ports::{JobRecord, JobState, OrgId, SingleCtx, TenantCtx};
use grdr_proto::common::ErrorClass;
use grdr_schema::limits::LimitsConfig;
use jiff::Timestamp;

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::routes::gitops::GitopsStore;
use crate::routes::gitops::operations::agent_propose_only_err;

use super::kv::{DurableKv, Expect};

pub(crate) const NS_CANCELLED_OPS: &str = "gitops.cancelled_ops";
const DEFAULT_ORGANISATION: &str = "org-default";

pub(crate) struct OperationJournal<'a> {
    kv: &'a DurableKv,
    limits: &'a LimitsConfig,
}

impl<'a> OperationJournal<'a> {
    pub(crate) fn new(kv: &'a DurableKv, limits: &'a LimitsConfig) -> Self {
        Self { kv, limits }
    }

    pub(crate) fn get(&self, tenant_id: &str, job_id: &str) -> Result<Option<JobRecord>, ApiError> {
        let ctx = TenantCtx::Single(single_ctx(tenant_id)?);
        let Some(job) = self
            .kv
            .jobs_journal()
            .get_job(&ctx, job_id)
            .map_err(ApiError::from_coded)?
        else {
            return Ok(None);
        };
        self.with_cancellation(tenant_id, job).map(Some)
    }

    /// The organisation's operations newest first, at most `limit`, older than `before_id`.
    pub(crate) fn list(
        &self,
        tenant_id: &str,
        before_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobRecord>, ApiError> {
        let ctx = TenantCtx::Single(single_ctx(tenant_id)?);
        self.kv
            .jobs_journal()
            .list_jobs(&ctx, before_id, limit)
            .map_err(ApiError::from_coded)?
            .into_iter()
            .map(|job| self.with_cancellation(tenant_id, job))
            .collect()
    }

    /// Stops an operation that has not finished. An agent session may not cancel work a
    /// person started (D-31).
    pub(crate) async fn cancel(
        &self,
        auth: &AuthContext,
        job_id: &str,
    ) -> Result<JobRecord, ApiError> {
        if GitopsStore::is_agent_lineage(auth) {
            return Err(agent_propose_only_err(
                "AgentSession cannot cancel async operations.",
                "Require a human operator.",
            ));
        }
        let single = single_ctx(&auth.tenant_id)?;
        let jobs = self.kv.jobs_journal();
        let _gate = self.kv.lock().await;
        let mut job = jobs
            .get_job(&TenantCtx::Single(single.clone()), job_id)
            .map_err(ApiError::from_coded)?
            .ok_or_else(|| operation_not_found(job_id))?;
        let key = cancel_key(&auth.tenant_id, job_id);
        if is_terminal(&job.state) || self.kv.get::<i64>(NS_CANCELLED_OPS, &key)?.is_some() {
            return Err(crate::routes::gitops::binding::failed_precondition(
                "INVALID_OPERATION_STATE",
                "Completed or terminal operations cannot be cancelled.",
            ));
        }
        let now_ms = Timestamp::now().as_millisecond();
        if let JobState::Running { fence, .. } = job.state {
            jobs.fail(
                &single,
                job_id,
                fence,
                "CANCELLED",
                "Cancelled by operator",
                now_ms,
            )
            .map_err(ApiError::from_coded)?;
        }
        job.state = JobState::Cancelled {
            finished_at_ms: now_ms,
        };
        self.trim_cancelled(&auth.tenant_id)?;
        self.kv.put(NS_CANCELLED_OPS, &key, Expect::Any, &now_ms)?;
        Ok(job)
    }

    fn with_cancellation(
        &self,
        tenant_id: &str,
        mut job: JobRecord,
    ) -> Result<JobRecord, ApiError> {
        if is_terminal(&job.state) {
            return Ok(job);
        }
        if let Some(cancelled) = self
            .kv
            .get::<i64>(NS_CANCELLED_OPS, &cancel_key(tenant_id, &job.id))?
        {
            job.state = JobState::Cancelled {
                finished_at_ms: cancelled.value,
            };
        }
        Ok(job)
    }

    fn trim_cancelled(&self, tenant_id: &str) -> Result<(), ApiError> {
        let cap = self.limits.server.rest.cancelled_operations_per_tenant;
        let rows = self
            .kv
            .list::<i64>(NS_CANCELLED_OPS, &format!("{tenant_id}/"))?;
        if rows.len() < cap {
            return Ok(());
        }
        if let Some((oldest, _)) = rows.iter().min_by_key(|(_, v)| v.value) {
            self.kv.delete(NS_CANCELLED_OPS, oldest)?;
        }
        Ok(())
    }
}

pub(crate) fn is_terminal(state: &JobState) -> bool {
    matches!(
        state,
        JobState::Completed { .. } | JobState::Failed { .. } | JobState::Cancelled { .. }
    )
}

/// The journal organisation of a console organisation; the unnamed one is the default.
pub(crate) fn journal_org(tenant_id: &str) -> &str {
    if tenant_id.trim().is_empty() {
        DEFAULT_ORGANISATION
    } else {
        tenant_id
    }
}

fn single_ctx(tenant_id: &str) -> Result<SingleCtx, ApiError> {
    OrgId::new(journal_org(tenant_id))
        .map(SingleCtx::new)
        .map_err(ApiError::from_coded)
}

fn cancel_key(tenant_id: &str, job_id: &str) -> String {
    format!("{tenant_id}/{job_id}")
}

pub(crate) fn operation_not_found(job_id: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::NotFound,
        grdr_code: CODE_NOT_FOUND.into(),
        reason: "OPERATION_NOT_FOUND".into(),
        class: ErrorClass::NotFound,
        message: format!("Operation `{job_id}` was not found."),
        fix: "Verify the operation ID.".into(),
        metadata: BTreeMap::new(),
    })
}
