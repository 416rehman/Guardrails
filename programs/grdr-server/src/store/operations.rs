// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Long-running server work as AIP-151 operations (design/23 section 3): the organisation's
//! jobs in the job journal. A cancellation is a state of the job in the journal itself, so no
//! worker claims a cancelled job and every reader sees it as cancelled.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_model::CodedError;
use grdr_model::error::CODE_NOT_FOUND;
use grdr_ports::{
    CODE_JOBS_INVALID_STATE, CODE_JOBS_NOT_FOUND, JobRecord, JobState, OrgId, SingleCtx, TenantCtx,
};
use grdr_proto::common::ErrorClass;
use grdr_schema::limits::{LimitsConfig, ServerIntegrationsLimits, ServerRpcLimits};
use jiff::Timestamp;

use crate::auth::{AuthContext, DEFAULT_TENANT};
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};

use super::AppState;
use super::kv::DurableKv;

const CANCEL_AUDIT_KIND: &str = "operation.cancelled";

/// The long waits of one kind (`WaitOperation`, `Follow`) open now, per organisation and per
/// principal in it.
#[derive(Default)]
pub(crate) struct WaitSlots {
    open: Mutex<BTreeMap<String, OrganisationWaits>>,
}

#[derive(Default)]
struct OrganisationWaits {
    total: u32,
    by_principal: BTreeMap<String, u32>,
}

/// How many waits one principal, and its organisation, may hold open at once.
#[derive(Clone, Copy)]
pub(crate) struct WaitAllowance {
    per_principal: u32,
    per_organisation: u32,
}

impl WaitAllowance {
    pub(crate) fn for_operations(rpc: &ServerRpcLimits) -> Self {
        Self {
            per_principal: rpc.operation_waits_per_principal,
            per_organisation: rpc.operation_waits_per_organisation,
        }
    }

    pub(crate) fn for_feed(integrations: &ServerIntegrationsLimits) -> Self {
        Self {
            per_principal: integrations.feed_follows_per_principal,
            per_organisation: integrations.feed_follows_per_organisation,
        }
    }
}

/// One open wait; dropping it frees the slot.
pub(crate) struct WaitSlot {
    slots: Arc<WaitSlots>,
    organisation: String,
    principal: String,
}

pub(crate) struct OperationJournal<'a> {
    kv: &'a DurableKv,
    limits: &'a LimitsConfig,
}

impl<'a> OperationJournal<'a> {
    pub(crate) fn new(kv: &'a DurableKv, limits: &'a LimitsConfig) -> Self {
        Self { kv, limits }
    }

    pub(crate) fn get(&self, tenant_id: &str, job_id: &str) -> Result<Option<JobRecord>, ApiError> {
        self.kv
            .jobs_journal()
            .get_job(&TenantCtx::Single(single_ctx(tenant_id)?), job_id)
            .map_err(ApiError::from_coded)
    }

    /// The organisation's operations newest first, at most `limit`, older than `before_id`.
    pub(crate) fn list(
        &self,
        tenant_id: &str,
        before_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobRecord>, ApiError> {
        self.kv
            .jobs_journal()
            .list_jobs(&TenantCtx::Single(single_ctx(tenant_id)?), before_id, limit)
            .map_err(ApiError::from_coded)
    }

    /// Stops an operation that has not finished, when its kind is one
    /// `server.rpc.cancellable_job_kinds` lets a person stop.
    pub(crate) fn cancel(&self, tenant_id: &str, job_id: &str) -> Result<JobRecord, ApiError> {
        let job = self
            .get(tenant_id, job_id)?
            .ok_or_else(|| operation_not_found(job_id))?;
        if !self
            .limits
            .server
            .rpc
            .cancellable_job_kinds
            .contains(&job.kind)
        {
            return Err(invalid_operation_state(
                "OPERATION_NOT_CANCELLABLE",
                "This kind of operation always runs to the end.",
            ));
        }
        self.kv
            .jobs_journal()
            .cancel(
                &single_ctx(tenant_id)?,
                job_id,
                Timestamp::now().as_millisecond(),
            )
            .map_err(|err| cancel_error(job_id, err))
    }
}

impl WaitSlots {
    /// Opens one wait, or `None` when the principal or its organisation already holds as many
    /// as `allowed` names.
    pub(crate) fn acquire(
        self: &Arc<Self>,
        auth: &AuthContext,
        allowed: WaitAllowance,
    ) -> Option<WaitSlot> {
        let mut open = self.open.lock().ok()?;
        let org = open.entry(auth.tenant_id.clone()).or_default();
        let mine = org
            .by_principal
            .get(&auth.principal_id)
            .copied()
            .unwrap_or(0);
        if org.total >= allowed.per_organisation || mine >= allowed.per_principal {
            return None;
        }
        org.total = org.total.saturating_add(1);
        org.by_principal
            .insert(auth.principal_id.clone(), mine.saturating_add(1));
        Some(WaitSlot {
            slots: Arc::clone(self),
            organisation: auth.tenant_id.clone(),
            principal: auth.principal_id.clone(),
        })
    }
}

impl Drop for WaitSlot {
    fn drop(&mut self) {
        let Ok(mut open) = self.slots.open.lock() else {
            return;
        };
        let Some(org) = open.get_mut(&self.organisation) else {
            return;
        };
        org.total = org.total.saturating_sub(1);
        if let Some(count) = org.by_principal.get_mut(&self.principal) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                org.by_principal.remove(&self.principal);
            }
        }
        if org.total == 0 {
            open.remove(&self.organisation);
        }
    }
}

impl AppState {
    /// Cancels the operation and records who did it in the organisation's `audit.admin` trail.
    pub(crate) async fn cancel_operation(
        &self,
        auth: &AuthContext,
        job_id: &str,
    ) -> Result<JobRecord, ApiError> {
        let job = OperationJournal::new(&self.kv, &self.limits).cancel(&auth.tenant_id, job_id)?;
        let summary = auth.with_confirm_note(format!(
            "Cancelled a {} operation in organisation {}",
            job.kind, auth.tenant_id
        ));
        self.audit_org_endpoint(
            journal_org(&auth.tenant_id),
            CANCEL_AUDIT_KIND,
            &auth.principal_id,
            &format!("operations/{job_id}"),
            &summary,
        )
        .await
        .map_err(ApiError::from_coded)?;
        auth.mark_confirm_audit_recorded();
        Ok(job)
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
        DEFAULT_TENANT
    } else {
        tenant_id
    }
}

fn single_ctx(tenant_id: &str) -> Result<SingleCtx, ApiError> {
    OrgId::new(journal_org(tenant_id))
        .map(SingleCtx::new)
        .map_err(ApiError::from_coded)
}

fn cancel_error(job_id: &str, err: CodedError) -> ApiError {
    match err.code.as_str() {
        CODE_JOBS_NOT_FOUND => operation_not_found(job_id),
        CODE_JOBS_INVALID_STATE => invalid_operation_state(
            "INVALID_OPERATION_STATE",
            "Completed or terminal operations cannot be cancelled.",
        ),
        _ => ApiError::from_coded(err),
    }
}

fn invalid_operation_state(reason: &str, message: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_JOBS_INVALID_STATE.into(),
        reason: reason.into(),
        class: ErrorClass::Validation,
        message: message.into(),
        fix: "Read the operation again; only a queued or running operation can be cancelled."
            .into(),
        metadata: BTreeMap::new(),
    })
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
