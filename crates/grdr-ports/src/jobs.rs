// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use grdr_model::CodedError;

use crate::tenant::{FencingToken, OrgId, SingleCtx, TenantCtx};

pub const CODE_JOBS_IO: &str = "GRDR-JOBS-0001";
pub const CODE_JOBS_STALE_FENCE: &str = "GRDR-JOBS-0002";
pub const CODE_JOBS_NOT_FOUND: &str = "GRDR-JOBS-0003";
pub const CODE_JOBS_INVALID_STATE: &str = "GRDR-JOBS-0004";
/// Kinds of the outbox's delivery jobs (audit, SIEM and other exports), which always run to
/// the end (D-68).
pub const DELIVERY_JOB_KIND_PREFIX: &str = "outbox.deliver.";

/// Why the job cannot be cancelled; `None` when it can.
pub fn cancellation_refusal(job: &JobRecord) -> Option<CodedError> {
    if job.kind.starts_with(DELIVERY_JOB_KIND_PREFIX) {
        return Some(CodedError::new(
            CODE_JOBS_INVALID_STATE,
            "Delivery jobs are never cancelled.",
            "Let the delivery finish; it retries until the destination accepts it.",
        ));
    }
    match job.state {
        JobState::Queued | JobState::Running { .. } => None,
        _ => Some(CodedError::new(
            CODE_JOBS_INVALID_STATE,
            "The job has already finished.",
            "Only a queued or running job can be cancelled.",
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running {
        holder: String,
        fence: FencingToken,
        lease_expires_at_ms: i64,
    },
    Completed {
        finished_at_ms: i64,
    },
    Failed {
        error_code: String,
        message: String,
        finished_at_ms: i64,
    },
    Cancelled {
        finished_at_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JobStepState {
    Started {
        started_at_ms: i64,
    },
    Succeeded {
        output_digest: String,
        output_json: String,
        finished_at_ms: i64,
    },
    Failed {
        error_code: String,
        message: String,
        finished_at_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LeaseState {
    Vacant,
    Held {
        holder: String,
        fence: FencingToken,
        expiry_ms: i64,
    },
    Expired {
        last_holder: String,
        last_fence: FencingToken,
        expired_at_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobEnqueueRequest {
    pub kind: String,
    pub idempotency_key: String,
    pub payload_json: String,
    pub not_before_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobEnqueueOutcome {
    Enqueued(JobRecord),
    AlreadyExists(JobRecord),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub organisation_id: OrgId,
    pub id: String,
    pub kind: String,
    pub idempotency_key: String,
    pub delegation_id: Option<String>,
    pub delegation_epoch: Option<u64>,
    pub state: JobState,
    pub payload_json: String,
    pub not_before_ms: i64,
    pub attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStepRecord {
    pub organisation_id: OrgId,
    pub job_id: String,
    pub step_index: u32,
    pub name: String,
    pub state: JobStepState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub name: String,
    pub state: LeaseState,
}

/// A job and its steps as one journal holds them, so another journal can take them over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobExport {
    pub job: JobRecord,
    pub steps: Vec<JobStepRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseAcquireOutcome {
    Acquired(LeaseRecord),
    Contended {
        current_holder: String,
        fence: FencingToken,
        expiry_ms: i64,
    },
}

pub trait JobPort {
    fn enqueue(
        &self,
        ctx: &SingleCtx,
        req: &JobEnqueueRequest,
    ) -> Result<JobEnqueueOutcome, CodedError>;

    fn claim(
        &self,
        ctx: &SingleCtx,
        kinds: &[&str],
        holder: &str,
        now_ms: i64,
        lease_ttl_ms: i64,
    ) -> Result<Option<JobRecord>, CodedError>;

    #[allow(clippy::too_many_arguments)]
    fn record_step(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        step_index: u32,
        name: &str,
        fence: FencingToken,
        output_json: &str,
        now_ms: i64,
    ) -> Result<JobStepRecord, CodedError>;

    fn get_step(
        &self,
        ctx: &TenantCtx,
        job_id: &str,
        step_index: u32,
    ) -> Result<Option<JobStepRecord>, CodedError>;

    fn complete(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        now_ms: i64,
    ) -> Result<JobRecord, CodedError>;

    fn fail(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        error_code: &str,
        message: &str,
        now_ms: i64,
    ) -> Result<JobRecord, CodedError>;

    /// Ends a queued or running job as `Cancelled` in one step, so no worker claims it again
    /// and the fence of a worker still running it no longer records steps or a result. A job
    /// that has finished is `CODE_JOBS_INVALID_STATE`; delivery jobs of the outbox are never
    /// cancelled (D-68).
    fn cancel(&self, ctx: &SingleCtx, job_id: &str, now_ms: i64) -> Result<JobRecord, CodedError>;

    fn get_job(&self, ctx: &TenantCtx, job_id: &str) -> Result<Option<JobRecord>, CodedError>;

    /// The organisation's jobs newest first: at most `limit` of them, all older than
    /// `before_id` when one is named. Job ids sort in the order the jobs were added.
    fn list_jobs(
        &self,
        ctx: &TenantCtx,
        before_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobRecord>, CodedError>;

    /// Requeues a leased job with a new payload and schedule, keeping its claim count.
    #[allow(clippy::too_many_arguments)]
    fn reschedule(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        payload_json: &str,
        not_before_ms: i64,
        now_ms: i64,
    ) -> Result<(), CodedError>;

    /// Writes a job another journal exported, with its id, state and steps. A job this
    /// journal already holds under the same id is left as it is.
    fn import_job(&self, ctx: &SingleCtx, export: &JobExport) -> Result<(), CodedError>;

    /// Makes every fence this journal issues from now on greater than `floor`, so a
    /// fence from the journal it replaces can never pass for a newer one.
    fn raise_fence_floor(&self, floor: FencingToken) -> Result<(), CodedError>;

    /// `now_ms` is the caller's clock. A journal shared by several hosts ignores it and
    /// reads its own clock inside the claiming statement, so clock skew between holders
    /// never decides who holds a lease; the returned expiry is on that clock.
    fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<LeaseAcquireOutcome, CodedError>;

    /// Reads a lease; `now_ms` is treated as in [`JobPort::acquire_lease`].
    fn inspect_lease(&self, name: &str, now_ms: i64) -> Result<LeaseRecord, CodedError>;

    fn release_lease(
        &self,
        name: &str,
        holder: &str,
        fence: FencingToken,
    ) -> Result<LeaseRecord, CodedError>;
}
