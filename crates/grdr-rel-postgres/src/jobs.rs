// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::{fill_random, sha256_hex};
use grdr_model::CodedError;
use grdr_ports::{
    CODE_JOBS_IO, CODE_JOBS_STALE_FENCE, FencingToken, JobEnqueueOutcome, JobEnqueueRequest,
    JobExport, JobPort, JobRecord, JobState, JobStepRecord, JobStepState, LeaseAcquireOutcome,
    LeaseRecord, SingleCtx, TenantCtx,
};
use serde::de::DeserializeOwned;

use crate::store::{decode_json, encode_json};
use crate::wire::WireStatement;
use crate::wire_codec::format_pg_text_array;
use crate::{PostgresRelationalStore, rls_write_statements};

pub(crate) const CURRENT_JOB: &str = "organisation_id = $1 AND id = $2 AND fence = $3::bigint
    AND lease_expires_at_ms > COALESCE($4::bigint, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)";
pub(crate) const OUTBOX_KIND_PREFIX: &str = grdr_ports::DELIVERY_JOB_KIND_PREFIX;

const INSERT_JOB: &str = "INSERT INTO grdr_job
    (organisation_id, id, kind, idempotency_key, delegation_id, delegation_epoch, payload_json,
     not_before_ms, state)
    VALUES ($1, $2, $3, $4, $5, $6::bigint, $7, $8::bigint, '{\"state\":\"queued\"}')
    ON CONFLICT (organisation_id, idempotency_key) DO UPDATE SET idempotency_key = EXCLUDED.idempotency_key
    RETURNING to_jsonb(grdr_job)::text";

impl PostgresRelationalStore {
    pub(crate) fn statement_rows(
        &self,
        scope: &[String],
        sql: &str,
        params: Vec<Option<String>>,
    ) -> Result<Vec<Vec<Option<String>>>, CodedError> {
        let mut output = self.execute_wire_statements(scope, &[WireStatement { sql, params }])?;
        Ok(output.pop().unwrap_or_default())
    }

    pub(crate) fn statement_json<T: DeserializeOwned>(
        &self,
        scope: &[String],
        sql: &str,
        params: Vec<Option<String>>,
    ) -> Result<Option<T>, CodedError> {
        self.statement_rows(scope, sql, params)?
            .first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .map(decode_json)
            .transpose()
    }

    pub(crate) fn enqueue_params(
        ctx: &SingleCtx,
        req: &JobEnqueueRequest,
    ) -> Result<(String, Vec<Option<String>>), CodedError> {
        let mut nonce = [0u8; 16];
        fill_random(&mut nonce).map_err(|_| {
            CodedError::new(
                CODE_JOBS_IO,
                "Could not allocate a job identifier.",
                "Check the system entropy source.",
            )
        })?;
        let id = format!("job_{}", sha256_hex(&nonce));
        Ok((
            id.clone(),
            vec![
                Some(ctx.organisation_id().as_str().into()),
                Some(id),
                Some(req.kind.clone()),
                Some(req.idempotency_key.clone()),
                ctx.delegation_id().map(str::to_owned),
                ctx.delegation_epoch().map(|value| value.to_string()),
                Some(req.payload_json.clone()),
                Some(req.not_before_ms.to_string()),
            ],
        ))
    }

    pub(crate) fn reschedule_claim(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        payload_json: &str,
        schedule_ms: i64,
        now_ms: Option<i64>,
    ) -> Result<(), CodedError> {
        let mut params = vec![
            Some(ctx.organisation_id().as_str().into()),
            Some(job_id.into()),
            Some(fence.value().to_string()),
            now_ms.map(|time| time.to_string()),
        ];
        params.extend(strings([payload_json.into(), schedule_ms.to_string()]));
        params.extend(strings([
            OUTBOX_KIND_PREFIX.into(),
            now_ms.is_none().to_string(),
        ]));
        self.statement_json::<String>(
            &job_scope(ctx)?,
            &format!(
                "UPDATE grdr_job SET payload_json = $5,
                not_before_ms = CASE WHEN $4::bigint IS NULL
                    THEN floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint + GREATEST($6::bigint, 0)
                    ELSE $6::bigint END,
                state = '{{\"state\":\"queued\"}}', fence = NULL, lease_expires_at_ms = NULL
                WHERE {CURRENT_JOB} AND starts_with(kind, $7) = $8::boolean
                RETURNING to_jsonb(id)::text"
            ),
            params,
        )?
        .ok_or_else(stale_fence)?;
        Ok(())
    }

    fn finish_job(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        now_ms: i64,
        state: JobState,
    ) -> Result<JobRecord, CodedError> {
        let mut params = claim_params(ctx, job_id, fence, now_ms);
        params.push(Some(encode_json(&state)?));
        params.push(Some(OUTBOX_KIND_PREFIX.into()));
        self.statement_json(
            &job_scope(ctx)?,
            &format!(
                "UPDATE grdr_job SET state = $5::jsonb, fence = NULL, lease_expires_at_ms = NULL
                WHERE {CURRENT_JOB} AND NOT starts_with(kind, $6) RETURNING to_jsonb(grdr_job)::text"
            ),
            params,
        )?
        .ok_or_else(stale_fence)
    }
}

impl JobPort for PostgresRelationalStore {
    fn enqueue(
        &self,
        ctx: &SingleCtx,
        req: &JobEnqueueRequest,
    ) -> Result<JobEnqueueOutcome, CodedError> {
        if req.kind.starts_with(OUTBOX_KIND_PREFIX) {
            return Err(CodedError::new(
                grdr_ports::CODE_JOBS_INVALID_STATE,
                "Delivery jobs require the outbox journal.",
                "Enqueue through the delivery outbox.",
            ));
        }
        let (id, params) = Self::enqueue_params(ctx, req)?;
        let job: JobRecord = self
            .statement_json(&job_scope(ctx)?, INSERT_JOB, params)?
            .ok_or_else(|| {
                CodedError::new(
                    CODE_JOBS_IO,
                    "PostgreSQL did not return the enqueued job.",
                    "Check the job journal and its schema.",
                )
            })?;
        Ok(if job.id == id {
            JobEnqueueOutcome::Enqueued(job)
        } else {
            JobEnqueueOutcome::AlreadyExists(job)
        })
    }

    fn claim(
        &self,
        ctx: &SingleCtx,
        kinds: &[&str],
        holder: &str,
        now_ms: i64,
        lease_ttl_ms: i64,
    ) -> Result<Option<JobRecord>, CodedError> {
        let kinds = kinds
            .iter()
            .map(|kind| (*kind).to_owned())
            .collect::<Vec<_>>();
        self.statement_json(
            &job_scope(ctx)?,
            include_str!("job_claim.sql"),
            strings([
                ctx.organisation_id().as_str().into(),
                format_pg_text_array(&kinds),
                holder.into(),
                now_ms.to_string(),
                lease_ttl_ms.max(1).to_string(),
                OUTBOX_KIND_PREFIX.into(),
                false.to_string(),
            ]),
        )
    }

    fn record_step(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        step_index: u32,
        name: &str,
        fence: FencingToken,
        output_json: &str,
        now_ms: i64,
    ) -> Result<JobStepRecord, CodedError> {
        let record = JobStepRecord {
            organisation_id: ctx.organisation_id().clone(),
            job_id: job_id.into(),
            step_index,
            name: name.into(),
            state: JobStepState::Succeeded {
                output_digest: sha256_hex(output_json.as_bytes()),
                output_json: output_json.into(),
                finished_at_ms: now_ms,
            },
        };
        let mut params = claim_params(ctx, job_id, fence, now_ms);
        params.extend(strings([
            step_index.to_string(),
            encode_json(&record)?,
            OUTBOX_KIND_PREFIX.into(),
        ]));
        self.statement_json(
            &job_scope(ctx)?,
            &format!("WITH claimed AS (SELECT 1 FROM grdr_job WHERE {CURRENT_JOB}
                AND NOT starts_with(kind, $7) FOR UPDATE)
                INSERT INTO grdr_job_step (organisation_id, job_id, step_index, record)
                SELECT $1, $2, $5::bigint, $6::jsonb FROM claimed
                ON CONFLICT (organisation_id, job_id, step_index) DO UPDATE SET record = grdr_job_step.record
                RETURNING record::text"),
            params,
        )?.ok_or_else(stale_fence)
    }

    fn get_step(
        &self,
        ctx: &TenantCtx,
        job_id: &str,
        step_index: u32,
    ) -> Result<Option<JobStepRecord>, CodedError> {
        let ctx = ctx.as_single()?;
        self.statement_json(
            &job_scope(ctx)?,
            "SELECT record::text FROM grdr_job_step WHERE organisation_id = $1
                 AND job_id = $2 AND step_index = $3::bigint",
            strings([
                ctx.organisation_id().as_str().into(),
                job_id.into(),
                step_index.to_string(),
            ]),
        )
    }

    fn complete(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        now_ms: i64,
    ) -> Result<JobRecord, CodedError> {
        self.finish_job(
            ctx,
            job_id,
            fence,
            now_ms,
            JobState::Completed {
                finished_at_ms: now_ms,
            },
        )
    }

    fn fail(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        error_code: &str,
        message: &str,
        now_ms: i64,
    ) -> Result<JobRecord, CodedError> {
        self.finish_job(
            ctx,
            job_id,
            fence,
            now_ms,
            JobState::Failed {
                error_code: error_code.into(),
                message: message.into(),
                finished_at_ms: now_ms,
            },
        )
    }

    fn cancel(&self, ctx: &SingleCtx, job_id: &str, now_ms: i64) -> Result<JobRecord, CodedError> {
        let state = encode_json(&JobState::Cancelled {
            finished_at_ms: now_ms,
        })?;
        let cancelled: Option<JobRecord> = self.statement_json(
            &job_scope(ctx)?,
            "UPDATE grdr_job SET state = $3::jsonb, fence = NULL, lease_expires_at_ms = NULL
             WHERE organisation_id = $1 AND id = $2 AND state->>'state' IN ('queued', 'running')
               AND NOT starts_with(kind, $4) RETURNING to_jsonb(grdr_job)::text",
            strings([
                ctx.organisation_id().as_str().into(),
                job_id.into(),
                state,
                OUTBOX_KIND_PREFIX.into(),
            ]),
        )?;
        if let Some(job) = cancelled {
            return Ok(job);
        }
        let current = self
            .get_job(&TenantCtx::Single(ctx.clone()), job_id)?
            .ok_or_else(|| {
                CodedError::new(
                    grdr_ports::CODE_JOBS_NOT_FOUND,
                    format!("Job `{job_id}` was not found."),
                    "Verify job_id and organisation context.",
                )
            })?;
        Err(grdr_ports::cancellation_refusal(&current).unwrap_or_else(stale_fence))
    }

    fn get_job(&self, ctx: &TenantCtx, job_id: &str) -> Result<Option<JobRecord>, CodedError> {
        let ctx = ctx.as_single()?;
        self.statement_json(
            &job_scope(ctx)?,
            "SELECT to_jsonb(j)::text FROM grdr_job j WHERE organisation_id = $1 AND id = $2",
            strings([ctx.organisation_id().as_str().into(), job_id.into()]),
        )
    }

    fn list_jobs(
        &self,
        ctx: &TenantCtx,
        before_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobRecord>, CodedError> {
        let ctx = ctx.as_single()?;
        self.statement_rows(
            &job_scope(ctx)?,
            "SELECT to_jsonb(j)::text FROM grdr_job j
             WHERE organisation_id = $1 AND ($2::text IS NULL OR id < $2::text)
             ORDER BY id DESC LIMIT $3::bigint",
            vec![
                Some(ctx.organisation_id().as_str().into()),
                before_id.map(str::to_string),
                Some(limit.to_string()),
            ],
        )?
        .iter()
        .filter_map(|row| row.first().and_then(Option::as_deref))
        .map(decode_json)
        .collect()
    }

    fn reschedule(
        &self,
        ctx: &SingleCtx,
        job_id: &str,
        fence: FencingToken,
        payload_json: &str,
        not_before_ms: i64,
        now_ms: i64,
    ) -> Result<(), CodedError> {
        self.reschedule_claim(
            ctx,
            job_id,
            fence,
            payload_json,
            not_before_ms,
            Some(now_ms),
        )
    }

    fn import_job(&self, ctx: &SingleCtx, export: &JobExport) -> Result<(), CodedError> {
        self.import_exported_job(ctx, export)
    }

    fn raise_fence_floor(&self, floor: FencingToken) -> Result<(), CodedError> {
        self.raise_job_fence_floor(floor)
    }

    fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        _now_ms: i64,
        ttl_ms: i64,
    ) -> Result<LeaseAcquireOutcome, CodedError> {
        self.acquire_named_lease(name, holder, ttl_ms)
    }

    fn inspect_lease(&self, name: &str, _now_ms: i64) -> Result<LeaseRecord, CodedError> {
        self.inspect_named_lease(name)
    }

    fn release_lease(
        &self,
        name: &str,
        holder: &str,
        fence: FencingToken,
    ) -> Result<LeaseRecord, CodedError> {
        self.release_named_lease(name, holder, fence)
    }
}

pub(crate) fn strings<const N: usize>(values: [String; N]) -> Vec<Option<String>> {
    values.into_iter().map(Some).collect()
}

pub(crate) fn claim_params(
    ctx: &SingleCtx,
    job_id: &str,
    fence: FencingToken,
    now_ms: i64,
) -> Vec<Option<String>> {
    strings([
        ctx.organisation_id().as_str().into(),
        job_id.into(),
        fence.value().to_string(),
        now_ms.to_string(),
    ])
}

pub(crate) fn stale_fence() -> CodedError {
    CodedError::new(
        CODE_JOBS_STALE_FENCE,
        "The job lease is no longer current.",
        "Reclaim the job before changing it.",
    )
}

pub(crate) fn job_scope(ctx: &SingleCtx) -> Result<Vec<String>, CodedError> {
    if ctx.delegation_id().is_some() {
        return Err(CodedError::new(
            grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
            "Delegated access is unavailable for this job journal.",
            "Use a direct organisation context.",
        ));
    }
    rls_write_statements(ctx)
}
