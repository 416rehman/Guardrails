// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Taking over the jobs and fence sequence of another journal (`grdr server migrate`).

use grdr_model::CodedError;
use grdr_ports::{
    CODE_JOBS_INVALID_STATE, CODE_TENANT_SCOPE_MISMATCH, FencingToken, JobExport, JobState,
    SingleCtx,
};

use crate::PostgresRelationalStore;
use crate::jobs::{OUTBOX_KIND_PREFIX, job_scope};
use crate::store::encode_json;

const IMPORT_JOB_SQL: &str = "WITH imported AS (
        INSERT INTO grdr_job (organisation_id, id, kind, idempotency_key, delegation_id,
            delegation_epoch, state, payload_json, not_before_ms, attempts, lease_expires_at_ms,
            fence)
        VALUES ($1, $2, $3, $4, $5, $6::bigint, $7::jsonb, $8, $9::bigint, $10::bigint,
            $11::bigint, $12::bigint)
        ON CONFLICT DO NOTHING
        RETURNING organisation_id, id)
    INSERT INTO grdr_job_step (organisation_id, job_id, step_index, record)
    SELECT imported.organisation_id, imported.id, (step->>'step_index')::bigint, step
    FROM imported CROSS JOIN jsonb_array_elements($13::jsonb) AS step
    ON CONFLICT DO NOTHING";

/// Draws from the fence sequence until it has passed `$1`. The runtime role may only draw
/// from the sequence, never set it, so the floor is reached by drawing.
const RAISE_FENCE_FLOOR_SQL: &str = "WITH current_fence AS MATERIALIZED (
        SELECT nextval('grdr_job_fence') AS v)
    SELECT GREATEST((SELECT v FROM current_fence), COALESCE((
        SELECT max(nextval('grdr_job_fence'))
        FROM generate_series(1, GREATEST(0, $1::bigint - (SELECT v FROM current_fence) + 1))
    ), 0))::text";

impl PostgresRelationalStore {
    pub(crate) fn import_exported_job(
        &self,
        ctx: &SingleCtx,
        export: &JobExport,
    ) -> Result<(), CodedError> {
        let job = &export.job;
        if job.organisation_id != *ctx.organisation_id()
            || export
                .steps
                .iter()
                .any(|s| s.organisation_id != job.organisation_id || s.job_id != job.id)
        {
            return Err(CodedError::new(
                CODE_TENANT_SCOPE_MISMATCH,
                "The imported job or one of its steps belongs to another organisation or job.",
                "Import each job under its own organisation.",
            ));
        }
        if job.kind.starts_with(OUTBOX_KIND_PREFIX) {
            return Err(CodedError::new(
                CODE_JOBS_INVALID_STATE,
                "Delivery jobs belong to the outbox journal.",
                "Move delivery jobs through the delivery outbox.",
            ));
        }
        let (lease_expires_at_ms, fence) = match &job.state {
            JobState::Running {
                fence,
                lease_expires_at_ms,
                ..
            } => (
                Some(lease_expires_at_ms.to_string()),
                Some(fence.value().to_string()),
            ),
            JobState::Queued
            | JobState::Completed { .. }
            | JobState::Failed { .. }
            | JobState::Cancelled { .. } => (None, None),
        };
        let params = vec![
            Some(job.organisation_id.as_str().to_owned()),
            Some(job.id.clone()),
            Some(job.kind.clone()),
            Some(job.idempotency_key.clone()),
            job.delegation_id.clone(),
            job.delegation_epoch.map(|e| e.to_string()),
            Some(encode_json(&job.state)?),
            Some(job.payload_json.clone()),
            Some(job.not_before_ms.to_string()),
            Some(job.attempts.to_string()),
            lease_expires_at_ms,
            fence,
            Some(encode_json(&export.steps)?),
        ];
        self.statement_rows(&job_scope(ctx)?, IMPORT_JOB_SQL, params)?;
        Ok(())
    }

    pub(crate) fn raise_job_fence_floor(&self, floor: FencingToken) -> Result<(), CodedError> {
        self.statement_rows(
            &[],
            RAISE_FENCE_FLOOR_SQL,
            vec![Some(floor.value().to_string())],
        )?;
        Ok(())
    }
}
