// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Moving a journal's jobs into another journal: `grdr server migrate` reads a stopped
//! embedded journal and writes its jobs and fence high-water mark into a cluster's.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags};

use grdr_model::CodedError;
use grdr_ports::{
    CODE_JOBS_IO, CODE_TENANT_SCOPE_MISMATCH, FencingToken, JobExport, JobState, JobStepRecord,
    OrgId, SingleCtx,
};

use crate::journal::SqliteJobJournal;
use crate::row_codec::{decode_job_tuple, decode_json, encode_json, jobs_sql_err, map_job_row};

const EXPORT_JOBS_SQL: &str = "SELECT organisation_id, id, kind, idempotency_key, delegation_id,
    delegation_epoch, state_json, payload_json, not_before_ms, attempts
    FROM job ORDER BY organisation_id, id";
const EXPORT_STEPS_SQL: &str = "SELECT organisation_id, job_id, step_index, name, state_json
    FROM job_step ORDER BY organisation_id, job_id, step_index";
const FENCE_HIGH_WATER_SQL: &str = "SELECT MAX(
    COALESCE((SELECT MAX(next_val) FROM fence_seq), 0),
    COALESCE((SELECT MAX(fence) FROM job), 0),
    COALESCE((SELECT MAX(fence) FROM lease), 0))";

impl SqliteJobJournal {
    /// Opens a journal without creating, migrating or writing anything, for reading the
    /// journal of a stopped server.
    pub fn open_read_only(path: &Path) -> Result<Self, CodedError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| {
            CodedError::new(
                CODE_JOBS_IO,
                format!(
                    "Failed opening SQLite jobs DB {} read-only: {e}",
                    path.display()
                ),
                "Verify the jobs file exists and is readable.",
            )
        })?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Every job with its steps, ordered by organisation and id.
    pub fn export_jobs(&self) -> Result<Vec<JobExport>, CodedError> {
        let conn = self.lock_conn()?;
        let mut jobs = Vec::new();
        let mut stmt = conn.prepare(EXPORT_JOBS_SQL).map_err(jobs_sql_err)?;
        let rows = stmt.query_map([], map_job_row).map_err(jobs_sql_err)?;
        for row in rows {
            jobs.push(JobExport {
                job: decode_job_tuple(row.map_err(jobs_sql_err)?)?,
                steps: Vec::new(),
            });
        }
        let mut stmt = conn.prepare(EXPORT_STEPS_SQL).map_err(jobs_sql_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(jobs_sql_err)?;
        for row in rows {
            let (org, job_id, step_index, name, state_json) = row.map_err(jobs_sql_err)?;
            let Some(export) = jobs
                .iter_mut()
                .find(|e| e.job.organisation_id.as_str() == org && e.job.id == job_id)
            else {
                continue;
            };
            export.steps.push(JobStepRecord {
                organisation_id: OrgId::new(org)?,
                job_id,
                step_index: u32::try_from(step_index).map_err(|_| corrupt_step())?,
                name,
                state: decode_json(&state_json)?,
            });
        }
        Ok(jobs)
    }

    /// The highest fence this journal has issued.
    pub fn fence_high_water(&self) -> Result<FencingToken, CodedError> {
        let conn = self.lock_conn()?;
        let high: i64 = conn
            .query_row(FENCE_HIGH_WATER_SQL, [], |r| r.get(0))
            .map_err(jobs_sql_err)?;
        Ok(FencingToken::new(u64::try_from(high).unwrap_or(0)))
    }

    pub(crate) fn import_job_impl(
        &self,
        ctx: &SingleCtx,
        export: &JobExport,
    ) -> Result<(), CodedError> {
        let job = &export.job;
        let foreign_step = export
            .steps
            .iter()
            .any(|s| s.organisation_id != job.organisation_id || s.job_id != job.id);
        if job.organisation_id != *ctx.organisation_id() || foreign_step {
            return Err(foreign_job());
        }
        let (status, lease_expires_at_ms, fence) = match &job.state {
            JobState::Queued => ("queued", None, 0),
            JobState::Running {
                fence,
                lease_expires_at_ms,
                ..
            } => (
                "running",
                Some(*lease_expires_at_ms),
                i64::try_from(fence.value()).unwrap_or(i64::MAX),
            ),
            JobState::Completed { .. } => ("completed", None, 0),
            JobState::Failed { .. } => ("failed", None, 0),
            JobState::Cancelled { .. } => ("cancelled", None, 0),
        };
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(jobs_sql_err)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO job (
                    organisation_id, id, kind, idempotency_key, delegation_id, delegation_epoch,
                    status_tag, state_json, payload_json, not_before_ms, attempts,
                    lease_expires_at_ms, fence
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                rusqlite::params![
                    job.organisation_id.as_str(),
                    job.id,
                    job.kind,
                    job.idempotency_key,
                    job.delegation_id,
                    job.delegation_epoch.and_then(|v| i64::try_from(v).ok()),
                    status,
                    encode_json(&job.state)?,
                    job.payload_json,
                    job.not_before_ms,
                    i64::from(job.attempts),
                    lease_expires_at_ms,
                    fence,
                ],
            )
            .map_err(jobs_sql_err)?;
        if inserted > 0 {
            for step in &export.steps {
                tx.execute(
                    "INSERT OR IGNORE INTO job_step
                        (organisation_id, job_id, step_index, name, state_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        step.organisation_id.as_str(),
                        step.job_id,
                        i64::from(step.step_index),
                        step.name,
                        encode_json(&step.state)?,
                    ],
                )
                .map_err(jobs_sql_err)?;
            }
        }
        tx.commit().map_err(jobs_sql_err)
    }

    pub(crate) fn raise_fence_floor_impl(&self, floor: FencingToken) -> Result<(), CodedError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE fence_seq SET next_val = MAX(next_val, ?1) WHERE seq_name = 'global'",
            [i64::try_from(floor.value()).unwrap_or(i64::MAX)],
        )
        .map_err(jobs_sql_err)?;
        Ok(())
    }
}

fn foreign_job() -> CodedError {
    CodedError::new(
        CODE_TENANT_SCOPE_MISMATCH,
        "The imported job or one of its steps belongs to another organisation or job.",
        "Import each job under its own organisation.",
    )
}

fn corrupt_step() -> CodedError {
    CodedError::new(
        CODE_JOBS_IO,
        "A job step index is out of range.",
        "Inspect the jobs database.",
    )
}
