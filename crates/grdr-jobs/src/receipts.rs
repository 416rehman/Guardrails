// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use rusqlite::params;

use crate::SqliteJobJournal;
use crate::row_codec::jobs_sql_err;

impl SqliteJobJournal {
    /// Replaces finished jobs for this family with time-limited deduplication receipts.
    pub fn compact_finished(
        &self,
        kind_prefix: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), CodedError> {
        let prefix = format!("{kind_prefix}.");
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(jobs_sql_err)?;
        tx.execute(
            "INSERT INTO job_receipt (organisation_id, idempotency_key, job_json, expires_at_ms)
             SELECT organisation_id, idempotency_key, json_object(
               'organisation_id', organisation_id, 'id', id, 'kind', kind,
               'idempotency_key', idempotency_key, 'delegation_id', delegation_id,
               'delegation_epoch', delegation_epoch, 'state', json(state_json),
               'payload_json', 'null', 'not_before_ms', not_before_ms, 'attempts', attempts),
               CAST(json_extract(state_json, '$.finished_at_ms') AS INTEGER) + ?2
             FROM job WHERE substr(kind, 1, length(?1)) = ?1 AND status_tag IN ('completed', 'failed', 'cancelled')
             ON CONFLICT (organisation_id, idempotency_key) DO UPDATE SET
                job_json = excluded.job_json, expires_at_ms = excluded.expires_at_ms",
            params![prefix, ttl_ms],
        ).map_err(jobs_sql_err)?;
        tx.execute(
            "DELETE FROM job_step WHERE EXISTS (SELECT 1 FROM job WHERE
                job.organisation_id = job_step.organisation_id AND job.id = job_step.job_id
                AND substr(job.kind, 1, length(?1)) = ?1 AND job.status_tag IN ('completed', 'failed', 'cancelled'))",
            params![prefix],
        ).map_err(jobs_sql_err)?;
        tx.execute(
            "DELETE FROM job WHERE substr(kind, 1, length(?1)) = ?1
                AND status_tag IN ('completed', 'failed', 'cancelled')",
            params![prefix],
        )
        .map_err(jobs_sql_err)?;
        tx.execute(
            "DELETE FROM job_receipt WHERE expires_at_ms <= ?1",
            params![now_ms],
        )
        .map_err(jobs_sql_err)?;
        tx.commit().map_err(jobs_sql_err)
    }
}
