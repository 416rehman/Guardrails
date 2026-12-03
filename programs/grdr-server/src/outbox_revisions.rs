// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{OrgId, SingleCtx};
use grdr_rel_postgres::OutboxRecordRevision;
use rusqlite::{OptionalExtension, params};

use super::OutboxWorker;
use super::dispatch::{OutboxDispatchPayload, StoredOutboxJob};
use super::store::{OutboxStore, sql_err};

impl OutboxWorker {
    pub(super) fn waits_for_earlier_revision(
        &self,
        org: &OrgId,
        job: &StoredOutboxJob,
    ) -> Result<bool, CodedError> {
        if self.store.postgres().is_some() {
            return Ok(false);
        }
        let records = job.dispatch.revisions();
        let engine = self.lock_engine()?;
        Ok(engine.orgs.get(org).is_some_and(|state| {
            state.pending_jobs.values().any(|prior| {
                prior.destination_id == job.destination_id
                    && prior.item_id < job.item_id
                    && prior.dispatch.revisions().iter().any(|other| {
                        records.iter().any(|record| {
                            (other.stream.as_str(), other.record_id.as_str())
                                == (record.stream.as_str(), record.record_id.as_str())
                        })
                    })
            })
        }))
    }
}

impl OutboxStore {
    pub(super) fn discard_acknowledged(
        &self,
        org: &OrgId,
        job: &mut StoredOutboxJob,
    ) -> Result<bool, CodedError> {
        let OutboxDispatchPayload::ExportEnvelopes { envelopes } = &mut job.dispatch else {
            return Ok(false);
        };
        if envelopes.is_empty() {
            return Ok(false);
        }
        let revisions = if let Some(pg) = self.postgres() {
            pg.outbox_acknowledged_revisions(
                &SingleCtx::new(org.clone()),
                &job.destination_id,
                &job.route_fingerprint,
                &job.item_id,
            )?
        } else {
            let conn = self.lock()?;
            let mut stmt = conn
                .prepare(
                    "SELECT revision FROM outbox_local_revision WHERE organisation_id = ?1
                 AND destination_id = ?2 AND route_fingerprint = ?3 AND stream = ?4 AND record_id = ?5",
                )
                .map_err(sql_err)?;
            let mut revisions = Vec::new();
            for env in envelopes.iter() {
                let revision: Option<String> = stmt
                    .query_row(
                        params![
                            org.as_str(),
                            &job.destination_id,
                            &job.route_fingerprint,
                            &env.stream,
                            &env.record_id
                        ],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(sql_err)?;
                if let Some(revision) = revision {
                    revisions.push(OutboxRecordRevision {
                        stream: env.stream.clone(),
                        record_id: env.record_id.clone(),
                        revision: revision.parse().map_err(sql_err)?,
                    });
                }
            }
            revisions
        };
        envelopes.retain(|env| {
            !revisions.iter().any(|record| {
                record.stream == env.stream
                    && record.record_id == env.record_id
                    && record.revision >= env.revision
            })
        });
        envelopes.sort_by(|a, b| {
            (&a.stream, &a.record_id, a.revision).cmp(&(&b.stream, &b.record_id, b.revision))
        });
        Ok(envelopes.is_empty())
    }

    pub(super) fn record_local_revisions(
        &self,
        org: &OrgId,
        job: &StoredOutboxJob,
    ) -> Result<(), CodedError> {
        let revisions = job.dispatch.revisions();
        if revisions.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(sql_err)?;
        for rev in revisions {
            tx.execute(
                "INSERT INTO outbox_local_revision VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (organisation_id, destination_id, route_fingerprint, stream, record_id) DO UPDATE
                 SET revision = max(outbox_local_revision.revision, excluded.revision)",
                params![
                    org.as_str(),
                    &job.destination_id,
                    &job.route_fingerprint,
                    rev.stream,
                    rev.record_id,
                    format!("{:020}", rev.revision)
                ],
            )
            .map_err(sql_err)?;
        }
        tx.commit().map_err(sql_err)
    }
}
