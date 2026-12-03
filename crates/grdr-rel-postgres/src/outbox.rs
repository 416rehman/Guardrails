// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{CODE_JOBS_IO, FencingToken, JobEnqueueRequest, JobRecord, SingleCtx};
use serde::{Deserialize, Serialize};

use crate::PostgresRelationalStore;
use crate::jobs::{OUTBOX_KIND_PREFIX, job_scope, stale_fence, strings};
use crate::store::{decode_json, encode_json};
use crate::wire::WireStatement;

const DESTINATION_LOCK: &str = "SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array($1::text, $2::text)::text, 0))";
const RETENTION_LOCK: &str =
    "SELECT pg_advisory_xact_lock(hashtext('grdr.outbox.retention'), hashtext($1))";
const DELIVERY_LOCK: &str =
    "SELECT pg_advisory_xact_lock_shared(hashtext('grdr.outbox.retention'), hashtext($1))";
const ADVANCE_CURSORS: &str = include_str!("outbox_advance_cursors.sql");

pub const OUTBOX_JOB_KIND: &str = "outbox.deliver";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OutboxRecordRevision {
    pub stream: String,
    pub record_id: String,
    pub revision: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OutboxEnqueue {
    Enqueued(String),
    AlreadyExists(String),
}

pub struct OutboxSettlement<'a> {
    pub destination: &'a str,
    pub route_fingerprint: &'a str,
    pub job_id: &'a str,
    pub fence: FencingToken,
    pub dedup_ttl_ms: i64,
    pub outcome: OutboxFinalState<'a>,
}

pub enum OutboxFinalState<'a> {
    Delivered(&'a [OutboxRecordRevision]),
    Superseded,
    DeadLetter { json: &'a str, reason: &'a str },
    Rejected { reason: &'a str },
}

impl PostgresRelationalStore {
    pub fn enqueue_outbox(
        &self,
        ctx: &SingleCtx,
        req: &JobEnqueueRequest,
        dest: &str,
        max_items: usize,
        records: &[OutboxRecordRevision],
    ) -> Result<OutboxEnqueue, CodedError> {
        self.enqueue_delivery(ctx, req, dest, max_items, records, None)
    }

    pub fn replay_outbox_dead_letter(
        &self,
        ctx: &SingleCtx,
        req: &JobEnqueueRequest,
        dest: &str,
        max_items: usize,
        records: &[OutboxRecordRevision],
        dead_letter: &str,
    ) -> Result<OutboxEnqueue, CodedError> {
        self.enqueue_delivery(ctx, req, dest, max_items, records, Some(dead_letter))
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_delivery(
        &self,
        ctx: &SingleCtx,
        req: &JobEnqueueRequest,
        dest: &str,
        max_items: usize,
        records: &[OutboxRecordRevision],
        dead_letter: Option<&str>,
    ) -> Result<OutboxEnqueue, CodedError> {
        if req.kind.strip_prefix(OUTBOX_KIND_PREFIX) != Some(dest) {
            return Err(invalid_destination());
        }
        let (_, mut params) = Self::enqueue_params(ctx, req)?;
        params.extend(strings([
            dest.into(),
            max_items.to_string(),
            encode_json(&records)?,
        ]));
        params.push(dead_letter.map(str::to_owned));
        let rows = self.outbox_transaction(
            ctx,
            dest,
            [WireStatement {
                sql: include_str!("outbox_enqueue.sql"),
                params,
            }],
        )?;
        match rows.first().map(Vec::as_slice) {
            Some([Some(id), Some(state)]) if state == "new" => {
                Ok(OutboxEnqueue::Enqueued(id.clone()))
            }
            Some([Some(id), Some(state)]) if state == "known" => {
                Ok(OutboxEnqueue::AlreadyExists(id.clone()))
            }
            Some([None, Some(state)]) if state == "missing" => Err(CodedError::new(
                grdr_ports::CODE_JOBS_NOT_FOUND,
                "The archived delivery no longer exists.",
                "Refresh the dead-letter list.",
            )),
            _ => Err(CodedError::new(
                CODE_JOBS_IO,
                "The destination's outbox queue is full.",
                "Wait for queued deliveries to drain or fix the destination.",
            )),
        }
    }

    pub fn claim_outbox(
        &self,
        ctx: &SingleCtx,
        dest: &str,
        kind: &str,
        holder: &str,
        ttl_ms: i64,
    ) -> Result<Option<JobRecord>, CodedError> {
        if kind.strip_prefix(OUTBOX_KIND_PREFIX) != Some(dest) {
            return Err(invalid_destination());
        }
        let rows = self.outbox_transaction(
            ctx,
            dest,
            [WireStatement {
                sql: include_str!("job_claim.sql"),
                params: vec![
                    Some(ctx.organisation_id().as_str().into()),
                    Some(crate::wire_codec::format_pg_text_array(&[kind.into()])),
                    Some(holder.into()),
                    None,
                    Some(ttl_ms.max(1).to_string()),
                    Some(OUTBOX_KIND_PREFIX.into()),
                    Some(true.to_string()),
                ],
            }],
        )?;
        rows.into_iter()
            .next()
            .map(|row| decode_json(&required_column(row)?))
            .transpose()
    }

    pub fn reschedule_outbox_after(
        &self,
        ctx: &SingleCtx,
        id: &str,
        fence: FencingToken,
        payload: &str,
        delay_ms: i64,
    ) -> Result<(), CodedError> {
        self.reschedule_claim(ctx, id, fence, payload, delay_ms, None)
    }

    pub fn settle_outbox(
        &self,
        ctx: &SingleCtx,
        settlement: OutboxSettlement<'_>,
    ) -> Result<(), CodedError> {
        let (state, delivered, archive, reason) = match settlement.outcome {
            OutboxFinalState::Delivered(records) => ("delivered", records, None, None),
            OutboxFinalState::Superseded => ("superseded", &[][..], None, None),
            OutboxFinalState::DeadLetter { json, reason } => {
                ("dead_letter", &[][..], Some(json), Some(reason))
            }
            OutboxFinalState::Rejected { reason } => ("rejected", &[][..], None, Some(reason)),
        };
        let mut params = strings([
            ctx.organisation_id().as_str().into(),
            settlement.job_id.into(),
            settlement.fence.value().to_string(),
            settlement.destination.into(),
            settlement.dedup_ttl_ms.max(1).to_string(),
        ]);
        params.push(archive.map(str::to_owned));
        params.push(Some(encode_json(&delivered)?));
        params.push(reason.map(str::to_owned));
        params.push(Some(settlement.route_fingerprint.into()));
        params.push(Some(format!(
            "{OUTBOX_JOB_KIND}.{}",
            settlement.destination
        )));
        params.push(Some(state.into()));
        if self
            .outbox_transaction(
                ctx,
                settlement.destination,
                [
                    WireStatement {
                        sql: include_str!("outbox_finish.sql"),
                        params,
                    },
                    WireStatement {
                        sql: ADVANCE_CURSORS,
                        params: strings([
                            ctx.organisation_id().as_str().into(),
                            settlement.destination.into(),
                        ]),
                    },
                ],
            )?
            .is_empty()
        {
            return Err(stale_fence());
        }
        Ok(())
    }

    pub fn prune_outbox(&self, ctx: &SingleCtx, retention_secs: i64) -> Result<(), CodedError> {
        let org = ctx.organisation_id().as_str();
        self.execute_wire_statements(
            &job_scope(ctx)?,
            &[
                WireStatement {
                    sql: RETENTION_LOCK,
                    params: strings([org.into()]),
                },
                WireStatement {
                    sql: include_str!("outbox_prune.sql"),
                    params: strings([org.into(), retention_secs.max(0).to_string()]),
                },
                WireStatement {
                    sql: ADVANCE_CURSORS,
                    params: vec![Some(org.into()), None],
                },
            ],
        )?;
        Ok(())
    }

    pub fn outbox_acknowledged_revisions(
        &self,
        ctx: &SingleCtx,
        destination: &str,
        route_fingerprint: &str,
        job_id: &str,
    ) -> Result<Vec<OutboxRecordRevision>, CodedError> {
        self.statement_rows(
            &job_scope(ctx)?,
            "SELECT to_jsonb(r)::text FROM outbox_record_revision r
             JOIN outbox_job_record j USING (organisation_id, destination_id, stream, record_id)
             WHERE j.organisation_id = $1 AND j.destination_id = $2 AND j.job_id = $3
               AND r.route_fingerprint = $4",
            strings([
                ctx.organisation_id().as_str().into(),
                destination.into(),
                job_id.into(),
                route_fingerprint.into(),
            ]),
        )?
        .into_iter()
        .map(|row| decode_json(&required_column(row)?))
        .collect()
    }

    fn outbox_transaction<'statement>(
        &self,
        ctx: &SingleCtx,
        destination: &str,
        statements: impl IntoIterator<Item = WireStatement<'statement>>,
    ) -> Result<Vec<Vec<Option<String>>>, CodedError> {
        let org = ctx.organisation_id().as_str();
        // Retention can unblock a cursor. Serialize it with delivery changes in the same organisation.
        let locks = [
            WireStatement {
                sql: DELIVERY_LOCK,
                params: strings([org.into()]),
            },
            WireStatement {
                sql: DESTINATION_LOCK,
                params: strings([org.into(), destination.into()]),
            },
        ];
        let lock_count = locks.len();
        let statements: Vec<_> = locks.into_iter().chain(statements).collect();
        let rows = self.execute_wire_statements(&job_scope(ctx)?, &statements)?;
        Ok(rows.into_iter().nth(lock_count).unwrap_or_default())
    }
}

pub(crate) fn required_column(mut row: Vec<Option<String>>) -> Result<String, CodedError> {
    row.pop().flatten().ok_or_else(|| {
        CodedError::new(
            CODE_JOBS_IO,
            "An outbox database field is missing.",
            "Inspect the relational store schema.",
        )
    })
}

fn invalid_destination() -> CodedError {
    CodedError::new(
        grdr_ports::CODE_JOBS_INVALID_STATE,
        "The delivery job kind does not match its destination.",
        "Use the outbox destination's job kind.",
    )
}
