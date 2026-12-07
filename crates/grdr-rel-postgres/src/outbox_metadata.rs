// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use grdr_model::CodedError;
use grdr_ports::{FencingToken, OrgId, SingleCtx};

use crate::PostgresRelationalStore;
use crate::jobs::{job_scope, strings};
use crate::outbox::required_column;
use crate::outbox_seal::OutboxSeal;
use crate::store::decode_json;
use crate::wire::WireStatement;

#[derive(serde::Deserialize)]
pub struct OutboxCircuitRow {
    pub now_ms: i64,
    pub version: i64,
    pub circuit: Option<serde_json::Value>,
}

#[derive(Clone, Copy)]
pub enum OutboxMetadataKind {
    Destination,
    OrganisationEgress,
}

pub enum OutboxMetadata<'a> {
    Destination {
        id: &'a str,
        json: &'a str,
    },
    OrganisationEgress {
        json: &'a str,
    },
    LastError {
        destination: &'a str,
        reason: &'a str,
    },
}

#[derive(serde::Deserialize)]
pub struct OutboxDestinationStatus {
    pub configured: bool,
    pub paused: bool,
    pub queued: usize,
    pub delivered: u64,
    pub last_delivery_at_ms: Option<i64>,
    pub dead_lettered: usize,
    pub last_error: Option<String>,
}

impl PostgresRelationalStore {
    pub fn outbox_circuit(
        &self,
        ctx: &SingleCtx,
        destination: &str,
    ) -> Result<OutboxCircuitRow, CodedError> {
        self.statement_json(
            &job_scope(ctx)?,
            "SELECT jsonb_build_object('now_ms', floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint,
                 'version', COALESCE(c.version, 0), 'circuit', c.circuit)::text
             FROM (VALUES ($1::text, $2::text)) k(org, dest) LEFT JOIN outbox_circuit c
             ON c.organisation_id = k.org AND c.destination_id = k.dest",
            strings([ctx.organisation_id().as_str().into(), destination.into()]),
        )?.ok_or_else(|| CodedError::new(grdr_ports::CODE_JOBS_IO,
            "The delivery circuit could not be read.", "Check the outbox relational store."))
    }

    pub fn update_outbox_circuit(
        &self,
        ctx: &SingleCtx,
        destination: &str,
        job_id: &str,
        fence: FencingToken,
        version: i64,
        circuit: &str,
    ) -> Result<bool, CodedError> {
        self.statement_json::<i64>(
            &job_scope(ctx)?,
            "WITH claimed AS (
                 SELECT 1 FROM grdr_job WHERE organisation_id = $1 AND kind = $6 AND id = $7 AND fence = $3::bigint
                 AND lease_expires_at_ms > floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
                 FOR UPDATE
             )
             INSERT INTO outbox_circuit (organisation_id, destination_id, version, circuit)
             SELECT $1, $2, $4::bigint + 1, $5::jsonb FROM claimed
             ON CONFLICT (organisation_id, destination_id) DO UPDATE
                 SET version = EXCLUDED.version, circuit = EXCLUDED.circuit
                 WHERE outbox_circuit.version = $4::bigint
             RETURNING version::text",
            strings([
                ctx.organisation_id().as_str().into(), destination.into(), fence.value().to_string(),
                version.to_string(), circuit.into(), format!("{}.{}", crate::OUTBOX_JOB_KIND, destination), job_id.into(),
            ]),
        ).map(|version| version.is_some())
    }

    /// The cluster's delivery signing key: the one `grdr_delivery_key` holds, or a new one
    /// stored there when it holds none. Fails when `seal` cannot open the stored key.
    pub fn outbox_delivery_signer(&self, seal: &OutboxSeal) -> Result<SigningKeypair, CodedError> {
        seal.open_signer(&self.outbox_signing_seed(&seal.seal_new_signer()?)?)
    }

    /// Stores `sealed` as the delivery signing key unless one is stored, and returns the
    /// stored one.
    pub(crate) fn outbox_signing_seed(&self, sealed: &str) -> Result<String, CodedError> {
        self.execute_wire_statements(
            &[],
            &[
                WireStatement {
                    sql: "INSERT INTO grdr_delivery_key VALUES (true, $1) ON CONFLICT DO NOTHING",
                    params: strings([sealed.into()]),
                },
                WireStatement {
                    sql: "SELECT sealed_seed FROM grdr_delivery_key WHERE singleton",
                    params: Vec::new(),
                },
            ],
        )?
        .pop()
        .and_then(|mut rows| rows.pop())
        .map(required_column)
        .transpose()?
        .ok_or_else(|| {
            CodedError::new(
                grdr_ports::CODE_JOBS_IO,
                "The delivery encryption key could not be verified.",
                "Check the outbox relational store.",
            )
        })
    }

    pub fn outbox_destination(
        &self,
        ctx: &SingleCtx,
        destination: &str,
    ) -> Result<Option<String>, CodedError> {
        self.statement_json(
            &job_scope(ctx)?,
            "SELECT to_jsonb(spec_json)::text FROM outbox_destination WHERE organisation_id = $1 AND destination_id = $2",
            strings([ctx.organisation_id().as_str().into(), destination.into()]),
        )
    }

    pub fn outbox_destination_status(
        &self,
        ctx: &SingleCtx,
        destination: &str,
        job_kind: &str,
    ) -> Result<Option<OutboxDestinationStatus>, CodedError> {
        self.statement_json(
            &job_scope(ctx)?,
            "SELECT to_jsonb(s)::text FROM (SELECT
                 EXISTS (SELECT 1 FROM outbox_destination WHERE organisation_id = $1 AND destination_id = $2) AS configured,
                 COALESCE((SELECT (spec_json::jsonb->>'paused')::boolean FROM outbox_destination
                    WHERE organisation_id = $1 AND destination_id = $2), false) AS paused,
                 (SELECT count(*) FROM grdr_job WHERE organisation_id = $1 AND kind = $3
                    AND state->>'state' IN ('queued', 'running')) AS queued,
                 (SELECT count(*) FROM outbox_dlq WHERE organisation_id = $1
                    AND entry_json::jsonb->>'destination_id' = $2) AS dead_lettered,
                 COALESCE((SELECT delivered_count FROM outbox_delivery_stats WHERE organisation_id = $1 AND destination_id = $2), 0) AS delivered,
                 (SELECT last_delivery_at_ms FROM outbox_delivery_stats WHERE organisation_id = $1 AND destination_id = $2) AS last_delivery_at_ms,
                 (SELECT last_error FROM outbox_delivery_stats WHERE organisation_id = $1 AND destination_id = $2) AS last_error
             ) AS s",
             strings([ctx.organisation_id().as_str().into(), destination.into(), job_kind.into()]),
        )
    }

    pub fn outbox_dead_letters(&self, ctx: &SingleCtx) -> Result<Vec<String>, CodedError> {
        self.statement_rows(
            &job_scope(ctx)?,
            "SELECT entry_json FROM outbox_dlq WHERE organisation_id = $1 ORDER BY dead_lettered_at_secs, item_id",
            strings([ctx.organisation_id().as_str().into()]),
        )?.into_iter().map(required_column).collect()
    }

    pub fn save_outbox_metadata(
        &self,
        ctx: &SingleCtx,
        metadata: OutboxMetadata<'_>,
    ) -> Result<(), CodedError> {
        let scope = job_scope(ctx)?;
        let org = ctx.organisation_id().as_str();
        let (sql, params) = match metadata {
            OutboxMetadata::Destination { id, json } => (
                "INSERT INTO outbox_destination VALUES ($1, $2, $3)
                 ON CONFLICT (organisation_id, destination_id) DO UPDATE SET spec_json = EXCLUDED.spec_json",
                strings([org.into(), id.into(), json.into()]),
            ),
            OutboxMetadata::OrganisationEgress { json } => (
                "INSERT INTO outbox_org_egress VALUES ($1, $2)
                 ON CONFLICT (organisation_id) DO UPDATE SET settings_json = EXCLUDED.settings_json",
                strings([org.into(), json.into()]),
            ),
            OutboxMetadata::LastError { destination, reason } => (
                "INSERT INTO outbox_delivery_stats (organisation_id, destination_id, last_error)
                 VALUES ($1, $2, $3) ON CONFLICT (organisation_id, destination_id)
                 DO UPDATE SET last_error = EXCLUDED.last_error",
                strings([org.into(), destination.into(), reason.into()]),
            ),
        };
        self.execute_wire_statements(
            &scope,
            &[
                WireStatement {
                    sql: "INSERT INTO outbox_schedule (organisation_id) VALUES ($1)
                        ON CONFLICT (organisation_id) DO NOTHING",
                    params: strings([org.into()]),
                },
                WireStatement { sql, params },
            ],
        )?;
        Ok(())
    }

    pub fn outbox_organisations(&self) -> Result<Vec<OrgId>, CodedError> {
        self.statement_rows(
            &[],
            "SELECT organisation_id FROM outbox_schedule ORDER BY organisation_id",
            Vec::new(),
        )?
        .into_iter()
        .map(|row| OrgId::new(required_column(row)?))
        .collect()
    }

    pub fn outbox_metadata(
        &self,
        ctx: &SingleCtx,
        kind: OutboxMetadataKind,
    ) -> Result<Vec<String>, CodedError> {
        let sql = match kind {
            OutboxMetadataKind::Destination => {
                "SELECT spec_json FROM outbox_destination WHERE organisation_id = $1 ORDER BY destination_id"
            }
            OutboxMetadataKind::OrganisationEgress => {
                "SELECT settings_json FROM outbox_org_egress WHERE organisation_id = $1"
            }
        };
        self.statement_rows(
            &job_scope(ctx)?,
            sql,
            strings([ctx.organisation_id().as_str().into()]),
        )?
        .into_iter()
        .map(required_column)
        .collect()
    }

    pub fn outbox_dead_letter(
        &self,
        ctx: &SingleCtx,
        id: &str,
    ) -> Result<Option<String>, CodedError> {
        self.statement_json(
            &job_scope(ctx)?,
            "SELECT to_jsonb(entry_json)::text FROM outbox_dlq WHERE organisation_id = $1 AND item_id = $2",
            strings([ctx.organisation_id().as_str().into(), id.into()]),
        )
    }

    pub fn outbox_stream_cursor(
        &self,
        ctx: &SingleCtx,
        destination: &str,
        stream: &str,
    ) -> Result<Option<u64>, CodedError> {
        self.statement_rows(
            &job_scope(ctx)?,
            "SELECT sequence::text FROM outbox_stream_cursor
             WHERE organisation_id = $1 AND destination_id = $2 AND stream = $3",
            strings([
                ctx.organisation_id().as_str().into(),
                destination.into(),
                stream.into(),
            ]),
        )?
        .into_iter()
        .next()
        .map(|row| decode_json(&required_column(row)?))
        .transpose()
    }
}
