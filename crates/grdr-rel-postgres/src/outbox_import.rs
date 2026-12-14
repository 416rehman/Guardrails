// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use grdr_model::CodedError;
use grdr_ports::{
    OutboxConfigSnapshot, OutboxDeadLetterRow, OutboxDeliveryKey, OutboxDeliverySigner,
    OutboxDestinationRow, OutboxImportPort, OutboxRowCount, SingleCtx, dead_letter_destination,
    validate_dead_letter_batch, validate_dead_letter_export_bounds,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::PostgresRelationalStore;
use crate::jobs::{job_scope, strings};
use crate::outbox_seal::{OutboxSeal, protected_data_error};
use crate::wire::{MAX_WIRE_ROWS, WireStatement};

const SCHEDULE_SQL: &str = "INSERT INTO outbox_schedule (organisation_id) VALUES ($1)
    ON CONFLICT (organisation_id) DO NOTHING";
const PRUNE_DESTINATIONS_SQL: &str = "DELETE FROM outbox_destination WHERE organisation_id = $1
    AND destination_id NOT IN (SELECT jsonb_array_elements_text($2::jsonb))";
const PRUNE_DEAD_LETTERS_THROUGH_SQL: &str = "DELETE FROM outbox_dlq
    WHERE organisation_id = $1
      AND ($2::text IS NULL OR item_id COLLATE \"C\" > $2 COLLATE \"C\")
      AND item_id COLLATE \"C\" <= $3 COLLATE \"C\"
      AND item_id NOT IN (SELECT jsonb_array_elements_text($4::jsonb))";
const PRUNE_DEAD_LETTERS_TAIL_SQL: &str = "DELETE FROM outbox_dlq
    WHERE organisation_id = $1
      AND ($2::text IS NULL OR item_id COLLATE \"C\" > $2 COLLATE \"C\")
      AND item_id NOT IN (SELECT jsonb_array_elements_text($3::jsonb))";
const PRUNE_EGRESS_SQL: &str = "DELETE FROM outbox_org_egress WHERE organisation_id = $1";
const DESTINATION_SQL: &str = "INSERT INTO outbox_destination VALUES ($1, $2, $3)
    ON CONFLICT (organisation_id, destination_id) DO UPDATE SET spec_json = EXCLUDED.spec_json";
const DEAD_LETTER_SQL: &str =
    "INSERT INTO outbox_dlq (organisation_id, item_id, entry_json, dead_lettered_at_secs)
    VALUES ($1, $2, $3, $4::bigint)
    ON CONFLICT (organisation_id, item_id) DO UPDATE SET entry_json = EXCLUDED.entry_json,
        dead_lettered_at_secs = EXCLUDED.dead_lettered_at_secs";
const EGRESS_SQL: &str = "INSERT INTO outbox_org_egress VALUES ($1, $2)
    ON CONFLICT (organisation_id) DO UPDATE SET settings_json = EXCLUDED.settings_json";
const READ_DESTINATIONS_SQL: &str = "SELECT destination_id, spec_json FROM outbox_destination
    WHERE organisation_id = $1 ORDER BY destination_id COLLATE \"C\"";
const READ_DEAD_LETTERS_BATCH_SQL: &str = "WITH page AS (
    SELECT item_id, entry_json, dead_lettered_at_secs,
           SUM(octet_length(entry_json)) OVER (ORDER BY item_id COLLATE \"C\") AS running_bytes,
           ROW_NUMBER() OVER (ORDER BY item_id COLLATE \"C\") AS rn
    FROM outbox_dlq
    WHERE organisation_id = $1
      AND ($2::text IS NULL OR item_id COLLATE \"C\" > $2 COLLATE \"C\")
    ORDER BY item_id COLLATE \"C\"
    LIMIT $3::bigint
)
SELECT item_id, entry_json, dead_lettered_at_secs::text
FROM page
WHERE rn = 1 OR running_bytes <= $4::bigint
ORDER BY item_id COLLATE \"C\"";
const READ_EGRESS_SQL: &str =
    "SELECT settings_json FROM outbox_org_egress WHERE organisation_id = $1";
const COUNT_SQL: &str =
    "SELECT ((SELECT count(*) FROM outbox_destination WHERE organisation_id = $1)
    + (SELECT count(*) FROM outbox_dlq WHERE organisation_id = $1)
    + (SELECT count(*) FROM outbox_org_egress WHERE organisation_id = $1))::text";

/// The shared PostgreSQL outbox as an import target: rows are sealed under the cluster's
/// outbox key exactly as a cluster server seals them.
pub struct SealedOutboxImport {
    store: Arc<PostgresRelationalStore>,
    seal: OutboxSeal,
}

impl SealedOutboxImport {
    #[must_use]
    pub fn new(store: Arc<PostgresRelationalStore>, seal: OutboxSeal) -> Self {
        Self { store, seal }
    }
}

impl OutboxImportPort for SealedOutboxImport {
    fn import_outbox_config(
        &self,
        ctx: &SingleCtx,
        config: &OutboxConfigSnapshot,
    ) -> Result<(), CodedError> {
        config.validate().map_err(|row| row.into_coded_error())?;
        let org = ctx.organisation_id();
        let org_param = || org.as_str().to_owned();
        let ids: Vec<&str> = config
            .destinations
            .iter()
            .map(|row| row.destination_id.as_str())
            .collect();
        let mut statements = vec![
            WireStatement {
                sql: SCHEDULE_SQL,
                params: strings([org_param()]),
            },
            WireStatement {
                sql: PRUNE_DESTINATIONS_SQL,
                params: strings([org_param(), Value::from(ids).to_string()]),
            },
        ];
        for row in &config.destinations {
            let spec: Value = serde_json::from_str(&row.spec_json).map_err(|_| {
                grdr_ports::InvalidOutboxRow {
                    table: grdr_ports::OUTBOX_DESTINATION_TABLE,
                    id: row.destination_id.clone(),
                }
                .into_coded_error()
            })?;
            let stored = self.seal.seal_destination(org, spec)?;
            statements.push(WireStatement {
                sql: DESTINATION_SQL,
                params: strings([org_param(), row.destination_id.clone(), stored]),
            });
        }
        statements.push(match &config.egress_json {
            Some(egress) => WireStatement {
                sql: EGRESS_SQL,
                params: strings([org_param(), egress.clone()]),
            },
            None => WireStatement {
                sql: PRUNE_EGRESS_SQL,
                params: strings([org_param()]),
            },
        });
        self.store
            .execute_wire_statements(&job_scope(ctx)?, &statements)?;
        Ok(())
    }

    fn import_dead_letter_batch(
        &self,
        ctx: &SingleCtx,
        after_item_id: Option<&str>,
        rows: &[OutboxDeadLetterRow],
        is_final: bool,
    ) -> Result<(), CodedError> {
        validate_dead_letter_batch(after_item_id, rows, is_final)?;
        let org = ctx.organisation_id();
        let org_param = || org.as_str().to_owned();
        let after_param = after_item_id.map(str::to_owned);
        let ids_json = Value::from(
            rows.iter()
                .map(|row| row.item_id.as_str())
                .collect::<Vec<_>>(),
        )
        .to_string();
        let mut statements = Vec::with_capacity(rows.len().saturating_add(1));
        if is_final {
            statements.push(WireStatement {
                sql: PRUNE_DEAD_LETTERS_TAIL_SQL,
                params: vec![Some(org_param()), after_param, Some(ids_json)],
            });
        } else if let Some(last) = rows.last() {
            statements.push(WireStatement {
                sql: PRUNE_DEAD_LETTERS_THROUGH_SQL,
                params: vec![
                    Some(org_param()),
                    after_param,
                    Some(last.item_id.clone()),
                    Some(ids_json),
                ],
            });
        }
        for row in rows {
            let destination = dead_letter_destination(row).ok_or_else(|| {
                grdr_ports::InvalidOutboxRow {
                    table: grdr_ports::OUTBOX_DEAD_LETTER_TABLE,
                    id: row.item_id.clone(),
                }
                .into_coded_error()
            })?;
            let stored = self.seal.seal_dead_letter(
                org,
                &row.item_id,
                &destination,
                row.entry_json.as_bytes(),
            )?;
            statements.push(WireStatement {
                sql: DEAD_LETTER_SQL,
                params: strings([
                    org_param(),
                    row.item_id.clone(),
                    stored,
                    row.dead_lettered_at_secs.to_string(),
                ]),
            });
        }
        self.store
            .execute_wire_statements(&job_scope(ctx)?, &statements)?;
        Ok(())
    }

    fn export_outbox_config(&self, ctx: &SingleCtx) -> Result<OutboxConfigSnapshot, CodedError> {
        let org = ctx.organisation_id();
        let read = |sql: &'static str| WireStatement {
            sql,
            params: strings([org.as_str().to_owned()]),
        };
        let mut results = self.store.execute_wire_statements(
            &job_scope(ctx)?,
            &[read(READ_DESTINATIONS_SQL), read(READ_EGRESS_SQL)],
        )?;
        let egress = results.pop().unwrap_or_default();
        let destinations = results.pop().unwrap_or_default();
        let mut config = OutboxConfigSnapshot::default();
        for row in destinations {
            let [id, stored] = columns(row)?;
            let spec = self.seal.open_destination(org, &stored)?;
            let spec_json = serde_json::to_string(&spec).map_err(|_| protected_data_error())?;
            config.destinations.push(OutboxDestinationRow {
                destination_id: id,
                spec_json: Zeroizing::new(spec_json),
            });
        }
        config.egress_json = egress
            .into_iter()
            .next()
            .map(|row| columns::<1>(row).map(|[json]| json))
            .transpose()?;
        Ok(config)
    }

    fn export_dead_letter_batch(
        &self,
        ctx: &SingleCtx,
        after_item_id: Option<&str>,
        max_bytes: usize,
        max_rows: usize,
    ) -> Result<Vec<OutboxDeadLetterRow>, CodedError> {
        validate_dead_letter_export_bounds(max_bytes, max_rows)?;
        let org = ctx.organisation_id();
        let row_limit = max_rows.min(MAX_WIRE_ROWS.saturating_sub(1));
        let row_limit_param = i64::try_from(row_limit).unwrap_or(i64::MAX).to_string();
        let byte_limit_param = i64::try_from(max_bytes).unwrap_or(i64::MAX).to_string();
        let mut results = self.store.execute_wire_statements(
            &job_scope(ctx)?,
            &[WireStatement {
                sql: READ_DEAD_LETTERS_BATCH_SQL,
                params: vec![
                    Some(org.as_str().to_owned()),
                    after_item_id.map(str::to_owned),
                    Some(row_limit_param),
                    Some(byte_limit_param),
                ],
            }],
        )?;
        let raw_rows = results.pop().unwrap_or_default();
        let mut out = Vec::with_capacity(raw_rows.len());
        for row in raw_rows {
            let [item_id, stored, at] = columns(row)?;
            let opened = self.seal.open_dead_letter(org, &stored)?;
            if opened.item_id != item_id {
                return Err(protected_data_error());
            }
            let entry_json = String::from_utf8(opened.entry_json.to_vec())
                .map_err(|_| protected_data_error())?;
            out.push(OutboxDeadLetterRow {
                item_id,
                entry_json: Zeroizing::new(entry_json),
                dead_lettered_at_secs: at.parse().map_err(|_| protected_data_error())?,
            });
        }
        Ok(out)
    }

    fn delivery_signer(&self) -> Result<OutboxDeliveryKey, CodedError> {
        let sealed = self
            .store
            .outbox_signing_seed(&self.seal.seal_new_signer()?)?;
        Ok(match self.seal.open_signer(&sealed) {
            Ok(signer) => OutboxDeliveryKey::Opened(OutboxDeliverySigner {
                key_id: signer.key_id().to_owned(),
                public_key_b64: signer.public_key_b64(),
            }),
            Err(_) => OutboxDeliveryKey::SealedByAnotherKey,
        })
    }
}

impl OutboxRowCount for SealedOutboxImport {
    fn count_outbox_rows(&self, ctx: &SingleCtx) -> Result<usize, CodedError> {
        self.store.count_outbox_rows(ctx)
    }
}

impl OutboxRowCount for PostgresRelationalStore {
    fn count_outbox_rows(&self, ctx: &SingleCtx) -> Result<usize, CodedError> {
        let rows = self.execute_wire_statements(
            &job_scope(ctx)?,
            &[WireStatement {
                sql: COUNT_SQL,
                params: strings([ctx.organisation_id().as_str().to_owned()]),
            }],
        )?;
        let [count] = rows
            .into_iter()
            .next()
            .and_then(|rows| rows.into_iter().next())
            .map(columns::<1>)
            .ok_or_else(protected_data_error)??;
        count.parse().map_err(|_| protected_data_error())
    }
}

fn columns<const N: usize>(row: Vec<Option<String>>) -> Result<[String; N], CodedError> {
    let values: Vec<String> = row
        .into_iter()
        .map(|v| v.ok_or_else(protected_data_error))
        .collect::<Result<_, _>>()?;
    values.try_into().map_err(|_| protected_data_error())
}
