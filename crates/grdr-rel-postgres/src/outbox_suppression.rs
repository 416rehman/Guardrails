// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{CODE_JOBS_IO, SingleCtx};

use crate::PostgresRelationalStore;
use crate::jobs::{job_scope, strings};

/// One address an organisation has stopped mailing, as the shared store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxSuppressedAddress {
    pub address: String,
    pub reason: String,
    pub suppressed_at_ms: i64,
}

impl PostgresRelationalStore {
    pub fn suppress_outbox_address(
        &self,
        ctx: &SingleCtx,
        address: &str,
        reason: &str,
        suppressed_at_ms: i64,
    ) -> Result<(), CodedError> {
        self.statement_rows(
            &job_scope(ctx)?,
            "INSERT INTO outbox_suppressed_address (organisation_id, address, reason, suppressed_at_ms)
             VALUES ($1, $2, $3, $4::bigint)
             ON CONFLICT (organisation_id, address) DO UPDATE SET reason = EXCLUDED.reason",
            strings([
                ctx.organisation_id().as_str().into(),
                address.into(),
                reason.into(),
                suppressed_at_ms.to_string(),
            ]),
        )
        .map(drop)
    }

    pub fn outbox_address_suppressed(
        &self,
        ctx: &SingleCtx,
        address: &str,
    ) -> Result<bool, CodedError> {
        Ok(!self
            .statement_rows(
                &job_scope(ctx)?,
                "SELECT address FROM outbox_suppressed_address WHERE organisation_id = $1 AND address = $2",
                strings([ctx.organisation_id().as_str().into(), address.into()]),
            )?
            .is_empty())
    }

    pub fn outbox_suppressed_addresses(
        &self,
        ctx: &SingleCtx,
    ) -> Result<Vec<OutboxSuppressedAddress>, CodedError> {
        self.statement_rows(
            &job_scope(ctx)?,
            "SELECT address, reason, suppressed_at_ms::text FROM outbox_suppressed_address
             WHERE organisation_id = $1 ORDER BY address COLLATE \"C\"",
            strings([ctx.organisation_id().as_str().into()]),
        )?
        .into_iter()
        .map(suppressed_address)
        .collect()
    }

    /// Re-inserts a row after a failed audit without overwriting a newer bounce or complaint.
    pub fn restore_outbox_suppressed_address(
        &self,
        ctx: &SingleCtx,
        address: &str,
        reason: &str,
        suppressed_at_ms: i64,
    ) -> Result<(), CodedError> {
        self.statement_rows(
            &job_scope(ctx)?,
            "INSERT INTO outbox_suppressed_address (organisation_id, address, reason, suppressed_at_ms)
             VALUES ($1, $2, $3, $4::bigint)
             ON CONFLICT (organisation_id, address) DO NOTHING",
            strings([
                ctx.organisation_id().as_str().into(),
                address.into(),
                reason.into(),
                suppressed_at_ms.to_string(),
            ]),
        )
        .map(drop)
    }

    /// Removes `address` from the organisation's list, and returns the removed row if it was on it.
    pub fn clear_outbox_suppressed_address(
        &self,
        ctx: &SingleCtx,
        address: &str,
    ) -> Result<Option<OutboxSuppressedAddress>, CodedError> {
        self.statement_rows(
            &job_scope(ctx)?,
            "DELETE FROM outbox_suppressed_address WHERE organisation_id = $1 AND address = $2
             RETURNING address, reason, suppressed_at_ms::text",
            strings([ctx.organisation_id().as_str().into(), address.into()]),
        )?
        .into_iter()
        .next()
        .map(suppressed_address)
        .transpose()
    }
}

fn suppressed_address(row: Vec<Option<String>>) -> Result<OutboxSuppressedAddress, CodedError> {
    let [Some(address), Some(reason), Some(suppressed_at)] =
        <[Option<String>; 3]>::try_from(row).map_err(|_| unreadable_row())?
    else {
        return Err(unreadable_row());
    };
    Ok(OutboxSuppressedAddress {
        address,
        reason,
        suppressed_at_ms: suppressed_at.parse().map_err(|_| unreadable_row())?,
    })
}

fn unreadable_row() -> CodedError {
    CodedError::new(
        CODE_JOBS_IO,
        "A suppressed address row could not be read.",
        "Inspect the relational store schema.",
    )
}
