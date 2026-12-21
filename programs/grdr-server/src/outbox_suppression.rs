// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use grdr_integrations::IntegrationError;
use grdr_integrations::mailer::MailDeliveryReceipt;
use grdr_integrations::suppression::{SuppressionList, SuppressionReason, normalise_address};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{OrgId, SingleCtx};
use jiff::Timestamp;
use rusqlite::{OptionalExtension as _, params};

use super::OutboxWorker;
use super::store::{OutboxStore, sql_err};

/// An address an organisation has stopped mailing, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SuppressedAddress {
    pub(crate) address: String,
    pub(crate) reason: SuppressionReason,
    pub(crate) suppressed_at: Timestamp,
}

/// One organisation's view of the stored suppression list, the list its SMTP deliveries use.
struct OrgSuppressionList {
    org: OrgId,
    store: Arc<OutboxStore>,
}

impl SuppressionList for OrgSuppressionList {
    fn is_suppressed(&self, email: &str) -> Result<bool, IntegrationError> {
        self.store
            .is_address_suppressed(&self.org, &normalise_address(email))
            .map_err(unavailable)
    }

    fn record_receipt(&self, receipt: &MailDeliveryReceipt) -> Result<(), IntegrationError> {
        let Some(reason) = SuppressionReason::of_status(receipt.delivery_status) else {
            return Ok(());
        };
        self.store
            .suppress_address(
                &self.org,
                &normalise_address(&receipt.recipient),
                reason,
                Timestamp::now(),
            )
            .map_err(unavailable)
    }
}

fn unavailable(err: CodedError) -> IntegrationError {
    IntegrationError::Transient(format!(
        "{}: the organisation's suppression list is unavailable",
        err.code
    ))
}

fn unreadable_row() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "A stored suppressed address could not be read.",
        "Inspect the outbox store.",
    )
}

fn stored_address(
    address: String,
    reason: &str,
    suppressed_at_ms: i64,
) -> Result<SuppressedAddress, CodedError> {
    Ok(SuppressedAddress {
        address,
        reason: SuppressionReason::parse(reason).ok_or_else(unreadable_row)?,
        suppressed_at: Timestamp::from_millisecond(suppressed_at_ms)
            .map_err(|_| unreadable_row())?,
    })
}

impl OutboxStore {
    pub(super) fn suppress_address(
        &self,
        org: &OrgId,
        address: &str,
        reason: SuppressionReason,
        at: Timestamp,
    ) -> Result<(), CodedError> {
        if let Some(pg) = self.postgres() {
            return pg.suppress_outbox_address(
                &SingleCtx::new(org.clone()),
                address,
                reason.as_str(),
                at.as_millisecond(),
            );
        }
        self.bind_organisation(org)?;
        self.lock()?
            .execute(
                "INSERT INTO outbox_suppressed_address (organisation_id, address, reason, suppressed_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(organisation_id, address) DO UPDATE SET reason = excluded.reason",
                params![org.as_str(), address, reason.as_str(), at.as_millisecond()],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    pub(super) fn is_address_suppressed(
        &self,
        org: &OrgId,
        address: &str,
    ) -> Result<bool, CodedError> {
        if let Some(pg) = self.postgres() {
            return pg.outbox_address_suppressed(&SingleCtx::new(org.clone()), address);
        }
        self.lock()?
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM outbox_suppressed_address
                 WHERE organisation_id = ?1 AND address = ?2)",
                params![org.as_str(), address],
                |row| row.get(0),
            )
            .map_err(sql_err)
    }

    pub(super) fn suppressed_addresses(
        &self,
        org: &OrgId,
    ) -> Result<Vec<SuppressedAddress>, CodedError> {
        if let Some(pg) = self.postgres() {
            return pg
                .outbox_suppressed_addresses(&SingleCtx::new(org.clone()))?
                .into_iter()
                .map(|row| stored_address(row.address, &row.reason, row.suppressed_at_ms))
                .collect();
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT address, reason, suppressed_at_ms FROM outbox_suppressed_address
                 WHERE organisation_id = ?1 ORDER BY address",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([org.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(sql_err)?;
        rows.map(|row| {
            let (address, reason, at_ms) = row.map_err(sql_err)?;
            stored_address(address, &reason, at_ms)
        })
        .collect()
    }

    pub(super) fn restore_address(
        &self,
        org: &OrgId,
        address: &str,
        reason: SuppressionReason,
        at: Timestamp,
    ) -> Result<(), CodedError> {
        if let Some(pg) = self.postgres() {
            return pg.restore_outbox_suppressed_address(
                &SingleCtx::new(org.clone()),
                address,
                reason.as_str(),
                at.as_millisecond(),
            );
        }
        self.bind_organisation(org)?;
        self.lock()?
            .execute(
                "INSERT INTO outbox_suppressed_address (organisation_id, address, reason, suppressed_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(organisation_id, address) DO NOTHING",
                params![org.as_str(), address, reason.as_str(), at.as_millisecond()],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    pub(super) fn clear_suppressed_address(
        &self,
        org: &OrgId,
        address: &str,
    ) -> Result<Option<SuppressedAddress>, CodedError> {
        if let Some(pg) = self.postgres() {
            return pg
                .clear_outbox_suppressed_address(&SingleCtx::new(org.clone()), address)?
                .map(|row| stored_address(row.address, &row.reason, row.suppressed_at_ms))
                .transpose();
        }
        let row = self
            .lock()?
            .query_row(
                "DELETE FROM outbox_suppressed_address
                 WHERE organisation_id = ?1 AND address = ?2
                 RETURNING address, reason, suppressed_at_ms",
                params![org.as_str(), address],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(sql_err)?;
        row.map(|(address, reason, at_ms)| stored_address(address, &reason, at_ms))
            .transpose()
    }
}

impl OutboxWorker {
    /// The list `org`'s email deliveries check and record bounces in.
    pub(crate) fn suppression_list(&self, org: &OrgId) -> Arc<dyn SuppressionList> {
        Arc::new(OrgSuppressionList {
            org: org.clone(),
            store: Arc::clone(&self.store),
        })
    }

    pub(crate) fn restore_suppressed_address(
        &self,
        org: &OrgId,
        entry: &SuppressedAddress,
    ) -> Result<(), CodedError> {
        self.store
            .restore_address(org, &entry.address, entry.reason, entry.suppressed_at)
    }

    pub(crate) fn list_suppressed_addresses(
        &self,
        org: &OrgId,
    ) -> Result<Vec<SuppressedAddress>, CodedError> {
        self.store.suppressed_addresses(org)
    }

    /// Takes `address` off `org`'s list so mail to it is tried again, returning the deleted row.
    pub(crate) fn clear_suppressed_address(
        &self,
        org: &OrgId,
        address: &str,
    ) -> Result<Option<SuppressedAddress>, CodedError> {
        self.store
            .clear_suppressed_address(org, &normalise_address(address))
    }
}

#[cfg(test)]
#[path = "outbox_suppression_tests.rs"]
mod tests;
