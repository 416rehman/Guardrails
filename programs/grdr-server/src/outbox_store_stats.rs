// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{OrgId, SingleCtx};
use grdr_rel_postgres::OutboxMetadata;
use rusqlite::{OptionalExtension, params};

use super::{OutboxStore, resolve_org_id, sql_err};

type DeliveryStatRow = (OrgId, String, u64, Option<String>);

impl OutboxStore {
    pub fn record_delivery_success(
        &self,
        org_id: &OrgId,
        dest_id: &str,
        now: jiff::Timestamp,
    ) -> Result<(), CodedError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO outbox_delivery_stats (organisation_id, destination_id, delivered_count, last_delivery_at_ms, last_error)
             VALUES (?1, ?2, 1, ?3, NULL)
             ON CONFLICT(organisation_id, destination_id) DO UPDATE SET
               delivered_count = delivered_count + 1,
               last_delivery_at_ms = excluded.last_delivery_at_ms,
               last_error = NULL",
            params![org_id.as_str(), dest_id, now.as_millisecond()],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    pub(in crate::store::surfaces_exports::outbox) fn local_last_delivery_at(
        &self,
        org_id: &OrgId,
        dest_id: &str,
    ) -> Result<Option<jiff::Timestamp>, CodedError> {
        let millis: Option<Option<i64>> = self.lock()?.query_row(
            "SELECT last_delivery_at_ms FROM outbox_delivery_stats WHERE organisation_id = ?1 AND destination_id = ?2",
            params![org_id.as_str(), dest_id],
            |row| row.get(0),
        ).optional().map_err(sql_err)?;
        millis
            .flatten()
            .map(jiff::Timestamp::from_millisecond)
            .transpose()
            .map_err(sql_err)
    }

    pub fn record_last_error(
        &self,
        org_id: &OrgId,
        dest_id: &str,
        err: &str,
    ) -> Result<(), CodedError> {
        if let Some(pg) = self.postgres() {
            return pg.save_outbox_metadata(
                &SingleCtx::new(org_id.clone()),
                OutboxMetadata::LastError {
                    destination: dest_id,
                    reason: err,
                },
            );
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO outbox_delivery_stats (organisation_id, destination_id, delivered_count, last_error)
             VALUES (?1, ?2, 0, ?3)
             ON CONFLICT(organisation_id, destination_id) DO UPDATE SET last_error = excluded.last_error",
            params![org_id.as_str(), dest_id, err],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    pub fn load_delivery_stats(&self) -> Result<Vec<DeliveryStatRow>, CodedError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT organisation_id, destination_id, delivered_count, last_error
                 FROM outbox_delivery_stats",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (org_raw, dest_id, count_i64, last_error) = row.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            let count = u64::try_from(count_i64.max(0)).unwrap_or(0);
            out.push((org_id, dest_id, count, last_error));
        }
        Ok(out)
    }
}
