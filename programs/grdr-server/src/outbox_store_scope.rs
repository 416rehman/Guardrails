// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{CODE_TENANT_SCOPE_MISMATCH, OrgId};
use rusqlite::Connection;

use super::sql_err;

pub(super) fn check_existing_organisation(conn: &Connection) -> Result<(), CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT organisation_id FROM outbox_local_organisation
         UNION SELECT organisation_id FROM outbox_destination
         UNION SELECT organisation_id FROM outbox_org_egress
         UNION SELECT organisation_id FROM outbox_dlq
         UNION SELECT organisation_id FROM outbox_delivery_stats
         UNION SELECT organisation_id FROM feed_log
         UNION SELECT organisation_id FROM feed_cursor
         UNION SELECT organisation_id FROM outbox_cursor
         UNION SELECT organisation_id FROM outbox_local_revision
         UNION SELECT organisation_id FROM job_receipt
         UNION SELECT organisation_id FROM job LIMIT 2",
        )
        .map_err(sql_err)?;
    let mut rows = stmt.query([]).map_err(sql_err)?;
    if let Some(row) = rows.next().map_err(sql_err)? {
        let id: String = row.get(0).map_err(sql_err)?;
        if rows.next().map_err(sql_err)?.is_some() {
            return Err(single_organisation_error());
        }
        bind_local_organisation(conn, &OrgId::new(id)?)?;
    }
    Ok(())
}

pub(super) fn bind_local_organisation(conn: &Connection, org: &OrgId) -> Result<(), CodedError> {
    conn.execute(
        "INSERT INTO outbox_local_organisation VALUES (1, ?1) ON CONFLICT DO NOTHING",
        [org.as_str()],
    )
    .map_err(sql_err)?;
    let matches: bool = conn
        .query_row(
            "SELECT organisation_id = ?1 FROM outbox_local_organisation WHERE singleton = 1",
            [org.as_str()],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    if matches {
        Ok(())
    } else {
        Err(single_organisation_error())
    }
}

fn single_organisation_error() -> CodedError {
    CodedError::new(
        CODE_TENANT_SCOPE_MISMATCH,
        "The embedded delivery queue serves a single organisation.",
        "Use PostgreSQL for a deployment with multiple organisations.",
    )
}
