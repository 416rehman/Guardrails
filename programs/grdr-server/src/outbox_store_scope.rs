// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{CODE_TENANT_SCOPE_MISMATCH, OrgId};
use rusqlite::Connection;

use super::sql_err;

/// Returns the single organisation named anywhere in the local queue, refusing if queue rows
/// name more than one. Writes nothing.
pub(super) fn existing_organisation(conn: &Connection) -> Result<Option<OrgId>, CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT organisation_id FROM outbox_local_organisation
         UNION SELECT organisation_id FROM outbox_destination
         UNION SELECT organisation_id FROM outbox_org_egress
         UNION SELECT organisation_id FROM outbox_dlq
         UNION SELECT organisation_id FROM outbox_delivery_stats
         UNION SELECT organisation_id FROM outbox_suppressed_address
         UNION SELECT organisation_id FROM feed_log
         UNION SELECT organisation_id FROM feed_cursor
         UNION SELECT organisation_id FROM outbox_cursor
         UNION SELECT organisation_id FROM outbox_local_revision
         UNION SELECT organisation_id FROM job_receipt
         UNION SELECT organisation_id FROM job LIMIT 2",
        )
        .map_err(sql_err)?;
    let mut rows = stmt.query([]).map_err(sql_err)?;
    let Some(row) = rows.next().map_err(sql_err)? else {
        return Ok(None);
    };
    let id: String = row.get(0).map_err(sql_err)?;
    if rows.next().map_err(sql_err)?.is_some() {
        return Err(single_organisation_error());
    }
    Ok(Some(OrgId::new(id)?))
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

/// Refuses, writing nothing, `declared` organisations that the queue could not serve: more
/// than one, or one other than the organisation it already serves.
pub(super) fn check_declared_organisations<'a>(
    conn: &Connection,
    declared: impl IntoIterator<Item = &'a OrgId>,
) -> Result<(), CodedError> {
    let mut served = existing_organisation(conn)?;
    for org in declared {
        match &served {
            Some(id) if id != org => return Err(single_organisation_error()),
            Some(_) => {}
            None => served = Some(org.clone()),
        }
    }
    Ok(())
}

fn single_organisation_error() -> CodedError {
    CodedError::new(
        CODE_TENANT_SCOPE_MISMATCH,
        "The embedded delivery queue serves a single organisation.",
        "Use PostgreSQL for a deployment with multiple organisations.",
    )
}
