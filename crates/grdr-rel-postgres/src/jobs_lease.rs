// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{FencingToken, LeaseAcquireOutcome, LeaseRecord, LeaseState};
use serde::Deserialize;

use crate::PostgresRelationalStore;
use crate::jobs::{stale_fence, strings};

/// Milliseconds on the database clock, fixed for the whole statement.
const DB_NOW_MS: &str = "floor(extract(epoch FROM statement_timestamp()) * 1000)::bigint";

#[derive(Deserialize)]
struct LeaseRow {
    holder: Option<String>,
    fence: FencingToken,
    expiry: i64,
    /// The database clock the statement read.
    now: i64,
}

impl LeaseRow {
    fn state(self) -> LeaseState {
        match self.holder {
            None => LeaseState::Vacant,
            Some(last_holder) if self.expiry <= self.now => LeaseState::Expired {
                last_holder,
                last_fence: self.fence,
                expired_at_ms: self.expiry,
            },
            Some(holder) => LeaseState::Held {
                holder,
                fence: self.fence,
                expiry_ms: self.expiry,
            },
        }
    }
}

impl PostgresRelationalStore {
    /// Takes, renews or reports a named lease. Expiry comes from the database clock inside
    /// this statement, so replicas with skewed clocks agree on who holds the lease.
    pub(crate) fn acquire_named_lease(
        &self,
        name: &str,
        holder: &str,
        ttl_ms: i64,
    ) -> Result<LeaseAcquireOutcome, CodedError> {
        let sql = format!(
            "INSERT INTO grdr_job_lease AS lease (name, holder, fence, expiry)
             VALUES ($1, $2, nextval('grdr_job_fence'),
                     LEAST({DB_NOW_MS}::numeric + $3::bigint, 9223372036854775807)::bigint)
             ON CONFLICT (name) DO UPDATE SET
                holder = CASE WHEN lease.expiry <= {DB_NOW_MS} THEN EXCLUDED.holder ELSE lease.holder END,
                fence = CASE WHEN lease.expiry <= {DB_NOW_MS} OR lease.holder = $2
                             THEN nextval('grdr_job_fence') ELSE lease.fence END,
                expiry = CASE WHEN lease.expiry <= {DB_NOW_MS} OR lease.holder = $2
                              THEN EXCLUDED.expiry ELSE lease.expiry END
             RETURNING jsonb_build_object('holder', lease.holder, 'fence', lease.fence,
                'expiry', lease.expiry, 'now', {DB_NOW_MS})::text"
        );
        let row: LeaseRow = self
            .statement_json(
                &[],
                &sql,
                strings([name.into(), holder.into(), ttl_ms.max(1).to_string()]),
            )?
            .ok_or_else(stale_fence)?;
        Ok(match row.state() {
            LeaseState::Held {
                holder: current_holder,
                fence,
                expiry_ms,
            } if current_holder != holder => LeaseAcquireOutcome::Contended {
                current_holder,
                fence,
                expiry_ms,
            },
            state => LeaseAcquireOutcome::Acquired(LeaseRecord {
                name: name.into(),
                state,
            }),
        })
    }

    pub(crate) fn inspect_named_lease(&self, name: &str) -> Result<LeaseRecord, CodedError> {
        let row: Option<LeaseRow> = self.statement_json(
            &[],
            &format!(
                "SELECT jsonb_build_object('holder', holder, 'fence', fence, 'expiry', expiry,
                    'now', {DB_NOW_MS})::text FROM grdr_job_lease WHERE name = $1"
            ),
            strings([name.into()]),
        )?;
        Ok(LeaseRecord {
            name: name.into(),
            state: row.map_or(LeaseState::Vacant, LeaseRow::state),
        })
    }

    /// Deletes a named lease, last holder and fence included, once what it guarded is gone.
    pub fn purge_lease(&self, name: &str) -> Result<(), CodedError> {
        self.statement_rows(
            &[],
            "DELETE FROM grdr_job_lease WHERE name = $1",
            strings([name.into()]),
        )?;
        Ok(())
    }

    pub(crate) fn release_named_lease(
        &self,
        name: &str,
        holder: &str,
        fence: FencingToken,
    ) -> Result<LeaseRecord, CodedError> {
        self.statement_json::<String>(
            &[],
            "UPDATE grdr_job_lease SET holder = NULL, expiry = 0
             WHERE name = $1 AND holder = $2 AND fence = $3::bigint RETURNING to_jsonb(name)::text",
            strings([name.into(), holder.into(), fence.value().to_string()]),
        )?
        .ok_or_else(stale_fence)?;
        Ok(LeaseRecord {
            name: name.into(),
            state: LeaseState::Vacant,
        })
    }
}
