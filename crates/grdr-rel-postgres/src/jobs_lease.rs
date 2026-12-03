// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{FencingToken, LeaseAcquireOutcome, LeaseRecord, LeaseState};
use serde::Deserialize;

use crate::PostgresRelationalStore;
use crate::jobs::{stale_fence, strings};

#[derive(Deserialize)]
struct LeaseRow {
    holder: Option<String>,
    fence: FencingToken,
    expiry: i64,
}

impl LeaseRow {
    fn state(self, now_ms: i64) -> LeaseState {
        match self.holder {
            None => LeaseState::Vacant,
            Some(last_holder) if self.expiry <= now_ms => LeaseState::Expired {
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
    pub(crate) fn acquire_named_lease(
        &self,
        name: &str,
        holder: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<LeaseAcquireOutcome, CodedError> {
        let row: LeaseRow = self.statement_json(
            &[],
            "INSERT INTO grdr_job_lease (name, holder, fence, expiry)
             VALUES ($1, $2, nextval('grdr_job_fence'), $4::bigint)
             ON CONFLICT (name) DO UPDATE SET
                holder = CASE WHEN grdr_job_lease.expiry <= $3::bigint THEN EXCLUDED.holder ELSE grdr_job_lease.holder END,
                fence = CASE WHEN grdr_job_lease.expiry <= $3::bigint OR grdr_job_lease.holder = $2
                             THEN nextval('grdr_job_fence') ELSE grdr_job_lease.fence END,
                expiry = CASE WHEN grdr_job_lease.expiry <= $3::bigint OR grdr_job_lease.holder = $2
                              THEN EXCLUDED.expiry ELSE grdr_job_lease.expiry END
             RETURNING to_jsonb(grdr_job_lease)::text",
            strings([name.into(), holder.into(), now_ms.to_string(), now_ms.saturating_add(ttl_ms.max(1)).to_string()]),
        )?.ok_or_else(stale_fence)?;
        Ok(match row.state(now_ms) {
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

    pub(crate) fn inspect_named_lease(
        &self,
        name: &str,
        now_ms: i64,
    ) -> Result<LeaseRecord, CodedError> {
        let row: Option<LeaseRow> = self.statement_json(
            &[],
            "SELECT to_jsonb(grdr_job_lease)::text FROM grdr_job_lease WHERE name = $1",
            strings([name.into()]),
        )?;
        Ok(LeaseRecord {
            name: name.into(),
            state: row.map_or(LeaseState::Vacant, |r| r.state(now_ms)),
        })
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
