// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use rusqlite::{Connection, OptionalExtension};

use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, CODE_LAKE_STALE_FENCE, FencingToken, OrgId};

use crate::schema::lake_sql_err;

pub(crate) fn check_and_advance_fence(
    conn: &Connection,
    org_id: &OrgId,
    fence: FencingToken,
) -> Result<(u64, u64), CodedError> {
    let fence_i64 = i64::try_from(fence.value()).map_err(|_| {
        CodedError::new(
            CODE_LAKE_IO,
            "Fencing token exceeds i64 bounds.",
            "Use a monotonic fencing token within i64 bounds.",
        )
    })?;
    let row: Option<(i64, i64, i64)> = conn
        .query_row(
            "INSERT INTO lake_fencing (organisation_id, current_fence, snapshot_seq, manifest_seq)
             VALUES (?1, ?2, 0, 0)
             ON CONFLICT(organisation_id) DO UPDATE SET
               current_fence = excluded.current_fence
             WHERE lake_fencing.current_fence <= excluded.current_fence
             RETURNING current_fence, snapshot_seq, manifest_seq",
            rusqlite::params![org_id.as_str(), fence_i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(lake_sql_err)?;
    let Some((_, snap, man)) = row else {
        return Err(CodedError::new(
            CODE_LAKE_STALE_FENCE,
            format!("Lake operation rejected stale fence {}.", fence.value()),
            "Re-acquire partition lease before writing to lake.",
        ));
    };
    Ok((
        u64::try_from(snap).unwrap_or(0),
        u64::try_from(man).unwrap_or(0),
    ))
}
