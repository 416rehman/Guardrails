// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use rusqlite::Connection;

use grdr_model::CodedError;
use grdr_ports::OrgId;

use crate::flush::json_io_err;
use crate::schema::lake_sql_err;
use crate::segment_split::SealedSegment;

pub(crate) fn insert_segment_rows(
    conn: &Connection,
    org_id: &OrgId,
    seg: &SealedSegment,
    fence: i64,
) -> Result<(), CodedError> {
    let device_ids: BTreeSet<&str> = seg.records.iter().map(|r| r.device_id.as_str()).collect();
    let session_ids: BTreeSet<&str> = seg
        .records
        .iter()
        .map(|r| r.root_session_id.as_str())
        .collect();
    let min_obs = seg.records.iter().map(|r| r.observed_time_ms).min();
    let max_obs = seg.records.iter().map(|r| r.observed_time_ms).max();
    let observables: BTreeSet<(&str, &str)> = seg
        .records
        .iter()
        .flat_map(|r| r.observables.iter())
        .map(|o| (o.observable_type.as_str(), o.value.as_str()))
        .collect();

    conn.execute(
        "INSERT INTO lake_segments (
            organisation_id, segment_id, retention_class, day, object_key, row_count, size_bytes,
            digest_sha256, schema_rev, data_key_id, footer_len, device_ids_json, root_session_ids_json,
            min_observed_ms, max_observed_ms, fence, logical_deleted_at_ms, physical_deleted_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12, ?13, ?14, ?15, NULL, NULL)",
        rusqlite::params![
            org_id.as_str(),
            seg.segment_id,
            seg.class.as_str(),
            seg.day,
            seg.object_key,
            i64::try_from(seg.row_count()).unwrap_or(i64::MAX),
            i64::try_from(seg.size_bytes).unwrap_or(i64::MAX),
            seg.digest,
            seg.data_key_id,
            i64::try_from(seg.footer_len).unwrap_or(i64::MAX),
            serde_json::to_string(&device_ids).map_err(json_io_err)?,
            serde_json::to_string(&session_ids).map_err(json_io_err)?,
            min_obs.unwrap_or_default(),
            max_obs.unwrap_or_default(),
            fence
        ],
    )
    .map_err(lake_sql_err)?;
    for filter in &seg.filters {
        conn.execute(
            "INSERT INTO lake_segment_blooms (organisation_id, segment_id, column_name, bitset)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                org_id.as_str(),
                seg.segment_id,
                filter.column,
                filter.bitset
            ],
        )
        .map_err(lake_sql_err)?;
    }
    for (observable_type, value) in observables {
        conn.execute(
            "INSERT OR IGNORE INTO lake_observables (organisation_id, observable_type, value, segment_id)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![org_id.as_str(), observable_type, value, seg.segment_id],
        )
        .map_err(lake_sql_err)?;
    }
    Ok(())
}

pub(crate) fn retire_segment(
    conn: &Connection,
    org_id: &OrgId,
    segment_id: &str,
    now_ms: i64,
) -> Result<(), CodedError> {
    conn.execute(
        "UPDATE lake_segments SET logical_deleted_at_ms = ?3
         WHERE organisation_id = ?1 AND segment_id = ?2",
        rusqlite::params![org_id.as_str(), segment_id, now_ms],
    )
    .map_err(lake_sql_err)?;
    conn.execute(
        "DELETE FROM lake_observables
         WHERE organisation_id = ?1 AND segment_id = ?2",
        rusqlite::params![org_id.as_str(), segment_id],
    )
    .map_err(lake_sql_err)?;
    conn.execute(
        "DELETE FROM lake_segment_blooms
         WHERE organisation_id = ?1 AND segment_id = ?2",
        rusqlite::params![org_id.as_str(), segment_id],
    )
    .map_err(lake_sql_err)?;
    Ok(())
}

#[cfg(test)]
mod test_support {
    use rusqlite::Connection;

    use grdr_model::CodedError;
    use grdr_ports::{BlobPort, CODE_LAKE_IO, SingleCtx};

    use crate::compaction::{CompactionPassStats, coalesce_day_segments};
    use crate::key_slot::live_kek;
    use crate::retention::load_active_holds;
    use crate::schema::lake_sql_err;
    use crate::store::LakeStore;

    impl<B: BlobPort + Sync> LakeStore<B> {
        pub(crate) fn compaction_pass_for_test(
            &self,
            ctx: &SingleCtx,
            now_ms: i64,
        ) -> Result<CompactionPassStats, CodedError> {
            let mut conn = self.lock_cat()?;
            let kek_slot = self.kek_slot()?;
            let org_kek = live_kek(&kek_slot)?;
            let holds = load_active_holds(&conn, ctx.organisation_id(), now_ms)?;
            coalesce_day_segments(
                &mut conn,
                self.blobs(),
                org_kek,
                self.bounds(),
                ctx,
                &holds,
                now_ms,
            )
        }

        pub(crate) fn with_catalogue<R>(
            &self,
            f: impl FnOnce(&Connection) -> R,
        ) -> Result<R, CodedError> {
            let conn = self.lock_cat()?;
            Ok(f(&conn))
        }

        pub(crate) fn active_segment_rows(&self, ctx: &SingleCtx) -> Result<Vec<u64>, CodedError> {
            let conn = self.lock_cat()?;
            let mut stmt = conn
                .prepare(
                    "SELECT row_count FROM lake_segments
                     WHERE organisation_id = ?1 AND logical_deleted_at_ms IS NULL
                     ORDER BY row_count DESC",
                )
                .map_err(lake_sql_err)?;
            let rows = stmt
                .query_map(rusqlite::params![ctx.organisation_id().as_str()], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(lake_sql_err)?;
            let mut out = Vec::new();
            for row in rows {
                let row_count = u64::try_from(row.map_err(lake_sql_err)?).map_err(|_| {
                    CodedError::new(
                        CODE_LAKE_IO,
                        "Catalogue row count is negative.",
                        "Inspect lake_segments catalogue integrity.",
                    )
                })?;
                out.push(row_count);
            }
            Ok(out)
        }
    }
}
