// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{
    BlobPort, CODE_LAKE_INVALID_QUERY, CODE_LAKE_IO, LakeRecord, RetentionClass, SingleCtx,
    TenantCtx, TenantPath,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::crypto::derive_segment_dek;
use crate::lake_columns::{COL_CONTENT_FIELDS, LakeColumns};
use crate::schema::lake_sql_err;
use crate::segment_bounds::SegmentBounds;
use crate::segment_check::verify_blob_digest;
use crate::segment_crypto::ObjectKeys;
use crate::segment_read::decode_projected_segment;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExportScanCursor {
    pub sequence: u64,
    pub device_id: String,
    pub epoch: u64,
    pub lane: String,
}

#[derive(Debug, Clone)]
pub struct ExportScanRange {
    pub sequences: RangeInclusive<u64>,
    pub observed_time_ms: RangeInclusive<i64>,
    pub retention_class: Option<RetentionClass>,
    pub after: Option<ExportScanCursor>,
    pub page_size: NonZeroUsize,
}

#[derive(Debug, Clone)]
pub struct ExportScanPage {
    pub records: Vec<LakeRecord>,
    pub next: Option<ExportScanCursor>,
}

pub(crate) struct ExportScanSource<'a, B> {
    pub conn: &'a Connection,
    pub blobs: &'a B,
    pub org_kek: &'a AeadKey,
    pub bounds: &'a SegmentBounds,
}

impl<B: BlobPort + Sync> ExportScanSource<'_, B> {
    pub(crate) fn scan(
        &self,
        ctx: &SingleCtx,
        range: &ExportScanRange,
    ) -> Result<ExportScanPage, CodedError> {
        if range.sequences.is_empty() || range.observed_time_ms.is_empty() {
            return Err(CodedError::new(
                CODE_LAKE_INVALID_QUERY,
                "The export range is inverted.",
                "Use an inclusive range from oldest to newest.",
            ));
        }
        let org = ctx.organisation_id();
        let tenant = TenantCtx::Single(ctx.clone());
        let mut stmt = self
            .conn
            .prepare(
                "SELECT object_key, retention_class, day, size_bytes, row_count, digest_sha256 FROM lake_segments
             WHERE organisation_id = ?1 AND logical_deleted_at_ms IS NULL
               AND (?2 IS NULL OR retention_class = ?2)
               AND (min_observed_ms IS NULL OR min_observed_ms <= ?4)
               AND (max_observed_ms IS NULL OR max_observed_ms >= ?3)
             ORDER BY day, segment_id",
            )
            .map_err(lake_sql_err)?;
        let segments = stmt
            .query_map(
                rusqlite::params![
                    org.as_str(),
                    range.retention_class.map(RetentionClass::as_str),
                    range.observed_time_ms.start(),
                    range.observed_time_ms.end()
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )
            .map_err(lake_sql_err)?;
        let limit = range.page_size.get();
        let schema = LakeColumns::get()?.schema();
        let columns: Vec<&str> = schema
            .fields()
            .iter()
            .map(|field| field.name().as_str())
            .filter(|name| *name != COL_CONTENT_FIELDS)
            .collect();
        let mut page = BTreeMap::new();
        for segment in segments {
            let (key, class_name, day, size, rows, digest_sha256) =
                segment.map_err(lake_sql_err)?;
            let count = |value: i64, what: &str| {
                u64::try_from(value).map_err(|_| {
                    CodedError::new(
                        CODE_LAKE_IO,
                        format!("Invalid export segment {what} in the catalogue."),
                        "Check lake catalogue integrity.",
                    )
                })
            };
            let size = count(size, "size")?;
            let rows = count(rows, "row count")?;
            let class = RetentionClass::parse(&class_name).ok_or_else(|| {
                CodedError::new(
                    CODE_LAKE_IO,
                    "Unknown retention class in the lake catalogue.",
                    "Check lake catalogue integrity.",
                )
            })?;
            let path = TenantPath::parse(ctx, &key)?;
            let Some(blob) = self.blobs.get(&tenant, &path)? else {
                return Err(CodedError::new(
                    CODE_LAKE_IO,
                    format!("Lake segment `{key}` is missing from the object store."),
                    "Restore the missing segment object from backup.",
                ));
            };
            if u64::try_from(blob.bytes.len()) != Ok(size) || size > self.bounds.segment_max_bytes()
            {
                return Err(CodedError::new(
                    CODE_LAKE_IO,
                    format!("Lake segment `{key}` size does not match catalogue bounds."),
                    "Restore the segment object from backup.",
                ));
            }
            verify_blob_digest(&blob.bytes, &digest_sha256, &key)?;
            let (key_id, dek) = derive_segment_dek(self.org_kek, org, &class_name, &day);
            let keys = ObjectKeys {
                org_id: org,
                class_label: class.as_str(),
                day: &day,
                data_key_id: &key_id,
                rel_key: &key,
                day_dek: &dek,
            };
            let records = decode_projected_segment(&keys, blob.bytes, rows, Some(&columns))?;
            for record in records {
                if !range.sequences.contains(&record.seq)
                    || !range.observed_time_ms.contains(&record.observed_time_ms)
                {
                    continue;
                }
                let cursor = ExportScanCursor {
                    sequence: record.seq,
                    device_id: record.device_id.clone(),
                    epoch: record.epoch,
                    lane: record.lane.clone(),
                };
                if range.after.as_ref().is_some_and(|after| cursor <= *after) {
                    continue;
                }
                page.entry(cursor).or_insert(record);
                if page.len() > limit.saturating_add(1) {
                    page.pop_last();
                }
            }
        }
        let next = if page.len() > limit {
            page.pop_last();
            page.last_key_value().map(|(cursor, _)| cursor.clone())
        } else {
            None
        };
        Ok(ExportScanPage {
            records: page.into_values().collect(),
            next,
        })
    }
}
