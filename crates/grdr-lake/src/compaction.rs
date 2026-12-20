// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{
    BlobPort, CODE_LAKE_IO, LakeRecord, LegalHold, OrgId, RetentionClass, SingleCtx, TenantCtx,
    TenantPath,
};

use crate::crypto::{derive_segment_dek, sha256_hex};
use crate::schema::lake_sql_err;
use crate::segment_bounds::SegmentBounds;
use crate::segment_catalogue::{insert_segment_rows, retire_segment};
use crate::segment_crypto::ObjectKeys;
use crate::segment_read::decode_segment;
use crate::segment_split::{
    SegmentOrigin, SegmentSealer, order_segment_records, seal_bounded_segments,
};

#[derive(Debug, Clone)]
pub(crate) struct ActiveSegment {
    pub(crate) segment_id: String,
    pub(crate) retention_class: RetentionClass,
    pub(crate) day: String,
    pub(crate) object_key: String,
    pub(crate) digest_sha256: String,
    pub(crate) device_ids: Vec<String>,
    pub(crate) session_ids: Vec<String>,
    pub(crate) row_count: u64,
    pub(crate) size_bytes: u64,
    pub(crate) fence: i64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CompactionPassStats {
    pub(crate) compacted_groups: usize,
    pub(crate) retired_source_segments: usize,
    /// Most records held in memory at once by one merge.
    pub(crate) peak_rows_in_memory: usize,
}

pub(crate) struct ReplacePlan<'a> {
    pub(crate) ctx: &'a SingleCtx,
    pub(crate) org_kek: &'a AeadKey,
    pub(crate) bounds: &'a SegmentBounds,
    pub(crate) class: RetentionClass,
    pub(crate) day: &'a str,
    pub(crate) origin: SegmentOrigin,
    pub(crate) retired_segment_ids: &'a [&'a str],
    pub(crate) fence: i64,
    pub(crate) now_ms: i64,
}

pub(crate) enum ReplaceOutcome {
    Replaced { created: usize },
    PutBudgetExhausted,
}

type RecordKey = (String, u64, String, u64);

/// Records de-duplicated on `(device, epoch, lane, seq)`; the first copy wins.
#[derive(Default)]
pub(crate) struct RecordSet {
    seen: BTreeSet<RecordKey>,
    records: Vec<LakeRecord>,
}

impl ActiveSegment {
    pub(crate) fn is_held_by(&self, active_holds: &[LegalHold]) -> bool {
        active_holds.iter().any(|hold| {
            hold.covers(
                self.retention_class,
                &self.day,
                &self.device_ids,
                &self.session_ids,
            )
        })
    }
}

impl RecordSet {
    fn key(rec: &LakeRecord) -> RecordKey {
        (rec.device_id.clone(), rec.epoch, rec.lane.clone(), rec.seq)
    }

    pub(crate) fn mark_seen(&mut self, records: &[LakeRecord]) {
        self.seen.extend(records.iter().map(Self::key));
    }

    pub(crate) fn insert_all(&mut self, records: impl IntoIterator<Item = LakeRecord>) {
        for rec in records {
            if self.seen.insert(Self::key(&rec)) {
                self.records.push(rec);
            }
        }
    }

    pub(crate) fn into_sorted(mut self) -> Vec<LakeRecord> {
        order_segment_records(&mut self.records);
        self.records
    }
}

pub(crate) fn lake_daily_put_limit() -> Result<u64, CodedError> {
    let cfg = grdr_schema::limits::load_embedded_limits().map_err(|e| {
        CodedError::new(
            CODE_LAKE_IO,
            format!("Failed loading embedded limits config: {e}"),
            "Verify embedded contracts/limits.toml configuration.",
        )
    })?;
    Ok(u64::from(cfg.server.lake.small_org_day_max_puts))
}

pub(crate) fn reserve_daily_puts(
    conn: &mut Connection,
    org_id: &OrgId,
    planned_puts: &BTreeMap<String, u64>,
) -> Result<(), CodedError> {
    if planned_puts.values().all(|&delta| delta == 0) {
        return Ok(());
    }
    let max_puts = lake_daily_put_limit()?;
    let tx = conn.transaction().map_err(lake_sql_err)?;
    for (day, &puts_delta) in planned_puts {
        if puts_delta == 0 {
            continue;
        }
        let cur = read_daily_put_stats(&tx, org_id, day)?;
        let next_puts = cur.0.checked_add(puts_delta).ok_or_else(|| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Daily lake PUT counter overflow for org `{}` on day `{day}`.", org_id.as_str()),
                "Batch events or run compaction to coalesce small segments within daily PUT budget.",
            )
        })?;
        if next_puts > max_puts {
            return Err(CodedError::new(
                CODE_LAKE_IO,
                format!(
                    "Daily lake PUT budget exceeded for org `{}` on day `{day}` ({next_puts} > {max_puts}).",
                    org_id.as_str()
                ),
                "Batch events or run compaction to coalesce small segments within daily PUT budget.",
            ));
        }
        tx.execute(
            "INSERT INTO lake_put_ledger (organisation_id, day, put_count, data_objects_count)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(organisation_id, day) DO UPDATE SET
               put_count = excluded.put_count",
            rusqlite::params![
                org_id.as_str(),
                day,
                i64::try_from(next_puts).unwrap_or(i64::MAX),
                i64::try_from(cur.1).unwrap_or(i64::MAX)
            ],
        )
        .map_err(lake_sql_err)?;
    }
    tx.commit().map_err(lake_sql_err)?;
    Ok(())
}

pub(crate) fn record_daily_data_objects(
    conn: &Connection,
    org_id: &OrgId,
    day: &str,
    data_objects_delta: u64,
) -> Result<(), CodedError> {
    if data_objects_delta == 0 {
        return Ok(());
    }
    let cur = read_daily_put_stats(conn, org_id, day)?;
    let next_objs = cur.1.saturating_add(data_objects_delta);
    conn.execute(
        "INSERT INTO lake_put_ledger (organisation_id, day, put_count, data_objects_count)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(organisation_id, day) DO UPDATE SET
           data_objects_count = excluded.data_objects_count",
        rusqlite::params![
            org_id.as_str(),
            day,
            i64::try_from(cur.0).unwrap_or(i64::MAX),
            i64::try_from(next_objs).unwrap_or(i64::MAX)
        ],
    )
    .map_err(lake_sql_err)?;
    Ok(())
}

pub(crate) fn read_daily_put_stats(
    conn: &Connection,
    org_id: &OrgId,
    day: &str,
) -> Result<(u64, u64), CodedError> {
    use rusqlite::OptionalExtension as _;
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT put_count, data_objects_count FROM lake_put_ledger
             WHERE organisation_id = ?1 AND day = ?2",
            rusqlite::params![org_id.as_str(), day],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(lake_sql_err)?;
    Ok(row.map_or((0, 0), |(p, o)| {
        (u64::try_from(p).unwrap_or(0), u64::try_from(o).unwrap_or(0))
    }))
}

pub(crate) fn coalesce_day_segments<B: BlobPort>(
    conn: &mut Connection,
    blobs: &B,
    org_kek: &AeadKey,
    bounds: &SegmentBounds,
    ctx: &SingleCtx,
    active_holds: &[LegalHold],
    now_ms: i64,
) -> Result<CompactionPassStats, CodedError> {
    let org_id = ctx.organisation_id();
    let mut by_partition: BTreeMap<(RetentionClass, String), Vec<ActiveSegment>> = BTreeMap::new();
    for seg in load_active_segments(conn, org_id.as_str())? {
        if !seg.is_held_by(active_holds) && bounds.is_small(seg.row_count, seg.size_bytes) {
            by_partition
                .entry((seg.retention_class, seg.day.clone()))
                .or_default()
                .push(seg);
        }
    }

    let max_puts = lake_daily_put_limit()?;
    let merge_rows = bounds
        .row_group_max_rows()
        .min(bounds.compaction_merge_buffer_rows())
        .max(1);
    let mut stats = CompactionPassStats::default();
    for ((class, day), group) in by_partition {
        for bin in pack_merge_bins(group, merge_rows) {
            if bin.len() < 2 {
                continue;
            }
            let (put_count, _) = read_daily_put_stats(conn, org_id, &day)?;
            if put_count.saturating_add(1) > max_puts {
                break;
            }
            let records = read_group_records(blobs, ctx, org_kek, class, &day, &bin)?;
            if records.is_empty() {
                continue;
            }
            stats.peak_rows_in_memory = stats.peak_rows_in_memory.max(records.len());
            let retired_segment_ids: Vec<&str> =
                bin.iter().map(|s| s.segment_id.as_str()).collect();
            let plan = ReplacePlan {
                ctx,
                org_kek,
                bounds,
                class,
                day: &day,
                origin: SegmentOrigin::Compaction,
                retired_segment_ids: &retired_segment_ids,
                fence: bin.iter().map(|s| s.fence).max().unwrap_or_default(),
                now_ms,
            };
            if let ReplaceOutcome::Replaced { .. } = replace_segments(conn, blobs, &plan, records)?
            {
                stats.compacted_groups = stats.compacted_groups.saturating_add(1);
                stats.retired_source_segments =
                    stats.retired_source_segments.saturating_add(bin.len());
            }
        }
    }

    Ok(stats)
}

/// Splits the small segments of one partition into runs whose rows fit one merge buffer, so a
/// day is compacted a bin at a time and never loaded as a whole.
fn pack_merge_bins(group: Vec<ActiveSegment>, merge_rows: usize) -> Vec<Vec<ActiveSegment>> {
    let mut bins: Vec<Vec<ActiveSegment>> = Vec::new();
    let mut bin_rows = 0usize;
    for seg in group {
        let rows = usize::try_from(seg.row_count).unwrap_or(usize::MAX);
        match bins.last_mut() {
            Some(bin) if bin_rows.saturating_add(rows) <= merge_rows => {
                bin_rows = bin_rows.saturating_add(rows);
                bin.push(seg);
            }
            _ => {
                bin_rows = rows;
                bins.push(vec![seg]);
            }
        }
    }
    bins
}

/// Seals `records` into bounded segments, commits them and retires the
/// segments they replace in one catalogue transaction.
pub(crate) fn replace_segments<B: BlobPort>(
    conn: &mut Connection,
    blobs: &B,
    plan: &ReplacePlan<'_>,
    records: Vec<LakeRecord>,
) -> Result<ReplaceOutcome, CodedError> {
    let org_id = plan.ctx.organisation_id();
    let sealer = SegmentSealer {
        org_id,
        org_kek: plan.org_kek,
        class: plan.class,
        day: plan.day,
        origin: plan.origin,
    };
    let new_segments = seal_bounded_segments(&sealer, plan.bounds, records)?;
    let planned_puts = u64::try_from(new_segments.len()).unwrap_or(u64::MAX);
    let (put_count, _) = read_daily_put_stats(conn, org_id, plan.day)?;
    if put_count.saturating_add(planned_puts) > lake_daily_put_limit()? {
        return Ok(ReplaceOutcome::PutBudgetExhausted);
    }
    reserve_daily_puts(
        conn,
        org_id,
        &BTreeMap::from([(plan.day.to_string(), planned_puts)]),
    )?;
    for seg in &new_segments {
        blobs.put(
            plan.ctx,
            &TenantPath::parse(plan.ctx, &seg.object_key)?,
            &seg.bytes,
        )?;
    }

    let tx = conn.transaction().map_err(lake_sql_err)?;
    record_daily_data_objects(&tx, org_id, plan.day, planned_puts)?;
    for seg in &new_segments {
        insert_segment_rows(&tx, org_id, seg, plan.fence)?;
    }
    for segment_id in plan.retired_segment_ids {
        retire_segment(&tx, org_id, segment_id, plan.now_ms)?;
    }
    tx.commit().map_err(lake_sql_err)?;
    Ok(ReplaceOutcome::Replaced {
        created: new_segments.len(),
    })
}

pub(crate) fn read_group_records<B: BlobPort>(
    blobs: &B,
    ctx: &SingleCtx,
    org_kek: &AeadKey,
    class: RetentionClass,
    day: &str,
    group: &[ActiveSegment],
) -> Result<Vec<LakeRecord>, CodedError> {
    let org_id = ctx.organisation_id();
    let read_ctx = TenantCtx::Single(ctx.clone());
    let (data_key_id, day_dek) = derive_segment_dek(org_kek, org_id, class.as_str(), day);
    let mut merged = RecordSet::default();
    for seg in group {
        let path = TenantPath::parse(ctx, &seg.object_key)?;
        let Some(blob) = blobs.get(&read_ctx, &path)? else {
            return Err(CodedError::new(
                CODE_LAKE_IO,
                format!(
                    "Compaction source segment `{}` missing in object store.",
                    seg.object_key
                ),
                "Restore missing segment blob before compacting.",
            ));
        };
        if sha256_hex(&blob.bytes) != seg.digest_sha256 {
            return Err(CodedError::new(
                CODE_LAKE_IO,
                format!(
                    "Lake segment `{}` does not match its catalogue digest.",
                    seg.object_key
                ),
                "Restore the segment blob from backup before rewriting it.",
            ));
        }
        let keys = ObjectKeys {
            org_id,
            class_label: class.as_str(),
            day,
            data_key_id: &data_key_id,
            rel_key: &seg.object_key,
            day_dek: &day_dek,
        };
        merged.insert_all(decode_segment(&keys, blob.bytes, seg.row_count)?);
    }
    Ok(merged.into_sorted())
}

pub(crate) fn load_active_segments(
    conn: &Connection,
    org_id: &str,
) -> Result<Vec<ActiveSegment>, CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT segment_id, retention_class, day, object_key, digest_sha256, device_ids_json,
                    root_session_ids_json, row_count, size_bytes, fence
             FROM lake_segments
             WHERE organisation_id = ?1 AND logical_deleted_at_ms IS NULL
             ORDER BY day ASC, retention_class ASC, segment_id ASC",
        )
        .map_err(lake_sql_err)?;
    let rows = stmt
        .query_map(rusqlite::params![org_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })
        .map_err(lake_sql_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (seg_id, cls_str, day, key, digest, dev_json, sess_json, row_count, size_bytes, fence) =
            row.map_err(lake_sql_err)?;
        let Some(retention_class) = RetentionClass::parse(&cls_str) else {
            continue;
        };
        out.push(ActiveSegment {
            segment_id: seg_id,
            retention_class,
            day,
            object_key: key,
            digest_sha256: digest,
            device_ids: serde_json::from_str(&dev_json).map_err(crate::flush::json_io_err)?,
            session_ids: serde_json::from_str(&sess_json).map_err(crate::flush::json_io_err)?,
            row_count: u64::try_from(row_count).unwrap_or(0),
            size_bytes: u64::try_from(size_bytes).unwrap_or(0),
            fence,
        });
    }
    Ok(out)
}
