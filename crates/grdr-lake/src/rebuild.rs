// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod archive;

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{
    BlobPort, CODE_LAKE_IO, LakeRecord, LegalHold, OrgId, SingleCtx, TenantCtx, TenantPath,
};

use crate::compaction::{
    ActiveSegment, RecordSet, ReplaceOutcome, ReplacePlan, load_active_segments,
    read_group_records, replace_segments,
};
use crate::crypto::sha256_hex;
use crate::retention::load_active_holds;
use crate::segment_bounds::SegmentBounds;
use crate::segment_split::SegmentOrigin;
use archive::{ArchiveRecords, PartitionKey, read_archive_records};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LakeRebuildResult {
    pub organisation_id: OrgId,
    pub segments_rewritten: usize,
    pub segments_created: usize,
    /// Segments left alone because a legal hold covers them or covers a damaged
    /// segment of the same class and day.
    pub segments_held: usize,
    pub rows_rewritten: u64,
    /// Rewritten segments whose blob was missing or damaged and came back from the archive.
    pub segments_recovered: usize,
    /// Archive segments that were missing or damaged while recovering.
    pub archive_segments_unreadable: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentCondition {
    Sound,
    Oversized,
    Damaged,
}

/// The active segments of one class and day, by condition.
#[derive(Default)]
struct Partition {
    sound: Vec<ActiveSegment>,
    oversized: Vec<ActiveSegment>,
    damaged: Vec<ActiveSegment>,
}

enum Repair {
    Leave,
    Split(Vec<ActiveSegment>),
    /// `siblings` stay in place; their records are kept out of the recovered set.
    Recover {
        damaged: Vec<ActiveSegment>,
        oversized: Vec<ActiveSegment>,
        siblings: Vec<ActiveSegment>,
    },
}

struct PartitionPlan {
    repair: Repair,
    held: usize,
}

struct Repaired {
    retired: Vec<ActiveSegment>,
    records: Vec<LakeRecord>,
    recovered: usize,
}

struct Rebuilder<'a, B: BlobPort> {
    blobs: &'a B,
    org_kek: &'a AeadKey,
    ctx: &'a SingleCtx,
    bounds: &'a SegmentBounds,
    now_ms: i64,
}

impl SegmentCondition {
    fn of<B: BlobPort>(
        blobs: &B,
        ctx: &SingleCtx,
        bounds: &SegmentBounds,
        seg: &ActiveSegment,
    ) -> Result<Self, CodedError> {
        let path = TenantPath::parse(ctx, &seg.object_key)?;
        let blob = blobs.get(&TenantCtx::Single(ctx.clone()), &path)?;
        if blob.is_none_or(|b| sha256_hex(&b.bytes) != seg.digest_sha256) {
            return Ok(Self::Damaged);
        }
        Ok(if bounds.exceeds(seg.row_count, seg.size_bytes) {
            Self::Oversized
        } else {
            Self::Sound
        })
    }
}

impl Partition {
    fn add(&mut self, condition: SegmentCondition, seg: ActiveSegment) {
        match condition {
            SegmentCondition::Sound => self.sound.push(seg),
            SegmentCondition::Oversized => self.oversized.push(seg),
            SegmentCondition::Damaged => self.damaged.push(seg),
        }
    }

    fn plan(self, holds: &[LegalHold]) -> PartitionPlan {
        let (held_oversized, oversized): (Vec<_>, Vec<_>) = self
            .oversized
            .into_iter()
            .partition(|seg| seg.is_held_by(holds));
        let damaged_held = self.damaged.iter().any(|seg| seg.is_held_by(holds));
        let mut held = held_oversized.len();
        if damaged_held {
            held = held.saturating_add(self.damaged.len());
        }
        if !self.damaged.is_empty() && !damaged_held {
            let mut siblings = self.sound;
            siblings.extend(held_oversized);
            return PartitionPlan {
                held,
                repair: Repair::Recover {
                    damaged: self.damaged,
                    oversized,
                    siblings,
                },
            };
        }
        let repair = if oversized.is_empty() {
            Repair::Leave
        } else {
            Repair::Split(oversized)
        };
        PartitionPlan { held, repair }
    }
}

impl<B: BlobPort> Rebuilder<'_, B> {
    fn split(
        &self,
        key: &PartitionKey,
        members: Vec<ActiveSegment>,
    ) -> Result<Repaired, CodedError> {
        let records =
            read_group_records(self.blobs, self.ctx, self.org_kek, key.0, &key.1, &members)?;
        Ok(Repaired {
            retired: members,
            records,
            recovered: 0,
        })
    }

    /// Rebuilds the damaged segments from the archive records of their class and day,
    /// less whatever the surviving siblings already hold. The result replaces the
    /// damaged segments only when it has at least the rows the catalogue records for them.
    fn recover(
        &self,
        key: &PartitionKey,
        archive: &mut ArchiveRecords,
        damaged: Vec<ActiveSegment>,
        oversized: Vec<ActiveSegment>,
        siblings: &[ActiveSegment],
    ) -> Result<Repaired, CodedError> {
        let (class, day) = key;
        let mut set = RecordSet::default();
        set.mark_seen(&read_group_records(
            self.blobs,
            self.ctx,
            self.org_kek,
            *class,
            day,
            siblings,
        )?);
        set.insert_all(read_group_records(
            self.blobs,
            self.ctx,
            self.org_kek,
            *class,
            day,
            &oversized,
        )?);
        set.insert_all(archive.take(key));
        let records = set.into_sorted();

        let recovered = damaged.len();
        let mut retired = damaged;
        retired.extend(oversized);
        let required = retired
            .iter()
            .fold(0u64, |sum, seg| sum.saturating_add(seg.row_count));
        let supplied = u64::try_from(records.len()).unwrap_or(u64::MAX);
        if supplied < required {
            return Err(CodedError::new(
                CODE_LAKE_IO,
                format!(
                    "Archive supplies {supplied} of the {required} rows the catalogue records for {} `{day}` ({} archive segments unreadable).",
                    class.as_str(),
                    archive.unreadable
                ),
                "Restore the segment blobs from backup; the archive cannot cover them.",
            ));
        }
        Ok(Repaired {
            retired,
            records,
            recovered,
        })
    }

    fn commit(
        &self,
        conn: &mut Connection,
        key: &PartitionKey,
        repaired: Repaired,
    ) -> Result<usize, CodedError> {
        let (class, day) = key;
        let retired_segment_ids: Vec<&str> = repaired
            .retired
            .iter()
            .map(|s| s.segment_id.as_str())
            .collect();
        let plan = ReplacePlan {
            ctx: self.ctx,
            org_kek: self.org_kek,
            bounds: self.bounds,
            class: *class,
            day,
            origin: SegmentOrigin::Rebuild,
            retired_segment_ids: &retired_segment_ids,
            fence: repaired
                .retired
                .iter()
                .map(|s| s.fence)
                .max()
                .unwrap_or_default(),
            now_ms: self.now_ms,
        };
        match replace_segments(conn, self.blobs, &plan, repaired.records)? {
            ReplaceOutcome::Replaced { created } => Ok(created),
            ReplaceOutcome::PutBudgetExhausted => Err(CodedError::new(
                CODE_LAKE_IO,
                format!("Daily lake PUT budget exceeded rebuilding day `{day}`."),
                "Run the rebuild again once the daily PUT budget resets.",
            )),
        }
    }
}

/// Rewrites segments above the row or byte bound, and rebuilds segments whose blob is
/// missing or fails its catalogue digest from the organisation's archive.
pub(crate) fn rebuild_oversized_segments<B: BlobPort>(
    conn: &mut Connection,
    blobs: &B,
    org_kek: &AeadKey,
    ctx: &SingleCtx,
    bounds: &SegmentBounds,
    now_ms: i64,
) -> Result<LakeRebuildResult, CodedError> {
    let org_id = ctx.organisation_id();
    let active_holds = load_active_holds(conn, org_id, now_ms)?;
    let mut result = LakeRebuildResult {
        organisation_id: org_id.clone(),
        segments_rewritten: 0,
        segments_created: 0,
        segments_held: 0,
        rows_rewritten: 0,
        segments_recovered: 0,
        archive_segments_unreadable: 0,
    };

    let mut partitions: BTreeMap<PartitionKey, Partition> = BTreeMap::new();
    for seg in load_active_segments(conn, org_id.as_str())? {
        let condition = SegmentCondition::of(blobs, ctx, bounds, &seg)?;
        partitions
            .entry((seg.retention_class, seg.day.clone()))
            .or_default()
            .add(condition, seg);
    }
    let plans: Vec<(PartitionKey, PartitionPlan)> = partitions
        .into_iter()
        .map(|(key, partition)| (key, partition.plan(&active_holds)))
        .collect();

    let recoverable: BTreeSet<PartitionKey> = plans
        .iter()
        .filter(|(_, plan)| matches!(plan.repair, Repair::Recover { .. }))
        .map(|(key, _)| key.clone())
        .collect();
    let mut archive = read_archive_records(conn, blobs, ctx, org_kek, &recoverable)?;
    result.archive_segments_unreadable = archive.unreadable;

    let rebuilder = Rebuilder {
        blobs,
        org_kek,
        ctx,
        bounds,
        now_ms,
    };
    for (key, plan) in plans {
        result.segments_held = result.segments_held.saturating_add(plan.held);
        let repaired = match plan.repair {
            Repair::Leave => continue,
            Repair::Split(members) => rebuilder.split(&key, members)?,
            Repair::Recover {
                damaged,
                oversized,
                siblings,
            } => rebuilder.recover(&key, &mut archive, damaged, oversized, &siblings)?,
        };
        let rewritten = repaired.retired.len();
        let rows = u64::try_from(repaired.records.len()).unwrap_or(u64::MAX);
        let recovered = repaired.recovered;
        let created = rebuilder.commit(conn, &key, repaired)?;
        result.segments_rewritten = result.segments_rewritten.saturating_add(rewritten);
        result.segments_created = result.segments_created.saturating_add(created);
        result.rows_rewritten = result.rows_rewritten.saturating_add(rows);
        result.segments_recovered = result.segments_recovered.saturating_add(recovered);
    }
    Ok(result)
}
