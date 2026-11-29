// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use rusqlite::Connection;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{BlobPort, CODE_LAKE_IO, OrgId, RetentionClass, SingleCtx};

use crate::compaction::{
    ActiveSegment, ReplaceOutcome, ReplacePlan, load_active_segments, read_group_records,
    replace_segments,
};
use crate::retention::load_active_holds;
use crate::segment_bounds::SegmentBounds;
use crate::segment_split::SegmentOrigin;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LakeRebuildResult {
    pub organisation_id: OrgId,
    pub segments_rewritten: usize,
    pub segments_created: usize,
    pub segments_held: usize,
    pub rows_rewritten: u64,
}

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
    };

    let mut oversized: BTreeMap<(RetentionClass, String), Vec<ActiveSegment>> = BTreeMap::new();
    for seg in load_active_segments(conn, org_id.as_str())? {
        if !bounds.exceeds(seg.row_count, seg.size_bytes) {
            continue;
        }
        if seg.is_held_by(&active_holds) {
            result.segments_held = result.segments_held.saturating_add(1);
            continue;
        }
        oversized
            .entry((seg.retention_class, seg.day.clone()))
            .or_default()
            .push(seg);
    }

    for ((class, day), group) in oversized {
        let records = read_group_records(blobs, ctx, org_kek, class, &day, &group)?;
        let rows = u64::try_from(records.len()).unwrap_or(u64::MAX);
        let retired_segment_ids: Vec<&str> = group.iter().map(|s| s.segment_id.as_str()).collect();
        let plan = ReplacePlan {
            ctx,
            org_kek,
            bounds,
            class,
            day: &day,
            origin: SegmentOrigin::Rebuild,
            retired_segment_ids: &retired_segment_ids,
            fence: group.iter().map(|s| s.fence).max().unwrap_or_default(),
            now_ms,
        };
        match replace_segments(conn, blobs, &plan, records)? {
            ReplaceOutcome::Replaced { created } => {
                result.segments_rewritten = result.segments_rewritten.saturating_add(group.len());
                result.segments_created = result.segments_created.saturating_add(created);
                result.rows_rewritten = result.rows_rewritten.saturating_add(rows);
            }
            ReplaceOutcome::PutBudgetExhausted => {
                return Err(CodedError::new(
                    CODE_LAKE_IO,
                    format!("Daily lake PUT budget exceeded rebuilding day `{day}`."),
                    "Run the rebuild again once the daily PUT budget resets.",
                ));
            }
        }
    }
    Ok(result)
}
