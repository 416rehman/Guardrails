// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::AeadKey;
use grdr_ports::{
    BlobPort, CODE_LAKE_IO, EventsPort, FencingToken, LakeBatch, LakeQueryIr, LakeRecord,
    LegalHoldRequest, LegalHoldScope, OrgId, RetentionClass, SingleCtx, TenantCtx, TenantPath,
};
use grdr_ports_testkit::MemoryBlobStore;

use crate::crypto::derive_segment_dek;
use crate::segment_bounds::SegmentBounds;
use crate::segment_crypto::ObjectKeys;
use crate::segment_read::decode_segment;
use crate::segment_split::{
    SealedSegment, SegmentOrigin, SegmentSealer, order_segment_records, seal_bounded_segments,
};
use crate::store::LakeStore;

const OBSERVED_MS: i64 = 1_700_000_000_000;
const DAY: &str = "2023-11-14";
const UNBOUNDED_BYTES: u64 = 1 << 40;
const SESSION: &str = "sess-split";

fn record(seq: u64) -> LakeRecord {
    let mut fields = BTreeMap::new();
    fields.insert("tool".into(), format!("tool-{}", seq % 7));
    LakeRecord {
        event_id: format!("evt-{seq}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: SESSION.into(),
        session_id: SESSION.into(),
        tool_call_id: None,
        observed_time_ms: OBSERVED_MS,
        monotonic_ns: seq,
        received_at_ms: OBSERVED_MS,
        schema_rev: 1,
        fields,
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    }
}

fn records(count: u64) -> Vec<LakeRecord> {
    (0..count).map(record).collect()
}

fn seal(
    kek: &AeadKey,
    org: &OrgId,
    bounds: &SegmentBounds,
    input: Vec<LakeRecord>,
) -> Result<Vec<SealedSegment>, grdr_model::CodedError> {
    let sealer = SegmentSealer {
        org_id: org,
        org_kek: kek,
        class: RetentionClass::Activity,
        day: DAY,
        origin: SegmentOrigin::Flush,
    };
    seal_bounded_segments(&sealer, bounds, input)
}

fn lake_with(bounds: SegmentBounds) -> LakeStore<MemoryBlobStore> {
    LakeStore::open_in_memory(MemoryBlobStore::default(), AeadKey::generate().unwrap())
        .unwrap()
        .with_segment_bounds(bounds)
}

fn ctx() -> SingleCtx {
    SingleCtx::new(OrgId::new("org-split").unwrap())
}

fn append_batch(
    lake: &LakeStore<MemoryBlobStore>,
    ctx: &SingleCtx,
    offset: u64,
    rows: Vec<LakeRecord>,
) {
    lake.append(
        ctx,
        FencingToken::new(1),
        &LakeBatch {
            partition: 0,
            bus_offset: offset,
            lane: "activity".into(),
            records: rows,
            archive_bytes: Vec::new(),
        },
    )
    .unwrap();
}

fn timeline(
    lake: &LakeStore<MemoryBlobStore>,
    ctx: &SingleCtx,
) -> Result<Vec<String>, grdr_model::CodedError> {
    let result = lake.execute_query_ir(
        &TenantCtx::Single(ctx.clone()),
        &LakeQueryIr::Timeline {
            root_session_id: SESSION.into(),
            time_window: None,
            include_content: false,
            limit: 100_000,
        },
    )?;
    Ok(result
        .rows
        .into_iter()
        .filter_map(|row| row.event_id)
        .collect())
}

fn expected_event_ids(count: u64) -> Vec<String> {
    (0..count).map(|seq| format!("evt-{seq}")).collect()
}

fn sealed_len(count: u64) -> usize {
    let org = OrgId::new("org-split").unwrap();
    let kek = AeadKey::generate().unwrap();
    let bounds = SegmentBounds::new(usize::MAX, UNBOUNDED_BYTES);
    seal(&kek, &org, &bounds, records(count))
        .unwrap()
        .iter()
        .map(|s| s.bytes.len())
        .sum()
}

#[test]
fn splitter_cuts_segments_at_the_row_bound_and_keeps_order() {
    let org = OrgId::new("org-split").unwrap();
    let kek = AeadKey::generate().unwrap();
    let bounds = SegmentBounds::new(10, UNBOUNDED_BYTES);
    let mut input = records(25);
    input.reverse();
    order_segment_records(&mut input);
    let expected = input.clone();

    let sealed = seal(&kek, &org, &bounds, input).unwrap();

    let rows: Vec<usize> = sealed.iter().map(|s| s.records.len()).collect();
    assert_eq!(rows, vec![10, 10, 5]);
    let (key_id, dek) = derive_segment_dek(&kek, &org, RetentionClass::Activity.as_str(), DAY);
    let mut read_back = Vec::new();
    for seg in &sealed {
        let keys = ObjectKeys {
            org_id: &org,
            class_label: RetentionClass::Activity.as_str(),
            day: DAY,
            data_key_id: &key_id,
            rel_key: &seg.object_key,
            day_dek: &dek,
        };
        read_back.extend(decode_segment(&keys, seg.bytes.clone(), seg.row_count()).unwrap());
    }
    assert_eq!(read_back, expected);
}

#[test]
fn splitter_cuts_segments_at_the_byte_bound() {
    let org = OrgId::new("org-split").unwrap();
    let kek = AeadKey::generate().unwrap();
    let byte_bound = u64::try_from(sealed_len(10)).unwrap();
    let bounds = SegmentBounds::new(usize::MAX, byte_bound);

    let sealed = seal(&kek, &org, &bounds, records(60)).unwrap();

    assert!(
        sealed.len() > 5,
        "expected several segments, got {}",
        sealed.len()
    );
    assert!(sealed.iter().all(|s| s.size_bytes <= byte_bound));
    let total: usize = sealed.iter().map(|s| s.records.len()).sum();
    assert_eq!(total, 60);
}

#[test]
fn splitter_fails_closed_when_one_record_exceeds_the_byte_bound() {
    let org = OrgId::new("org-split").unwrap();
    let kek = AeadKey::generate().unwrap();
    let byte_bound = u64::try_from(sealed_len(1)).unwrap() - 1;
    let bounds = SegmentBounds::new(usize::MAX, byte_bound);

    let err = seal(&kek, &org, &bounds, records(3)).err().unwrap();

    assert_eq!(err.code, CODE_LAKE_IO);
    assert!(err.message.contains("segment bound"), "{}", err.message);
}

#[test]
fn flush_splits_a_busy_day_and_every_segment_reads_back() {
    let lake = lake_with(SegmentBounds::new(100, UNBOUNDED_BYTES));
    let ctx = ctx();
    append_batch(&lake, &ctx, 1, records(250));

    let flushed = lake
        .flush(&ctx, FencingToken::new(1), OBSERVED_MS + 1_000, OBSERVED_MS)
        .unwrap();

    assert_eq!(flushed.rows_flushed, 250);
    assert_eq!(flushed.segments_written, 3);
    assert_eq!(lake.active_segment_rows(&ctx).unwrap(), vec![100, 100, 50]);
    let manifest = lake
        .manifest(&TenantCtx::Single(ctx.clone()))
        .unwrap()
        .unwrap();
    assert_eq!(manifest.entries.len(), 3);
    assert_eq!(timeline(&lake, &ctx).unwrap(), expected_event_ids(250));
}

#[test]
fn flush_above_the_byte_bound_commits_nothing() {
    let byte_bound = u64::try_from(sealed_len(1)).unwrap() - 1;
    let lake = lake_with(SegmentBounds::new(100, byte_bound));
    let ctx = ctx();
    append_batch(&lake, &ctx, 1, records(5));

    let err = lake
        .flush(&ctx, FencingToken::new(1), OBSERVED_MS + 1_000, OBSERVED_MS)
        .unwrap_err();

    assert_eq!(err.code, CODE_LAKE_IO);
    assert!(lake.active_segment_rows(&ctx).unwrap().is_empty());
    assert!(
        lake.manifest(&TenantCtx::Single(ctx.clone()))
            .unwrap()
            .is_none()
    );
    assert_eq!(lake.daily_put_stats(&ctx, DAY).unwrap(), (0, 0));
    assert_eq!(timeline(&lake, &ctx).unwrap().len(), 5);
}

#[test]
fn compaction_output_obeys_the_bounds_and_a_second_pass_changes_nothing() {
    let lake = lake_with(SegmentBounds::new(100, UNBOUNDED_BYTES));
    let ctx = ctx();
    for round in 0..6u64 {
        let first = round * 30;
        append_batch(
            &lake,
            &ctx,
            round + 1,
            (first..first + 30).map(record).collect(),
        );
        lake.flush(&ctx, FencingToken::new(1), OBSERVED_MS + 1_000, OBSERVED_MS)
            .unwrap();
    }
    assert_eq!(lake.active_segment_rows(&ctx).unwrap(), vec![30; 6]);

    lake.compact_and_retain(&ctx, FencingToken::new(1), OBSERVED_MS)
        .unwrap();
    let after_first = lake.active_segment_rows(&ctx).unwrap();
    lake.compact_and_retain(&ctx, FencingToken::new(1), OBSERVED_MS)
        .unwrap();

    assert_eq!(after_first, vec![90, 90]);
    assert_eq!(lake.active_segment_rows(&ctx).unwrap(), after_first);
    assert_eq!(timeline(&lake, &ctx).unwrap(), expected_event_ids(180));
}

#[test]
fn rebuild_rewrites_a_segment_the_reader_rejects() {
    let lake = lake_with(SegmentBounds::new(1_000, UNBOUNDED_BYTES));
    let ctx = ctx();
    append_batch(&lake, &ctx, 1, records(250));
    lake.flush(&ctx, FencingToken::new(1), OBSERVED_MS + 1_000, OBSERVED_MS)
        .unwrap();
    assert_eq!(lake.active_segment_rows(&ctx).unwrap(), vec![250]);
    let lake = lake.with_segment_bounds(SegmentBounds::new(100, UNBOUNDED_BYTES));
    assert_eq!(timeline(&lake, &ctx).unwrap_err().code, CODE_LAKE_IO);

    let rebuilt = lake
        .rebuild_oversized_segments(&ctx, FencingToken::new(1), OBSERVED_MS)
        .unwrap();

    assert_eq!(rebuilt.segments_rewritten, 1);
    assert_eq!(rebuilt.segments_created, 3);
    assert_eq!(rebuilt.rows_rewritten, 250);
    assert_eq!(lake.active_segment_rows(&ctx).unwrap(), vec![100, 100, 50]);
    assert_eq!(timeline(&lake, &ctx).unwrap(), expected_event_ids(250));
    let again = lake
        .rebuild_oversized_segments(&ctx, FencingToken::new(1), OBSERVED_MS)
        .unwrap();
    assert_eq!(again.segments_rewritten, 0);
}

struct CatalogueState {
    keys: Vec<String>,
    rows: Vec<u64>,
    puts: (u64, u64),
}

fn flush_batch(
    lake: &LakeStore<MemoryBlobStore>,
    ctx: &SingleCtx,
    offset: u64,
    rows: Vec<LakeRecord>,
) {
    append_batch(lake, ctx, offset, rows);
    lake.flush(ctx, FencingToken::new(1), OBSERVED_MS + 1_000, OBSERVED_MS)
        .unwrap();
}

fn catalogue_state(lake: &LakeStore<MemoryBlobStore>, ctx: &SingleCtx) -> CatalogueState {
    let keys = lake
        .with_catalogue(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT object_key FROM lake_segments
                     WHERE organisation_id = ?1 AND logical_deleted_at_ms IS NULL
                     ORDER BY object_key",
                )
                .unwrap();
            stmt.query_map([ctx.organisation_id().as_str()], |r| r.get::<_, String>(0))
                .unwrap()
                .map(|key| key.unwrap())
                .collect()
        })
        .unwrap();
    CatalogueState {
        keys,
        rows: lake.active_segment_rows(ctx).unwrap(),
        puts: lake.daily_put_stats(ctx, DAY).unwrap(),
    }
}

fn assert_catalogue_unchanged(before: &CatalogueState, after: &CatalogueState) {
    assert_eq!(before.keys, after.keys);
    assert_eq!(before.rows, after.rows);
    assert_eq!(before.puts, after.puts);
}

fn flip_one_byte(lake: &LakeStore<MemoryBlobStore>, ctx: &SingleCtx, object_key: &str) {
    let path = TenantPath::parse(ctx, object_key).unwrap();
    let mut bytes = lake
        .blobs()
        .get(&TenantCtx::Single(ctx.clone()), &path)
        .unwrap()
        .unwrap()
        .bytes;
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x01;
    lake.blobs().put(ctx, &path, &bytes).unwrap();
}

#[test]
fn rebuild_rejects_a_blob_that_no_longer_matches_its_digest() {
    let lake = lake_with(SegmentBounds::new(1_000, UNBOUNDED_BYTES));
    let ctx = ctx();
    flush_batch(&lake, &ctx, 1, records(250));
    let lake = lake.with_segment_bounds(SegmentBounds::new(100, UNBOUNDED_BYTES));
    let before = catalogue_state(&lake, &ctx);
    flip_one_byte(&lake, &ctx, &before.keys[0]);

    let err = lake
        .rebuild_oversized_segments(&ctx, FencingToken::new(1), OBSERVED_MS)
        .unwrap_err();

    assert_eq!(err.code, CODE_LAKE_IO);
    assert_catalogue_unchanged(&before, &catalogue_state(&lake, &ctx));
}

#[test]
fn compaction_rejects_a_blob_that_no_longer_matches_its_digest() {
    let lake = lake_with(SegmentBounds::new(100, UNBOUNDED_BYTES));
    let ctx = ctx();
    flush_batch(&lake, &ctx, 1, (0..30).map(record).collect());
    flush_batch(&lake, &ctx, 2, (30..60).map(record).collect());
    let before = catalogue_state(&lake, &ctx);
    assert_eq!(before.rows, vec![30, 30]);
    flip_one_byte(&lake, &ctx, &before.keys[0]);

    let err = lake
        .compact_and_retain(&ctx, FencingToken::new(1), OBSERVED_MS)
        .unwrap_err();

    assert_eq!(err.code, CODE_LAKE_IO);
    assert_catalogue_unchanged(&before, &catalogue_state(&lake, &ctx));
}

#[test]
fn compaction_rejects_a_blob_that_disagrees_with_its_catalogue_row_count() {
    for recorded_rows in [10, 49] {
        let lake = lake_with(SegmentBounds::new(100, UNBOUNDED_BYTES));
        let ctx = ctx();
        flush_batch(&lake, &ctx, 1, (0..30).map(record).collect());
        flush_batch(&lake, &ctx, 2, (30..60).map(record).collect());
        let key = catalogue_state(&lake, &ctx).keys.remove(0);
        lake.with_catalogue(|conn| {
            conn.execute(
                "UPDATE lake_segments SET row_count = ?2 WHERE object_key = ?1",
                rusqlite::params![key, recorded_rows],
            )
            .unwrap()
        })
        .unwrap();
        let before = catalogue_state(&lake, &ctx);

        let err = lake
            .compact_and_retain(&ctx, FencingToken::new(1), OBSERVED_MS)
            .unwrap_err();

        assert_eq!(
            err.code, CODE_LAKE_IO,
            "catalogue row count {recorded_rows}"
        );
        assert_catalogue_unchanged(&before, &catalogue_state(&lake, &ctx));
    }
}

#[test]
fn rebuild_leaves_segments_under_legal_hold_untouched() {
    let lake = lake_with(SegmentBounds::new(1_000, UNBOUNDED_BYTES));
    let ctx = ctx();
    flush_batch(&lake, &ctx, 1, records(250));
    let lake = lake.with_segment_bounds(SegmentBounds::new(100, UNBOUNDED_BYTES));
    lake.place_hold(
        &ctx,
        &LegalHoldRequest {
            hold_id: "hold-activity".into(),
            scope: LegalHoldScope {
                tables: vec![RetentionClass::Activity],
                day_start: None,
                day_end: None,
                device_ids: Vec::new(),
                root_session_ids: Vec::new(),
            },
            reason: "incident".into(),
            incident_ref: None,
            created_by: "secops".into(),
            created_at_ms: OBSERVED_MS,
            expires_at_ms: None,
        },
    )
    .unwrap();
    let before = catalogue_state(&lake, &ctx);

    let held = lake
        .rebuild_oversized_segments(&ctx, FencingToken::new(1), OBSERVED_MS)
        .unwrap();

    assert_eq!(held.segments_held, 1);
    assert_eq!(held.segments_rewritten, 0);
    assert_catalogue_unchanged(&before, &catalogue_state(&lake, &ctx));

    lake.release_hold(&ctx, "hold-activity", OBSERVED_MS + 1)
        .unwrap();
    let released = lake
        .rebuild_oversized_segments(&ctx, FencingToken::new(1), OBSERVED_MS + 2)
        .unwrap();

    assert_eq!(released.segments_held, 0);
    assert_eq!(released.segments_rewritten, 1);
    assert_eq!(lake.active_segment_rows(&ctx).unwrap(), vec![100, 100, 50]);
}

#[test]
fn retention_and_rebuild_keep_hold_pinned_past_review_date() {
    let lake = lake_with(SegmentBounds::new(1_000, UNBOUNDED_BYTES));
    let ctx = ctx();
    flush_batch(&lake, &ctx, 1, records(250));
    let lake = lake.with_segment_bounds(SegmentBounds::new(100, UNBOUNDED_BYTES));
    let review_by_ms = OBSERVED_MS.saturating_add(1_000);
    lake.place_hold(
        &ctx,
        &LegalHoldRequest {
            hold_id: "hold-overdue".into(),
            scope: LegalHoldScope {
                tables: vec![RetentionClass::Activity],
                day_start: None,
                day_end: None,
                device_ids: Vec::new(),
                root_session_ids: Vec::new(),
            },
            reason: "pending review".into(),
            incident_ref: None,
            created_by: "dpo".into(),
            created_at_ms: OBSERVED_MS,
            expires_at_ms: Some(review_by_ms),
        },
    )
    .unwrap();
    let past_review_ms = review_by_ms.saturating_add(86_400_000_i64.saturating_mul(400));
    let before = catalogue_state(&lake, &ctx);

    let rebuilt = lake
        .rebuild_oversized_segments(&ctx, FencingToken::new(1), past_review_ms)
        .unwrap();
    assert_eq!(rebuilt.segments_held, 1);
    assert_eq!(rebuilt.segments_rewritten, 0);
    assert_catalogue_unchanged(&before, &catalogue_state(&lake, &ctx));

    let compacted = lake
        .compact_and_retain(&ctx, FencingToken::new(1), past_review_ms)
        .unwrap();
    assert!(compacted.segments_held >= 1);
    assert_eq!(compacted.segments_physically_deleted, 0);

    lake.release_hold(&ctx, "hold-overdue", past_review_ms.saturating_add(1))
        .unwrap();
    let after_release = lake
        .rebuild_oversized_segments(&ctx, FencingToken::new(1), past_review_ms.saturating_add(2))
        .unwrap();
    assert_eq!(after_release.segments_held, 0);
    assert_eq!(after_release.segments_rewritten, 1);
}
