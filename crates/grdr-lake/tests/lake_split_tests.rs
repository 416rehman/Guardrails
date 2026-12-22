// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::ops::Range;
use std::path::{Path, PathBuf};

use grdr_blob::FilesystemBlobStore;
use grdr_crypto::AeadKey;
use grdr_lake::LakeStore;
use grdr_model::CodedError;
use grdr_ports::{
    EventsPort, FencingToken, LakeAggOp, LakeAggSpec, LakeBatch, LakeQueryIr, LakeQueryRow,
    LakeRecord, OrgId, RetentionClass, SingleCtx, TenantCtx,
};
use rusqlite::{Connection, OpenFlags};

const BASE_MS: i64 = 1_700_000_000_000;
const NOW_MS: i64 = BASE_MS + 1_000_000;
const TOTAL_ROWS: u64 = 2_000_000;
const ROWS_PER_SESSION: u64 = 100_000;
const SESSIONS: u64 = TOTAL_ROWS / ROWS_PER_SESSION;
const BULK_ROWS: u64 = 1_800_000;
const BULK_APPEND_ROWS: u64 = 20_000;
const TRICKLE_FLUSH_ROWS: u64 = 50_000;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Copy)]
struct ActiveSegment {
    rows: u64,
    bytes: u64,
}

fn session_id(session: u64) -> String {
    format!("sess-{session}")
}

fn record(i: u64) -> LakeRecord {
    let session = session_id(i / ROWS_PER_SESSION);
    let mut fields = BTreeMap::new();
    fields.insert("tool".into(), format!("tool-{}", i % 6));
    fields.insert("target".into(), format!("src/module_{}/file.rs", i % 977));
    LakeRecord {
        event_id: format!("evt-{i}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq: i,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: session.clone(),
        session_id: session,
        tool_call_id: None,
        observed_time_ms: BASE_MS + i64::try_from(i / 100).unwrap_or(0),
        monotonic_ns: i,
        received_at_ms: BASE_MS,
        schema_rev: 1,
        fields,
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    }
}

fn append_rows(
    lake: &LakeStore<FilesystemBlobStore>,
    ctx: &SingleCtx,
    offset: u64,
    rows: Range<u64>,
) -> Result<u64, CodedError> {
    lake.append(
        ctx,
        FencingToken::new(1),
        &LakeBatch {
            partition: 0,
            bus_offset: offset,
            lane: "activity".into(),
            records: rows.map(record).collect(),
            archive_bytes: Vec::new(),
        },
    )
}

fn session_event_ids(session: u64) -> Vec<String> {
    let first = session * ROWS_PER_SESSION;
    (first..first + ROWS_PER_SESSION)
        .map(|i| format!("evt-{i}"))
        .collect()
}

fn event_ids(rows: Vec<LakeQueryRow>) -> Vec<String> {
    rows.into_iter().filter_map(|row| row.event_id).collect()
}

fn active_segments(catalogue: &Path) -> Result<Vec<ActiveSegment>, Box<dyn std::error::Error>> {
    let conn = Connection::open_with_flags(catalogue, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT row_count, size_bytes FROM lake_segments
         WHERE logical_deleted_at_ms IS NULL ORDER BY segment_id",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
    let mut segments = Vec::new();
    for row in rows {
        let (row_count, size_bytes) = row?;
        segments.push(ActiveSegment {
            rows: u64::try_from(row_count)?,
            bytes: u64::try_from(size_bytes)?,
        });
    }
    Ok(segments)
}

fn assert_within_bounds(segments: &[ActiveSegment], row_bound: u64, byte_bound: u64) {
    assert!(
        segments
            .iter()
            .all(|s| s.rows <= row_bound && s.bytes <= byte_bound),
        "segment above the row or byte bound: {segments:?}"
    );
    assert_eq!(segments.iter().map(|s| s.rows).sum::<u64>(), TOTAL_ROWS);
}

#[test]
fn two_million_records_in_one_day_flush_compact_and_read_back() {
    let limits = grdr_schema::limits::load_embedded_limits()
        .unwrap()
        .server
        .lake;
    let row_bound = u64::from(limits.row_group_max_rows);
    let byte_bound = limits.segment_max_bytes;

    let dir = TempDir(std::env::temp_dir().join(format!("grdr-lake-split-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let catalogue = dir.0.join("catalogue.sqlite3");
    let blobs = FilesystemBlobStore::open(&dir.0.join("blobs")).unwrap();
    let lake = LakeStore::open(&catalogue, blobs, AeadKey::generate().unwrap()).unwrap();
    let ctx = SingleCtx::new(OrgId::new("org-split-2m").unwrap());
    let read_ctx = TenantCtx::Single(ctx.clone());
    let fence = FencingToken::new(1);

    let mut offset = 0;
    for start in (0..BULK_ROWS).step_by(usize::try_from(BULK_APPEND_ROWS).unwrap()) {
        offset += 1;
        append_rows(&lake, &ctx, offset, start..start + BULK_APPEND_ROWS).unwrap();
    }
    let bulk = lake.flush(&ctx, fence, NOW_MS, NOW_MS).unwrap();
    assert_eq!(bulk.rows_flushed, usize::try_from(BULK_ROWS).unwrap());
    assert!(bulk.segments_written >= usize::try_from(BULK_ROWS.div_ceil(row_bound)).unwrap());
    let manifest = lake.manifest(&read_ctx).unwrap().unwrap();
    assert!(manifest.entries.iter().all(|e| e.row_count <= row_bound));
    assert!(manifest.entries.iter().all(|e| e.size_bytes <= byte_bound));

    for start in (BULK_ROWS..TOTAL_ROWS).step_by(usize::try_from(TRICKLE_FLUSH_ROWS).unwrap()) {
        offset += 1;
        append_rows(&lake, &ctx, offset, start..start + TRICKLE_FLUSH_ROWS).unwrap();
        lake.flush(&ctx, fence, NOW_MS, NOW_MS).unwrap();
    }
    let before_compaction = active_segments(&catalogue).unwrap();
    assert_within_bounds(&before_compaction, row_bound, byte_bound);

    lake.compact_and_retain(&ctx, fence, NOW_MS).unwrap();
    let after_compaction = active_segments(&catalogue).unwrap();
    assert_ne!(after_compaction.len(), before_compaction.len());
    assert_within_bounds(&after_compaction, row_bound, byte_bound);

    let mut seen = vec![false; usize::try_from(TOTAL_ROWS).unwrap()];
    let mut read_back = 0u64;
    for session in 0..SESSIONS {
        let timeline = lake
            .execute_query_ir(
                &read_ctx,
                &LakeQueryIr::Timeline {
                    root_session_id: session_id(session),
                    time_window: None,
                    include_content: false,
                    limit: usize::try_from(ROWS_PER_SESSION).unwrap(),
                },
            )
            .unwrap();
        let ids = event_ids(timeline.rows);
        assert_eq!(
            ids,
            session_event_ids(session),
            "timeline of session {session}"
        );
        for id in &ids {
            let index = id.strip_prefix("evt-").unwrap().parse::<usize>().unwrap();
            assert!(!seen[index], "{id} read twice");
            seen[index] = true;
        }
        read_back += u64::try_from(ids.len()).unwrap();
    }
    assert_eq!(read_back, TOTAL_ROWS);
    assert!(seen.iter().all(|&was_read| was_read));

    let scan = lake
        .execute_query_ir(
            &read_ctx,
            &LakeQueryIr::Scan {
                retention_class: RetentionClass::Activity,
                category: None,
                time_window: None,
                predicates: Vec::new(),
                projection: vec!["event_id".into()],
                include_content: false,
                limit: usize::try_from(ROWS_PER_SESSION).unwrap(),
            },
        )
        .unwrap();
    assert_eq!(scan.rows.len(), usize::try_from(ROWS_PER_SESSION).unwrap());
    assert_eq!(
        scan.scanned_segments, 1,
        "a satisfied limit stops reading after the first segment"
    );
    assert_eq!(scan.scanned_row_groups, scan.scanned_segments);

    let per_session = lake
        .execute_query_ir(
            &read_ctx,
            &LakeQueryIr::Aggregate {
                retention_class: RetentionClass::Activity,
                time_window: None,
                group_by: vec!["root_session_id".into()],
                aggregations: vec![LakeAggSpec {
                    alias: "events".into(),
                    op: LakeAggOp::Count,
                    field: None,
                }],
                predicates: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(per_session.scanned_segments, after_compaction.len());
    let counts: Vec<u64> = per_session
        .rows
        .iter()
        .map(|row| row.columns["events"].parse().unwrap())
        .collect();
    assert_eq!(
        counts,
        vec![ROWS_PER_SESSION; usize::try_from(SESSIONS).unwrap()]
    );
}
