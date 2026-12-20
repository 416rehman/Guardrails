// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{
    BlobMetadata, BlobObject, BlobPort, BlobVersionCondition, ByteRange, EventsPort, FencingToken,
    LakeAggOp, LakeAggSpec, LakeBatch, LakeObservable, LakePredicate, LakeQueryIr, LakeQueryResult,
    LakeRecord, LakeTimeWindow, OrgId, RetentionClass, SingleCtx, TenantCtx, TenantPath,
    TenantRelPath,
};
use grdr_ports_testkit::MemoryBlobStore;

use crate::segment_bounds::SegmentBounds;
use crate::store::LakeStore;

const DAY_MS: i64 = 86_400_000;
const BASE_MS: i64 = 1_700_000_000_000;
const WAIT: Duration = Duration::from_secs(60);

fn record(seq: u64, session: &str, observed_ms: i64, fields: &[(&str, String)]) -> LakeRecord {
    LakeRecord {
        event_id: format!("evt-{session}-{seq}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: session.into(),
        session_id: session.into(),
        tool_call_id: Some(format!("tc-{session}-{seq}")),
        observed_time_ms: observed_ms,
        monotonic_ns: seq,
        received_at_ms: observed_ms,
        schema_rev: 1,
        fields: fields
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect::<BTreeMap<_, _>>(),
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    }
}

fn ctx() -> SingleCtx {
    SingleCtx::new(OrgId::new("org-query").unwrap())
}

fn read_ctx() -> TenantCtx {
    TenantCtx::Single(ctx())
}

fn append_and_flush<B: BlobPort + Sync>(
    lake: &LakeStore<B>,
    offset: u64,
    records: Vec<LakeRecord>,
) {
    let ctx = ctx();
    let fence = FencingToken::new(1);
    lake.append(
        &ctx,
        fence,
        &LakeBatch {
            partition: 0,
            bus_offset: offset,
            lane: "activity".into(),
            records,
            archive_bytes: Vec::new(),
        },
    )
    .unwrap();
    lake.flush(&ctx, fence, i64::MAX, BASE_MS + 40 * DAY_MS)
        .unwrap();
}

fn scan(predicates: Vec<LakePredicate>, limit: usize) -> LakeQueryIr {
    LakeQueryIr::Scan {
        retention_class: RetentionClass::Activity,
        category: None,
        time_window: None,
        predicates,
        projection: vec!["event_id".into()],
        include_content: false,
        limit,
    }
}

fn equals(field: &str, value: &str) -> LakePredicate {
    LakePredicate {
        field: field.into(),
        equals: Some(value.into()),
        contains: None,
    }
}

fn run(lake: &LakeStore<MemoryBlobStore>, query: &LakeQueryIr) -> LakeQueryResult {
    lake.execute_query_ir(&read_ctx(), query).unwrap()
}

fn event_ids(result: &LakeQueryResult) -> Vec<String> {
    result
        .rows
        .iter()
        .filter_map(|row| row.event_id.clone())
        .collect()
}

fn lake() -> LakeStore<MemoryBlobStore> {
    LakeStore::open_in_memory(MemoryBlobStore::default(), AeadKey::generate().unwrap()).unwrap()
}

#[test]
fn numeric_min_and_max_compare_as_numbers() {
    let lake = lake();
    let rows = vec![
        record(9, "s", BASE_MS, &[("duration_ms", "9".into())]),
        record(100, "s", BASE_MS, &[("duration_ms", "100".into())]),
        record(25, "s", BASE_MS, &[("duration_ms", "25".into())]),
    ];
    lake.append(
        &ctx(),
        FencingToken::new(1),
        &LakeBatch {
            partition: 0,
            bus_offset: 1,
            lane: "activity".into(),
            records: rows,
            archive_bytes: Vec::new(),
        },
    )
    .unwrap();
    let aggregate = LakeQueryIr::Aggregate {
        retention_class: RetentionClass::Activity,
        time_window: None,
        group_by: vec!["category".into()],
        aggregations: ["duration_ms", "seq"]
            .into_iter()
            .flat_map(|field| {
                [(LakeAggOp::Min, "min"), (LakeAggOp::Max, "max")].map(|(op, label)| LakeAggSpec {
                    alias: format!("{label}_{field}"),
                    op,
                    field: Some(field.into()),
                })
            })
            .collect(),
        predicates: Vec::new(),
    };
    let check = |label: &str| {
        let answer = run(&lake, &aggregate);
        let columns = &answer.rows[0].columns;
        assert_eq!(columns["min_duration_ms"], "9", "{label}");
        assert_eq!(columns["max_duration_ms"], "100", "{label}");
        assert_eq!(columns["min_seq"], "9", "{label}");
        assert_eq!(columns["max_seq"], "100", "{label}");
    };
    check("tail");
    lake.flush(&ctx(), FencingToken::new(1), i64::MAX, BASE_MS)
        .unwrap();
    check("segment");
}

#[test]
fn approximate_distinct_counts_a_large_set_within_sketch_error() {
    let lake = lake();
    let distinct = 20_000u64;
    let rows: Vec<LakeRecord> = (0..distinct)
        .map(|n| record(n, "s", BASE_MS, &[("target", format!("target-{n}"))]))
        .collect();
    append_and_flush(&lake, 1, rows);
    let result = run(
        &lake,
        &LakeQueryIr::Aggregate {
            retention_class: RetentionClass::Activity,
            time_window: None,
            group_by: Vec::new(),
            aggregations: vec![LakeAggSpec {
                alias: "targets".into(),
                op: LakeAggOp::ApproxDistinct,
                field: Some("target".into()),
            }],
            predicates: Vec::new(),
        },
    );
    let estimate: f64 = result.rows[0].columns["targets"].parse().unwrap();
    let error = (estimate - 20_000.0).abs() / 20_000.0;
    assert!(error < 0.03, "estimate {estimate} is {error} off");
}

#[test]
fn a_time_window_skips_segments_outside_it() {
    let lake = lake();
    for day in 0..3i64 {
        let observed = BASE_MS + day * DAY_MS;
        let session = format!("s{day}");
        append_and_flush(
            &lake,
            u64::try_from(day).unwrap() + 1,
            vec![record(1, &session, observed, &[])],
        );
    }
    let window = LakeTimeWindow {
        start_ms: Some(BASE_MS + DAY_MS),
        end_ms: Some(BASE_MS + DAY_MS + 1_000),
    };
    let mut query = scan(Vec::new(), 10);
    if let LakeQueryIr::Scan { time_window, .. } = &mut query {
        *time_window = Some(window);
    }
    let result = run(&lake, &query);
    assert_eq!(event_ids(&result), vec!["evt-s1-1"]);
    assert_eq!(result.scanned_segments, 1);
    assert_eq!(result.scanned_row_groups, 1);
}

#[test]
fn an_inverted_time_window_is_rejected() {
    let lake = lake();
    let mut query = scan(Vec::new(), 10);
    if let LakeQueryIr::Scan { time_window, .. } = &mut query {
        *time_window = Some(LakeTimeWindow {
            start_ms: Some(10),
            end_ms: Some(1),
        });
    }
    let err = lake.execute_query_ir(&read_ctx(), &query).unwrap_err();
    assert_eq!(err.code, grdr_ports::CODE_LAKE_INVALID_QUERY);
}

fn rule_segments(bounds: SegmentBounds) -> LakeStore<MemoryBlobStore> {
    let lake = lake().with_segment_bounds(bounds);
    for (offset, prefix) in [(1u64, "a"), (2, "b"), (3, "c")] {
        let rows = (0..40u64)
            .map(|n| {
                record(
                    n,
                    &format!("s-{prefix}"),
                    BASE_MS,
                    &[("rule_id", format!("rule-{prefix}-{n:03}"))],
                )
            })
            .collect();
        append_and_flush(&lake, offset, rows);
    }
    lake
}

#[test]
fn an_equality_on_a_promoted_column_reads_only_the_row_groups_that_can_match() {
    let lake = rule_segments(SegmentBounds::new(1_000, u64::MAX).with_bloom_filter_min_rows(1));
    let hit = run(&lake, &scan(vec![equals("rule_id", "rule-b-007")], 10));
    assert_eq!(event_ids(&hit), vec!["evt-s-b-7"]);
    assert_eq!(hit.scanned_segments, 1, "bloom filters rule out the others");
    assert_eq!(hit.scanned_row_groups, 1);

    // Inside segment b's value range yet absent from it: the filter alone rules every segment out.
    let miss = run(&lake, &scan(vec![equals("rule_id", "rule-b-007x")], 10));
    assert!(miss.rows.is_empty());
    assert_eq!(miss.scanned_row_groups, 0);
}

#[test]
fn statistics_rule_out_row_groups_when_no_filter_exists() {
    let lake = rule_segments(SegmentBounds::new(1_000, u64::MAX).with_bloom_filter_min_rows(1_000));
    let hit = run(&lake, &scan(vec![equals("rule_id", "rule-c-013")], 10));
    assert_eq!(event_ids(&hit), vec!["evt-s-c-13"]);
    assert_eq!(hit.scanned_segments, 3, "every footer is read");
    assert_eq!(hit.scanned_row_groups, 1, "only one row group can match");
}

#[test]
fn an_equality_on_a_promoted_integer_uses_statistics() {
    let lake = lake().with_segment_bounds(SegmentBounds::new(1_000, u64::MAX));
    for (offset, base) in [(1u64, 0u64), (2, 1_000), (3, 2_000)] {
        let rows = (0..20u64)
            .map(|n| {
                record(
                    base + n,
                    "s",
                    BASE_MS,
                    &[("duration_ms", (base + n).to_string())],
                )
            })
            .collect();
        append_and_flush(&lake, offset, rows);
    }
    let hit = run(&lake, &scan(vec![equals("duration_ms", "1005")], 10));
    assert_eq!(event_ids(&hit), vec!["evt-s-1005"]);
    assert_eq!(hit.scanned_row_groups, 1);
}

#[test]
fn a_lookup_opens_only_the_segments_that_hold_the_observable() {
    let lake = lake();
    for (offset, host) in [(1u64, "alpha"), (2, "needle"), (3, "gamma")] {
        let mut rec = record(offset, host, BASE_MS, &[]);
        rec.observables.push(LakeObservable {
            observable_type: "host".into(),
            value: format!("{host}.example.test"),
        });
        append_and_flush(&lake, offset, vec![rec]);
    }
    let lookup = |value: &str| LakeQueryIr::Lookup {
        observable_type: Some("host".into()),
        value: value.into(),
        limit: 10,
    };
    let hit = run(&lake, &lookup("needle.example.test"));
    assert_eq!(hit.rows.len(), 1);
    assert_eq!(hit.scanned_segments, 1);
    let miss = run(&lake, &lookup("absent.example.test"));
    assert!(miss.rows.is_empty());
    assert_eq!(miss.scanned_segments, 0);
}

#[test]
fn a_query_merges_the_unflushed_tail_with_the_committed_segments() {
    let lake = lake();
    append_and_flush(&lake, 1, vec![record(1, "s", BASE_MS, &[])]);
    let ctx = ctx();
    lake.append(
        &ctx,
        FencingToken::new(1),
        &LakeBatch {
            partition: 0,
            bus_offset: 2,
            lane: "activity".into(),
            records: vec![record(2, "s", BASE_MS, &[])],
            archive_bytes: Vec::new(),
        },
    )
    .unwrap();
    let before = run(&lake, &scan(Vec::new(), 10));
    assert_eq!(before.tail_rows_merged, 1);
    assert_eq!(event_ids(&before).len(), 2);
}

struct GatedBlobs {
    inner: MemoryBlobStore,
    open: Mutex<bool>,
    changed: Condvar,
    parked: AtomicUsize,
}

impl GatedBlobs {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            open: Mutex::new(true),
            changed: Condvar::new(),
            parked: AtomicUsize::new(0),
        }
    }

    fn set_open(&self, open: bool) {
        *self.open.lock().unwrap() = open;
        self.changed.notify_all();
    }

    fn wait_until_open(&self) {
        let mut open = self.open.lock().unwrap();
        if !*open {
            self.parked.fetch_add(1, Ordering::SeqCst);
        }
        while !*open {
            open = self.changed.wait(open).unwrap();
        }
    }
}

impl BlobPort for GatedBlobs {
    fn put(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
    ) -> Result<BlobMetadata, CodedError> {
        self.inner.put(ctx, path, bytes)
    }

    fn put_versioned(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
        condition: &BlobVersionCondition,
    ) -> Result<BlobMetadata, CodedError> {
        self.inner.put_versioned(ctx, path, bytes, condition)
    }

    fn get(&self, ctx: &TenantCtx, path: &TenantPath) -> Result<Option<BlobObject>, CodedError> {
        self.wait_until_open();
        self.inner.get(ctx, path)
    }

    fn get_range(
        &self,
        ctx: &TenantCtx,
        path: &TenantPath,
        range: ByteRange,
    ) -> Result<Option<Vec<u8>>, CodedError> {
        self.wait_until_open();
        self.inner.get_range(ctx, path, range)
    }

    fn list(
        &self,
        ctx: &TenantCtx,
        prefix: &TenantRelPath,
    ) -> Result<Vec<BlobMetadata>, CodedError> {
        self.inner.list(ctx, prefix)
    }

    fn delete(&self, ctx: &SingleCtx, path: &TenantPath) -> Result<bool, CodedError> {
        self.inner.delete(ctx, path)
    }
}

#[test]
fn append_and_flush_proceed_while_a_query_waits_on_object_reads() {
    let blobs = Arc::new(GatedBlobs::new());
    let lake = LakeStore::open_in_memory(
        SharedBlobs(Arc::clone(&blobs)),
        AeadKey::generate().unwrap(),
    )
    .unwrap();
    append_and_flush(&lake, 1, vec![record(1, "s", BASE_MS, &[])]);
    blobs.set_open(false);

    std::thread::scope(|scope| {
        let reader = scope.spawn(|| lake.execute_query_ir(&read_ctx(), &scan(Vec::new(), 10)));
        let deadline = Instant::now() + WAIT;
        while blobs.parked.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < deadline,
                "the query never reached the store"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        append_and_flush(&lake, 2, vec![record(2, "s", BASE_MS, &[])]);
        blobs.set_open(true);
        let answer = reader.join().unwrap().unwrap();
        assert!(!answer.rows.is_empty());
    });
    let after = lake
        .execute_query_ir(&read_ctx(), &scan(Vec::new(), 10))
        .unwrap();
    assert_eq!(after.rows.len(), 2);
}

struct SharedBlobs(Arc<GatedBlobs>);

impl BlobPort for SharedBlobs {
    fn put(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
    ) -> Result<BlobMetadata, CodedError> {
        self.0.put(ctx, path, bytes)
    }

    fn put_versioned(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
        condition: &BlobVersionCondition,
    ) -> Result<BlobMetadata, CodedError> {
        self.0.put_versioned(ctx, path, bytes, condition)
    }

    fn get(&self, ctx: &TenantCtx, path: &TenantPath) -> Result<Option<BlobObject>, CodedError> {
        self.0.get(ctx, path)
    }

    fn get_range(
        &self,
        ctx: &TenantCtx,
        path: &TenantPath,
        range: ByteRange,
    ) -> Result<Option<Vec<u8>>, CodedError> {
        self.0.get_range(ctx, path, range)
    }

    fn list(
        &self,
        ctx: &TenantCtx,
        prefix: &TenantRelPath,
    ) -> Result<Vec<BlobMetadata>, CodedError> {
        self.0.list(ctx, prefix)
    }

    fn delete(&self, ctx: &SingleCtx, path: &TenantPath) -> Result<bool, CodedError> {
        self.0.delete(ctx, path)
    }
}

#[test]
fn compaction_merges_a_day_without_holding_more_rows_than_the_buffer() {
    let bounds = SegmentBounds::new(100, u64::MAX).with_compaction_merge_buffer_rows(40);
    let lake = lake().with_segment_bounds(bounds);
    for round in 0..10u64 {
        let rows = (round * 10..round * 10 + 10)
            .map(|n| record(n, "s", BASE_MS, &[]))
            .collect();
        append_and_flush(&lake, round + 1, rows);
    }
    assert_eq!(lake.active_segment_rows(&ctx()).unwrap(), vec![10; 10]);

    let stats = lake.compaction_pass_for_test(&ctx(), BASE_MS).unwrap();

    assert!(stats.peak_rows_in_memory <= 40, "{stats:?}");
    assert_eq!(stats.compacted_groups, 3);
    assert_eq!(lake.active_segment_rows(&ctx()).unwrap(), vec![40, 40, 20]);
    let all = run(&lake, &scan(Vec::new(), 1_000));
    assert_eq!(all.rows.len(), 100);
}

#[test]
fn a_query_that_outgrows_the_memory_pool_fails_instead_of_spilling() {
    let lake = lake().with_segment_bounds(
        SegmentBounds::new(100_000, u64::MAX).with_query_memory_bytes(64 * 1024),
    );
    let rows = (0..20_000u64)
        .map(|n| record(n, "s", BASE_MS, &[("target", format!("target-{n:08}"))]))
        .collect();
    append_and_flush(&lake, 1, rows);
    let err = lake
        .execute_query_ir(
            &read_ctx(),
            &LakeQueryIr::Aggregate {
                retention_class: RetentionClass::Activity,
                time_window: None,
                group_by: vec!["target".into()],
                aggregations: vec![LakeAggSpec {
                    alias: "events".into(),
                    op: LakeAggOp::Count,
                    field: None,
                }],
                predicates: Vec::new(),
            },
        )
        .unwrap_err();
    assert_eq!(err.code, grdr_ports::CODE_LAKE_IO);
    assert!(err.message.contains("query engine"), "{}", err.message);
}

#[test]
fn lookup_filters_unflushed_tail_rows_by_observable() {
    let lake = lake();
    let mut with_obs = record(1, "s", BASE_MS, &[]);
    with_obs.observables = vec![LakeObservable {
        observable_type: "host".into(),
        value: "wanted.example.test".into(),
    }];
    let without_obs = record(2, "s", BASE_MS + 1, &[]);
    lake.append(
        &ctx(),
        FencingToken::new(1),
        &LakeBatch {
            partition: 0,
            bus_offset: 1,
            lane: "activity".into(),
            records: vec![without_obs, with_obs],
            archive_bytes: Vec::new(),
        },
    )
    .unwrap();

    let answer = run(
        &lake,
        &LakeQueryIr::Lookup {
            observable_type: Some("host".into()),
            value: "wanted.example.test".into(),
            limit: 10,
        },
    );
    assert_eq!(answer.rows.len(), 1);
    assert_eq!(answer.rows[0].event_id.as_deref(), Some("evt-s-1"));
}

#[test]
fn map_values_honors_sliced_record_batch_offsets() {
    use arrow::array::Array as _;
    let columns = crate::lake_columns::LakeColumns::get().unwrap();
    let rows = vec![
        record(0, "s", BASE_MS, &[("k", "v0".into())]),
        record(1, "s", BASE_MS + 1, &[("k", "v1".into())]),
        record(2, "s", BASE_MS + 2, &[("k", "v2".into())]),
    ];
    let batch = crate::record_batch::records_to_batch(columns, &rows).unwrap();
    let sliced = batch.slice(1, 2);
    let array =
        crate::query_scan::map_values(&sliced, crate::lake_columns::COL_FIELDS, "k").unwrap();
    let values = array
        .as_any()
        .downcast_ref::<arrow::array::StringArray>()
        .unwrap();
    assert_eq!(values.len(), 2);
    assert_eq!(values.value(0), "v1");
    assert_eq!(values.value(1), "v2");
}

#[test]
fn query_bounds_reject_deep_export_cursor_and_excess_group_by_and_default_hunt_limit() {
    let bounds = SegmentBounds::new(1_000, u64::MAX);
    let export_err = crate::query_shape::QueryShape::for_query(
        &LakeQueryIr::Export {
            retention_class: Some(RetentionClass::Activity),
            cursor: Some((bounds.query_max_rows() + 1).to_string()),
            include_content: false,
            limit: 10,
        },
        &bounds,
    )
    .err()
    .unwrap();
    assert_eq!(export_err.code, grdr_ports::CODE_LAKE_INVALID_QUERY);

    let group_err = crate::query_shape::QueryShape::for_query(
        &LakeQueryIr::Aggregate {
            retention_class: RetentionClass::Activity,
            time_window: None,
            group_by: (0..=bounds.query_max_group_by_keys())
                .map(|i| format!("field_{i}"))
                .collect(),
            aggregations: vec![LakeAggSpec {
                alias: "c".into(),
                op: LakeAggOp::Count,
                field: None,
            }],
            predicates: Vec::new(),
        },
        &bounds,
    )
    .err()
    .unwrap();
    assert_eq!(group_err.code, grdr_ports::CODE_LAKE_INVALID_QUERY);

    let hunt_shape = crate::query_shape::QueryShape::for_query(
        &LakeQueryIr::Hunt {
            sql_select: "SELECT event_id FROM activity".into(),
            time_window: None,
            include_content: false,
            limit: 0,
        },
        &bounds,
    )
    .unwrap();
    assert!(matches!(
        hunt_shape.plan,
        crate::query_shape::PlanSpec::Rows { fetch, .. } if fetch == bounds.query_default_rows()
    ));
}

#[test]
fn content_policy_check_is_case_insensitive() {
    let err = crate::query_policy::validate_query_content_policy(&LakeQueryIr::Scan {
        retention_class: RetentionClass::Activity,
        category: None,
        time_window: None,
        predicates: Vec::new(),
        projection: vec!["CONTENT.prompt_body".into()],
        include_content: false,
        limit: 10,
    })
    .unwrap_err();
    assert_eq!(err.code, grdr_ports::CODE_LAKE_INVALID_QUERY);
}
