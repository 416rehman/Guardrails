// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Prints the size and latency table of the trace-storage audit for this build.
//!
//! `GRDR_LAKE_REPORT_ROWS=1000000 cargo test -p grdr-lake --release --test lake_scale_report
//! -- --ignored --nocapture`

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use grdr_blob::FilesystemBlobStore;
use grdr_crypto::AeadKey;
use grdr_lake::LakeStore;
use grdr_ports::{
    EventsPort, FencingToken, LakeBatch, LakePredicate, LakeQueryIr, LakeRecord, OrgId,
    RetentionClass, SingleCtx, TenantCtx,
};

const BASE_MS: i64 = 1_700_000_000_000;
const DEFAULT_ROWS: u64 = 200_000;
const APPEND_ROWS: u64 = 20_000;
const TIMELINE_PAGE: usize = 1_000;
const TIMELINE_RUNS: usize = 5;
const AUDIT_BYTES_PER_ROW: f64 = 1_426.0;
const TARGET_FRACTION: f64 = 0.25;
const ARCHIVE_BYTES_PER_ROW: usize = 380;
const ACTION_CLASSES: [&str; 4] = ["exec", "read", "write", "network"];
const VERDICTS: [&str; 4] = ["allow", "allow", "allow", "block"];

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(seed: u64, len: usize) -> String {
    let mut state = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    let mut out = String::with_capacity(len);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push_str(&format!("{:016x}", state >> 3));
    }
    out.truncate(len);
    out
}

fn record(i: u64) -> LakeRecord {
    let slot = usize::try_from(i % 4).unwrap_or(0);
    let fields: BTreeMap<String, String> = [
        ("tool", format!("tool-{}", i % 6)),
        ("target", format!("src/module_{}/file.rs", i % 977)),
        (
            "action_class",
            ACTION_CLASSES
                .get(slot)
                .copied()
                .unwrap_or("exec")
                .to_string(),
        ),
        (
            "verdict",
            VERDICTS.get(slot).copied().unwrap_or("allow").to_string(),
        ),
        ("rule_id", format!("rule-{}", i % 40)),
        ("duration_ms", (10 + i % 900).to_string()),
        ("input_tokens", (200 + i % 3_000).to_string()),
        ("output_tokens", (20 + i % 700).to_string()),
        ("trace_id", hex(i / 500, 32)),
        ("span_id", hex(i, 16)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    LakeRecord {
        event_id: format!("evt-{i:012}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq: i,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: "sess-big".into(),
        session_id: "sess-big".into(),
        tool_call_id: Some(format!("tc-{i}")),
        observed_time_ms: BASE_MS + i64::try_from(i / 100).unwrap_or(0),
        monotonic_ns: i,
        received_at_ms: BASE_MS,
        schema_rev: 1,
        fields,
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    }
}

fn dir_bytes(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                dir_bytes(&path)
            } else {
                entry.metadata().map_or(0, |m| m.len())
            }
        })
        .sum()
}

fn p95(mut runs: Vec<Duration>) -> Duration {
    runs.sort();
    let index = (runs.len() * 95).div_ceil(100).saturating_sub(1);
    runs.get(index).copied().unwrap_or_default()
}

#[test]
#[ignore = "prints the audit table; run with --ignored --nocapture"]
fn storage_and_latency_report() {
    let rows: u64 = std::env::var("GRDR_LAKE_REPORT_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_ROWS);
    let dir =
        TempDir(std::env::temp_dir().join(format!("grdr-lake-report-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let catalogue = dir.0.join("catalogue.sqlite3");
    let blobs = FilesystemBlobStore::open(&dir.0.join("blobs")).unwrap();
    let lake = LakeStore::open(&catalogue, blobs, AeadKey::generate().unwrap()).unwrap();
    let ctx = SingleCtx::new(OrgId::new("org-report").unwrap());
    let read_ctx = TenantCtx::Single(ctx.clone());
    let fence = FencingToken::new(1);

    for (index, start) in (0..rows)
        .step_by(usize::try_from(APPEND_ROWS).unwrap())
        .enumerate()
    {
        let offset = u64::try_from(index).unwrap() + 1;
        let end = (start + APPEND_ROWS).min(rows);
        lake.append(
            &ctx,
            fence,
            &LakeBatch {
                partition: 0,
                bus_offset: offset,
                lane: "activity".into(),
                records: (start..end).map(record).collect(),
                archive_bytes: hex(
                    start,
                    ARCHIVE_BYTES_PER_ROW * usize::try_from(end - start).unwrap(),
                )
                .into_bytes(),
            },
        )
        .unwrap();
    }
    let flush_started = Instant::now();
    lake.flush(&ctx, fence, i64::MAX, BASE_MS).unwrap();
    let flush_time = flush_started.elapsed();

    let timeline = || {
        let started = Instant::now();
        let answer = lake
            .execute_query_ir(
                &read_ctx,
                &LakeQueryIr::Timeline {
                    root_session_id: "sess-big".into(),
                    time_window: None,
                    include_content: false,
                    limit: TIMELINE_PAGE,
                },
            )
            .unwrap();
        assert_eq!(
            answer.rows.len(),
            TIMELINE_PAGE.min(usize::try_from(rows).unwrap())
        );
        started.elapsed()
    };
    let timeline_p95 = p95((0..TIMELINE_RUNS).map(|_| timeline()).collect());

    let scan_started = Instant::now();
    let scan = lake
        .execute_query_ir(
            &read_ctx,
            &LakeQueryIr::Scan {
                retention_class: RetentionClass::Activity,
                category: None,
                time_window: None,
                predicates: vec![LakePredicate {
                    field: "rule_id".into(),
                    equals: Some("rule-7".into()),
                    contains: None,
                }],
                projection: vec!["event_id".into()],
                include_content: false,
                limit: 100,
            },
        )
        .unwrap();
    let scan_time = scan_started.elapsed();

    let blob_bytes = dir_bytes(&dir.0.join("blobs"));
    let catalogue_bytes = std::fs::metadata(&catalogue).map_or(0, |m| m.len());
    let per_row = blob_bytes as f64 / rows as f64;
    println!(
        "| Records | Lake + archive bytes | Bytes/row | Catalogue | Flush | Timeline p95 ({TIMELINE_PAGE} rows) | Scan rule_id (limit 100) |"
    );
    println!("|---|---|---|---|---|---|---|");
    println!(
        "| {rows} | {blob_bytes} | {per_row:.1} | {catalogue_bytes} | {flush_time:.2?} | {timeline_p95:.2?} | {scan_time:.2?} ({} row groups) |",
        scan.scanned_row_groups
    );
    assert!(
        per_row <= AUDIT_BYTES_PER_ROW * TARGET_FRACTION,
        "{per_row:.1} bytes per row exceeds {:.1}% of the audited {AUDIT_BYTES_PER_ROW} bytes per row",
        TARGET_FRACTION * 100.0
    );
}
