// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail the test by panicking"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use grdr_blob::FilesystemBlobStore;
use grdr_crypto::AeadKey;
use grdr_lake::LakeStore;
use grdr_ports::{
    BlobPort, CODE_LAKE_HOLD_ACTIVE, CODE_LAKE_IO, EventsPort, FencingToken, LakeBatch,
    LakeObservable, LakeQueryIr, LakeRecord, LegalHoldRequest, LegalHoldScope, OrgId,
    RetentionClass, SingleCtx, TenantCtx, TenantPath,
};
use rusqlite::{Connection, OpenFlags};

const DAY1_MS: i64 = 1_700_000_000_000;
const DAY2_MS: i64 = DAY1_MS + 86_400_000;
const FENCE: FencingToken = FencingToken::new(1);

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    _dir: TempDir,
    catalogue: PathBuf,
    lake: LakeStore<FilesystemBlobStore>,
    ctx: SingleCtx,
}

fn fixture(name: &str) -> Fixture {
    let dir = TempDir(std::env::temp_dir().join(format!(
        "grdr-lake-erase-arch-{name}-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&dir.0);
    let catalogue = dir.0.join("catalogue.sqlite3");
    let blobs = FilesystemBlobStore::open(&dir.0.join("blobs")).unwrap();
    let lake = LakeStore::open(&catalogue, blobs, AeadKey::generate().unwrap()).unwrap();
    Fixture {
        _dir: dir,
        catalogue,
        lake,
        ctx: SingleCtx::new(OrgId::new("org-erase").unwrap()),
    }
}

fn record(id: &str, seq: u64, session: &str, observed_ms: i64, device: &str) -> LakeRecord {
    LakeRecord {
        event_id: id.into(),
        device_id: device.into(),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: session.into(),
        session_id: session.into(),
        tool_call_id: None,
        observed_time_ms: observed_ms,
        monotonic_ns: seq,
        received_at_ms: observed_ms,
        schema_rev: 1,
        fields: BTreeMap::from([("target".into(), format!("cmd-{session}"))]),
        content_fields: BTreeMap::from([("prompt_body".into(), format!("secret-{session}"))]),
        observables: vec![LakeObservable {
            observable_type: "host".into(),
            value: format!("{session}.example.test"),
        }],
    }
}

#[test]
fn shared_archive_reduces_each_session_and_rejects_digest_mismatch() {
    let fx = fixture("shared");
    fx.lake
        .append(
            &fx.ctx,
            FENCE,
            &LakeBatch {
                partition: 0,
                bus_offset: 1,
                lane: "activity".into(),
                records: vec![
                    record("evt-a", 1, "sess-a", DAY1_MS, "dev-1"),
                    record("evt-b", 2, "sess-b", DAY1_MS, "dev-1"),
                ],
                archive_bytes: b"shared-wire-batch".to_vec(),
            },
        )
        .unwrap();
    fx.lake
        .flush(&fx.ctx, FENCE, DAY1_MS + 1_000, DAY1_MS)
        .unwrap();

    let first = fx
        .lake
        .erase_session(&fx.ctx, "sess-a", "GDPR", DAY1_MS + 2_000)
        .unwrap();
    assert_eq!(first.archive_segments_reduced, 1);

    let repeat = fx
        .lake
        .erase_session(&fx.ctx, "sess-a", "GDPR", DAY1_MS + 2_500)
        .unwrap();
    assert_eq!(repeat.archive_segments_reduced, 0);

    let second = fx
        .lake
        .erase_session(&fx.ctx, "sess-b", "GDPR", DAY1_MS + 3_000)
        .unwrap();
    assert_eq!(second.archive_segments_reduced, 1);

    // Tampered archive blob must fail digest verification before decoding or rewriting.
    let conn =
        Connection::open_with_flags(&fx.catalogue, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let key: String = conn
        .query_row("SELECT object_key FROM lake_archive_segments", [], |r| {
            r.get(0)
        })
        .unwrap();
    drop(conn);
    let path = TenantPath::parse(&fx.ctx, &key).unwrap();
    let mut bytes = fx
        .lake
        .blobs()
        .get(&TenantCtx::Single(fx.ctx.clone()), &path)
        .unwrap()
        .unwrap()
        .bytes;
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fx.lake.blobs().put(&fx.ctx, &path, &bytes).unwrap();

    fx.lake
        .append(
            &fx.ctx,
            FENCE,
            &LakeBatch {
                partition: 0,
                bus_offset: 2,
                lane: "activity".into(),
                records: vec![record("evt-a2", 3, "sess-a", DAY1_MS, "dev-1")],
                archive_bytes: Vec::new(),
            },
        )
        .unwrap();
    let err = fx
        .lake
        .erase_session(&fx.ctx, "sess-a", "GDPR", DAY1_MS + 4_000)
        .unwrap_err();
    assert_eq!(err.code, CODE_LAKE_IO);
}

#[test]
fn erasing_one_session_in_a_mixed_memtable_batch_keeps_sibling_archive_and_clears_a() {
    let fx = fixture("mixed-mem");
    fx.lake
        .append(
            &fx.ctx,
            FENCE,
            &LakeBatch {
                partition: 0,
                bus_offset: 1,
                lane: "activity".into(),
                records: vec![
                    record("evt-a", 1, "sess-a", DAY1_MS, "dev-1"),
                    record("evt-b", 2, "sess-b", DAY1_MS, "dev-1"),
                ],
                archive_bytes: b"mixed-wire-batch".to_vec(),
            },
        )
        .unwrap();

    fx.lake
        .erase_session(&fx.ctx, "sess-a", "GDPR", DAY1_MS + 1_000)
        .unwrap();
    let flushed = fx
        .lake
        .flush(&fx.ctx, FENCE, DAY1_MS + 2_000, DAY1_MS)
        .unwrap();
    assert_eq!(flushed.archive_segments_written, 1);
    let conn =
        Connection::open_with_flags(&fx.catalogue, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let sessions_json: String = conn
        .query_row(
            "SELECT root_session_ids_json FROM lake_archive_segments",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!sessions_json.contains("sess-a"), "{sessions_json}");
    assert!(sessions_json.contains("sess-b"), "{sessions_json}");

    let read_ctx = TenantCtx::Single(fx.ctx.clone());
    let tl_a = fx
        .lake
        .execute_query_ir(
            &read_ctx,
            &LakeQueryIr::Timeline {
                root_session_id: "sess-a".into(),
                time_window: None,
                include_content: true,
                limit: 10,
            },
        )
        .unwrap();
    assert_eq!(tl_a.rows.len(), 1);
    assert!(tl_a.rows[0].content_redacted);
    assert!(!tl_a.rows[0].columns.contains_key("target"));

    let tl_b = fx
        .lake
        .execute_query_ir(
            &read_ctx,
            &LakeQueryIr::Timeline {
                root_session_id: "sess-b".into(),
                time_window: None,
                include_content: true,
                limit: 10,
            },
        )
        .unwrap();
    assert_eq!(tl_b.rows.len(), 1);
    assert_eq!(
        tl_b.rows[0].columns.get("target").map(String::as_str),
        Some("cmd-sess-b")
    );
    assert_eq!(
        tl_b.rows[0]
            .columns
            .get("content.prompt_body")
            .map(String::as_str),
        Some("secret-sess-b")
    );
}

#[test]
fn archive_hold_on_earlier_day_blocks_erasure_of_multiday_archive_segment() {
    let fx = fixture("multiday-hold");
    fx.lake
        .append(
            &fx.ctx,
            FENCE,
            &LakeBatch {
                partition: 0,
                bus_offset: 1,
                lane: "activity".into(),
                records: vec![
                    record("evt-d1", 1, "sess-other", DAY1_MS, "dev-1"),
                    record("evt-d2", 2, "sess-target", DAY2_MS, "dev-1"),
                ],
                archive_bytes: b"multiday-wire-batch".to_vec(),
            },
        )
        .unwrap();
    fx.lake
        .flush(&fx.ctx, FENCE, DAY2_MS + 1_000, DAY2_MS)
        .unwrap();

    fx.lake
        .place_hold(
            &fx.ctx,
            &LegalHoldRequest {
                hold_id: "hold-day1".into(),
                scope: LegalHoldScope {
                    tables: vec![RetentionClass::Activity],
                    day_start: Some("2023-11-14".into()),
                    day_end: Some("2023-11-14".into()),
                    device_ids: vec!["dev-1".into()],
                    root_session_ids: Vec::new(),
                },
                reason: "preserve day 1".into(),
                incident_ref: None,
                created_by: "secops".into(),
                created_at_ms: DAY2_MS,
                expires_at_ms: None,
            },
        )
        .unwrap();

    let err = fx
        .lake
        .erase_session(&fx.ctx, "sess-target", "GDPR", DAY2_MS + 2_000)
        .unwrap_err();
    assert_eq!(err.code, CODE_LAKE_HOLD_ACTIVE);
}
