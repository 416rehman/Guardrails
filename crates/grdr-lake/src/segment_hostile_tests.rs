// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::AeadKey;
use grdr_ports::{CODE_LAKE_IO, LakeObservable, LakeRecord, OrgId, RetentionClass};

use crate::crypto::derive_segment_dek;
use crate::segment_bounds::SegmentBounds;
use crate::segment_crypto::ObjectKeys;
use crate::segment_file::encode_segment;
use crate::segment_read::decode_segment;

/// Flips are sampled; the stride is coprime with the 4-byte framing fields it must also reach.
const FLIP_STRIDE: usize = 5;
const DAY: &str = "2023-11-14";
const REL_KEY: &str = "class=activity/day=2023-11-14/seg-activity-x.parquet";

struct Fixture {
    org: OrgId,
    key_id: String,
    dek: AeadKey,
    records: Vec<LakeRecord>,
    bytes: Vec<u8>,
}

fn record(seq: u64) -> LakeRecord {
    LakeRecord {
        event_id: format!("evt-{seq}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: "sess-1".into(),
        session_id: "sess-1".into(),
        tool_call_id: None,
        observed_time_ms: 1_700_000_000_000,
        monotonic_ns: seq,
        received_at_ms: 1_700_000_000_000,
        schema_rev: 1,
        fields: BTreeMap::from([("verdict".to_string(), "allow".to_string())]),
        content_fields: BTreeMap::from([("prompt_body".to_string(), "sealed-token".to_string())]),
        observables: vec![LakeObservable {
            observable_type: "host".into(),
            value: "a.example.test".into(),
        }],
    }
}

fn fixture() -> Fixture {
    let org = OrgId::new("org-hostile").unwrap();
    let (key_id, dek) = derive_segment_dek(&AeadKey::generate().unwrap(), &org, "activity", DAY);
    let records: Vec<LakeRecord> = (0..50).map(record).collect();
    let keys = keys(&org, &key_id, &dek, REL_KEY);
    let bytes = encode_segment(&keys, &SegmentBounds::new(1_000, u64::MAX), &records)
        .unwrap()
        .bytes;
    Fixture {
        org,
        key_id,
        dek,
        records,
        bytes,
    }
}

fn keys<'a>(org: &'a OrgId, key_id: &'a str, dek: &'a AeadKey, rel_key: &'a str) -> ObjectKeys<'a> {
    ObjectKeys {
        org_id: org,
        class_label: "activity",
        day: DAY,
        data_key_id: key_id,
        rel_key,
        day_dek: dek,
    }
}

#[test]
fn a_segment_reads_back_with_its_own_keys_and_nothing_else() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    assert_eq!(
        decode_segment(&own, f.bytes.clone(), 50).unwrap(),
        f.records
    );

    let other_org = OrgId::new("org-other").unwrap();
    let wrong_org = keys(&other_org, &f.key_id, &f.dek, REL_KEY);
    let moved = keys(
        &f.org,
        &f.key_id,
        &f.dek,
        "class=activity/day=2023-11-14/elsewhere.parquet",
    );
    let other_dek = AeadKey::generate().unwrap();
    let wrong_key = keys(&f.org, &f.key_id, &other_dek, REL_KEY);
    for (label, keys) in [("org", wrong_org), ("path", moved), ("key", wrong_key)] {
        let err = decode_segment(&keys, f.bytes.clone(), 50).unwrap_err();
        assert_eq!(err.code, CODE_LAKE_IO, "{label}");
    }
}

#[test]
fn a_row_count_that_disagrees_with_the_catalogue_is_rejected() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    for wrong in [0, 49, 51] {
        assert_eq!(
            decode_segment(&own, f.bytes.clone(), wrong)
                .unwrap_err()
                .code,
            CODE_LAKE_IO
        );
    }
}

#[test]
fn every_truncation_of_a_segment_is_an_error() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    let step = (f.bytes.len() / 64).max(1);
    for cut in (0..f.bytes.len()).step_by(step) {
        let truncated = f.bytes.get(..cut).unwrap_or_default().to_vec();
        assert!(decode_segment(&own, truncated, 50).is_err(), "cut at {cut}");
    }
}

/// A flipped byte either fails authentication or lands in framing the reader does not use (the
/// opening magic, the length prefix of an encrypted page), so it never changes what is returned.
#[test]
fn a_flipped_byte_never_changes_the_records_that_come_back() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    let mut rejected = 0usize;
    let mut tried = 0usize;
    for position in (0..f.bytes.len()).step_by(FLIP_STRIDE) {
        tried = tried.saturating_add(1);
        let mut damaged = f.bytes.clone();
        if let Some(byte) = damaged.get_mut(position) {
            *byte ^= 0x01;
        }
        match decode_segment(&own, damaged, 50) {
            Err(_) => rejected = rejected.saturating_add(1),
            Ok(records) => assert_eq!(records, f.records, "flip at {position} altered the rows"),
        }
    }
    assert!(
        rejected > tried / 2,
        "only {rejected} of {tried} flips were rejected"
    );
}

#[test]
fn the_object_is_encrypted_footer_parquet_without_readable_values() {
    let f = fixture();
    assert_eq!(f.bytes.get(..4), Some(&b"PARE"[..]));
    assert_eq!(
        f.bytes.get(f.bytes.len().saturating_sub(4)..),
        Some(&b"PARE"[..])
    );
    let text = String::from_utf8_lossy(&f.bytes);
    for leaked in ["evt-7", "sess-1", "a.example.test", "sealed-token", "allow"] {
        assert!(
            !text.contains(leaked),
            "`{leaked}` is readable in the object"
        );
    }
}

#[test]
fn hostile_page_ciphertext_lengths_are_rejected_without_oom_or_panic() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    let footer_len = crate::segment_file::footer_length(&f.bytes).unwrap();
    let options = parquet::arrow::arrow_reader::ArrowReaderOptions::new()
        .with_file_decryption_properties(own.decryption().unwrap());
    let reader = bytes::Bytes::from(f.bytes.clone());
    let meta = parquet::arrow::arrow_reader::ArrowReaderMetadata::load(&reader, options).unwrap();
    let col = meta
        .metadata()
        .row_group(0)
        .columns()
        .iter()
        .find(|c| c.column_path().string() == "event_id")
        .unwrap();
    let page_off = usize::try_from(
        col.dictionary_page_offset()
            .unwrap_or_else(|| col.data_page_offset()),
    )
    .unwrap();
    let path =
        grdr_ports::TenantPath::parse(&grdr_ports::SingleCtx::new(f.org.clone()), REL_KEY).unwrap();
    let read_ctx = grdr_ports::TenantCtx::Single(grdr_ports::SingleCtx::new(f.org.clone()));
    let tuning = SegmentBounds::new(1_000, u64::MAX).read_tuning();

    for bad_len in [0u32, 27u32, u32::MAX] {
        let mut damaged = f.bytes.clone();
        damaged[page_off..page_off + 4].copy_from_slice(&bad_len.to_le_bytes());
        let blobs = grdr_ports_testkit::MemoryBlobStore::default();
        grdr_ports::BlobPort::put(
            &blobs,
            &grdr_ports::SingleCtx::new(f.org.clone()),
            &path,
            &damaged,
        )
        .unwrap();
        let source = crate::segment_read::SegmentSource {
            blobs: &blobs,
            ctx: &read_ctx,
            path: &path,
            size: u64::try_from(damaged.len()).unwrap(),
        };
        let opened =
            crate::segment_read::OpenedSegment::open(&source, &own, footer_len, 50, u64::MAX)
                .unwrap();
        let err = opened
            .read_row_group(&source, 0, &["event_id"], tuning, u64::MAX)
            .err()
            .unwrap();
        assert_eq!(err.code, CODE_LAKE_IO, "bad_len={bad_len}");
    }
}

#[test]
fn non_pare_trailer_magic_is_rejected() {
    let f = fixture();
    let mut bad = f.bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert_eq!(
        crate::segment_file::footer_length(&bad).unwrap_err().code,
        CODE_LAKE_IO
    );
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    let ctx = grdr_ports::SingleCtx::new(f.org.clone());
    let path = grdr_ports::TenantPath::parse(&ctx, REL_KEY).unwrap();
    let blobs = grdr_ports_testkit::MemoryBlobStore::default();
    grdr_ports::BlobPort::put(&blobs, &ctx, &path, &bad).unwrap();
    let source = crate::segment_read::SegmentSource {
        blobs: &blobs,
        ctx: &grdr_ports::TenantCtx::Single(ctx),
        path: &path,
        size: u64::try_from(bad.len()).unwrap(),
    };
    let footer_len = crate::segment_file::footer_length(&f.bytes).unwrap();
    let err = crate::segment_read::OpenedSegment::open(&source, &own, footer_len, 50, u64::MAX)
        .err()
        .unwrap();
    assert_eq!(err.code, CODE_LAKE_IO);
}

#[test]
fn residual_fields_cannot_overwrite_envelope_columns() {
    let mut rec = record(1);
    rec.fields.insert("event_id".into(), "spoofed-id".into());
    rec.fields.insert("device_id".into(), "spoofed-dev".into());
    let org = OrgId::new("org-env").unwrap();
    let row = crate::query_rows::record_to_row(&org, &rec, &[], false, false);
    assert_eq!(
        row.columns.get("event_id").map(String::as_str),
        Some("evt-1")
    );
    assert_eq!(
        row.columns.get("device_id").map(String::as_str),
        Some("dev-1")
    );
}

#[test]
fn archive_reduction_strips_all_fields_of_erased_session_and_keeps_sibling() {
    let mut a = record(1);
    a.root_session_id = "sess-a".into();
    a.session_id = "sess-a".into();
    let mut b = record(2);
    b.root_session_id = "sess-b".into();
    b.session_id = "sess-b".into();
    let records_json = serde_json::to_vec(&vec![a, b]).unwrap();
    let entry = crate::archive::ArchiveEntry::received(
        1,
        vec!["sess-a".into(), "sess-b".into()],
        b"wire".to_vec(),
        records_json,
    );
    let (after_a, changed_a) = entry.reduced_for_session("sess-a").unwrap();
    assert!(changed_a);
    assert!(after_a.payload.is_none());
    let text = String::from_utf8(after_a.records_json.clone().unwrap()).unwrap();
    assert!(!text.contains("sess-a"));
    assert!(!text.contains("evt-1"));
    assert!(text.contains("sess-b"));
    assert!(text.contains("evt-2"));

    let (repeat, changed_repeat) = after_a.reduced_for_session("sess-a").unwrap();
    assert!(!changed_repeat);
    let (after_b, changed_b) = repeat.reduced_for_session("sess-b").unwrap();
    assert!(changed_b);
    assert!(after_b.records_json.is_none());
}

#[test]
fn tampering_a_projected_column_fails_timeline_and_rebuilds_from_archive() {
    use grdr_ports::{
        BlobPort, EventsPort, FencingToken, LakeBatch, LakeQueryIr, SingleCtx, TenantCtx,
        TenantPath,
    };

    let kek = AeadKey::generate().unwrap();
    let blobs = grdr_ports_testkit::MemoryBlobStore::default();
    let lake = crate::LakeStore::open_in_memory(blobs, kek.clone()).unwrap();
    let org = OrgId::new("org-proj-tamper").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let read_ctx = TenantCtx::Single(ctx.clone());
    let fence = FencingToken::new(1);
    let records: Vec<LakeRecord> = (0..10).map(record).collect();
    lake.append(
        &ctx,
        fence,
        &LakeBatch {
            partition: 0,
            bus_offset: 1,
            lane: "activity".into(),
            records,
            archive_bytes: b"wire-backup".to_vec(),
        },
    )
    .unwrap();
    lake.flush(&ctx, fence, 1_700_000_001_000, 1_700_000_000_000)
        .unwrap();

    let rel_key: String = lake
        .catalogue()
        .lock()
        .unwrap()
        .query_row(
            "SELECT object_key FROM lake_segments WHERE logical_deleted_at_ms IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let path = TenantPath::parse(&ctx, &rel_key).unwrap();
    let mut seg_bytes = lake.blobs().get(&read_ctx, &path).unwrap().unwrap().bytes;
    let (key_id, dek) = derive_segment_dek(&kek, &org, "activity", DAY);
    let seg_keys = keys(&org, &key_id, &dek, &rel_key);
    let options = parquet::arrow::arrow_reader::ArrowReaderOptions::new()
        .with_file_decryption_properties(seg_keys.decryption().unwrap());
    let meta = parquet::arrow::arrow_reader::ArrowReaderMetadata::load(
        &bytes::Bytes::from(seg_bytes.clone()),
        options,
    )
    .unwrap();
    let event_id_col = meta
        .metadata()
        .row_group(0)
        .columns()
        .iter()
        .find(|c| c.column_path().string() == "event_id")
        .unwrap();
    let page_off = usize::try_from(
        event_id_col
            .dictionary_page_offset()
            .unwrap_or_else(|| event_id_col.data_page_offset()),
    )
    .unwrap();
    seg_bytes[page_off + 16] ^= 0x01;
    lake.blobs().put(&ctx, &path, &seg_bytes).unwrap();

    let query = LakeQueryIr::Timeline {
        root_session_id: "sess-1".into(),
        time_window: None,
        include_content: false,
        limit: 100,
    };
    assert!(lake.execute_query_ir(&read_ctx, &query).is_err());

    let rebuilt = lake
        .rebuild_oversized_segments(&ctx, fence, 1_700_000_002_000)
        .unwrap();
    assert_eq!(rebuilt.segments_recovered, 1);
    assert_eq!(
        lake.execute_query_ir(&read_ctx, &query).unwrap().rows.len(),
        10
    );
}

#[test]
fn mixed_memtable_erasure_flushes_reduced_archive_without_erased_session() {
    use grdr_ports::{EventsPort, FencingToken, LakeBatch, SingleCtx, TenantCtx, TenantPath};

    let kek = AeadKey::generate().unwrap();
    let lake = crate::LakeStore::open_in_memory(
        grdr_ports_testkit::MemoryBlobStore::default(),
        kek.clone(),
    )
    .unwrap();
    let org = OrgId::new("org-mixed-arch").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let read_ctx = TenantCtx::Single(ctx.clone());
    let fence = FencingToken::new(1);
    let mut a = record(1);
    a.root_session_id = "sess-a".into();
    a.session_id = "sess-a".into();
    let mut b = record(2);
    b.root_session_id = "sess-b".into();
    b.session_id = "sess-b".into();
    let raw_wire = b"mixed-wire-batch".to_vec();

    lake.append(
        &ctx,
        fence,
        &LakeBatch {
            partition: 0,
            bus_offset: 1,
            lane: "activity".into(),
            records: vec![a, b],
            archive_bytes: raw_wire.clone(),
        },
    )
    .unwrap();
    lake.erase_session(&ctx, "sess-a", "GDPR", 1_700_000_000_500)
        .unwrap();
    let flushed = lake
        .flush(&ctx, fence, 1_700_000_001_000, 1_700_000_000_000)
        .unwrap();
    assert_eq!(flushed.archive_segments_written, 1);

    let (arch_key, day, sessions_json): (String, String, String) = lake
        .catalogue()
        .lock()
        .unwrap()
        .query_row(
            "SELECT object_key, day, root_session_ids_json FROM lake_archive_segments",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(!sessions_json.contains("sess-a"));
    assert!(sessions_json.contains("sess-b"));
    let path = TenantPath::parse(&ctx, &arch_key).unwrap();
    let arch_bytes = grdr_ports::BlobPort::get(lake.blobs(), &read_ctx, &path)
        .unwrap()
        .unwrap()
        .bytes;
    let (key_id, dek) = derive_segment_dek(&kek, &org, "archive", &day);
    let arch_keys = ObjectKeys {
        org_id: &org,
        class_label: "archive",
        day: &day,
        data_key_id: &key_id,
        rel_key: &arch_key,
        day_dek: &dek,
    };
    let entries = crate::archive::decode_archive(&arch_keys, arch_bytes).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].payload.is_none());
    assert_eq!(
        entries[0].payload_sha256,
        grdr_crypto::sha256_digest(&raw_wire)
    );
    let records_text = String::from_utf8(entries[0].records_json.clone().unwrap()).unwrap();
    assert!(!records_text.contains("sess-a"));
    assert!(!records_text.contains("evt-1"));
    assert!(records_text.contains("sess-b"));
    assert!(records_text.contains("evt-2"));
}

#[test]
fn multi_page_column_rejects_hostile_page_one_and_offset_index_lengths() {
    use parquet::arrow::ArrowWriter;
    use parquet::file::metadata::{PageIndexPolicy, ParquetMetaDataReader};
    use parquet::file::properties::{EnabledStatistics, WriterProperties};
    use std::sync::Arc;

    let org = OrgId::new("org-multipage").unwrap();
    let (key_id, dek) = derive_segment_dek(&AeadKey::generate().unwrap(), &org, "activity", DAY);
    let own = keys(&org, &key_id, &dek, REL_KEY);
    let columns = crate::lake_columns::LakeColumns::get().unwrap();
    let records: Vec<LakeRecord> = (0..400)
        .map(|seq| {
            let mut rec = record(seq);
            rec.event_id = format!("evt-{seq:04}-{}", "x".repeat(48));
            rec
        })
        .collect();
    let batch = crate::record_batch::records_to_batch(columns, &records).unwrap();
    let props = WriterProperties::builder()
        .set_data_page_size_limit(64)
        .set_column_dictionary_enabled(parquet::schema::types::ColumnPath::from("event_id"), false)
        .set_statistics_enabled(EnabledStatistics::Page)
        .with_file_encryption_properties(own.encryption().unwrap())
        .build();
    let mut seg_bytes = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut seg_bytes, columns.schema(), Some(props)).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();

    let footer_len = crate::segment_file::footer_length(&seg_bytes).unwrap();
    let decryption = own.decryption().unwrap();
    let meta = ParquetMetaDataReader::new()
        .with_decryption_properties(Some(Arc::clone(&decryption)))
        .with_column_index_policy(PageIndexPolicy::Skip)
        .with_offset_index_policy(PageIndexPolicy::Required)
        .parse_and_finish(&bytes::Bytes::from(seg_bytes.clone()))
        .unwrap();
    let (leaf, col) = meta
        .row_group(0)
        .columns()
        .iter()
        .enumerate()
        .find(|(_, c)| c.column_path().string() == "event_id")
        .unwrap();
    let page_index = meta.page_index_for_row_group(0);
    let page_locations = page_index.offset_index(leaf).unwrap().page_locations();
    assert!(
        page_locations.len() >= 2,
        "expected >= 2 data pages, got {}",
        page_locations.len()
    );
    let page1_off = usize::try_from(page_locations[1].offset).unwrap();
    let idx_off = usize::try_from(col.offset_index_offset().unwrap()).unwrap();

    let ctx = grdr_ports::SingleCtx::new(org.clone());
    let read_ctx = grdr_ports::TenantCtx::Single(ctx.clone());
    let path = grdr_ports::TenantPath::parse(&ctx, REL_KEY).unwrap();
    let tuning = SegmentBounds::new(1_000, u64::MAX).read_tuning();

    // Clean multi-page read succeeds through the offset-index pre-validator.
    let good_blobs = grdr_ports_testkit::MemoryBlobStore::default();
    grdr_ports::BlobPort::put(&good_blobs, &ctx, &path, &seg_bytes).unwrap();
    let good_source = crate::segment_read::SegmentSource {
        blobs: &good_blobs,
        ctx: &read_ctx,
        path: &path,
        size: u64::try_from(seg_bytes.len()).unwrap(),
    };
    let good_opened =
        crate::segment_read::OpenedSegment::open(&good_source, &own, footer_len, 400, u64::MAX)
            .unwrap();
    let good_rows: usize = good_opened
        .read_row_group(&good_source, 0, &["event_id"], tuning, u64::MAX)
        .unwrap()
        .map(|b| b.unwrap().num_rows())
        .sum();
    assert_eq!(good_rows, 400);

    for (label, off) in [("page1", page1_off), ("offset_index", idx_off)] {
        for bad_len in [0u32, 27u32, u32::MAX] {
            let mut damaged = seg_bytes.clone();
            damaged[off..off + 4].copy_from_slice(&bad_len.to_le_bytes());
            let blobs = grdr_ports_testkit::MemoryBlobStore::default();
            grdr_ports::BlobPort::put(&blobs, &ctx, &path, &damaged).unwrap();
            let source = crate::segment_read::SegmentSource {
                blobs: &blobs,
                ctx: &read_ctx,
                path: &path,
                size: u64::try_from(damaged.len()).unwrap(),
            };
            let opened =
                crate::segment_read::OpenedSegment::open(&source, &own, footer_len, 400, u64::MAX)
                    .unwrap();
            let err = opened
                .read_row_group(&source, 0, &["event_id"], tuning, u64::MAX)
                .err()
                .unwrap();
            assert_eq!(err.code, CODE_LAKE_IO, "{label} bad_len={bad_len}");
        }
    }
}
