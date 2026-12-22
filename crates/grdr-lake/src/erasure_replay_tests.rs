// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;

use grdr_blob::FilesystemBlobStore;
use grdr_crypto::{AeadKey, sha256_digest};
use grdr_ports::{
    BlobPort, CODE_LAKE_IO, EventsPort, FencingToken, LakeBatch, LakeObservable, LakeRecord, OrgId,
    RetentionClass, SingleCtx, TenantCtx, TenantPath, TenantRelPath,
};
use grdr_ports_testkit::MemoryBlobStore;

use crate::LakeStore;
use crate::archive::decode_archive;
use crate::crypto::{day_from_ms, derive_segment_dek};
use crate::memtable::ArchiveState;
use crate::segment_crypto::ObjectKeys;

const NOW_MS: i64 = 1_700_000_000_000;

fn record(event_id: &str, session: &str, content: bool) -> LakeRecord {
    let mut fields = BTreeMap::new();
    fields.insert("target".into(), "/etc/passwd".into());
    let mut content_fields = BTreeMap::new();
    if content {
        content_fields.insert("receipt".into(), "{\"reason\":\"private\"}".into());
    }
    LakeRecord {
        event_id: event_id.into(),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "decision".into(),
        seq: 1,
        retention_class: RetentionClass::Decision,
        category: "decision".into(),
        root_session_id: session.into(),
        session_id: session.into(),
        tool_call_id: None,
        observed_time_ms: NOW_MS,
        monotonic_ns: 1_000,
        received_at_ms: NOW_MS,
        schema_rev: 1,
        fields,
        content_fields,
        observables: vec![LakeObservable {
            observable_type: "path".into(),
            value: "/etc/passwd".into(),
        }],
    }
}

fn read_single_archive(
    lake: &LakeStore<FilesystemBlobStore>,
    ctx: &SingleCtx,
) -> Vec<crate::archive::ArchiveEntry> {
    let org = ctx.organisation_id();
    let arch_key: String = lake
        .lock_cat()
        .unwrap()
        .query_row(
            "SELECT object_key FROM lake_archive_segments WHERE organisation_id = ?1",
            rusqlite::params![org.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let day = day_from_ms(NOW_MS).unwrap();
    let raw = lake
        .blobs()
        .get(
            &TenantCtx::Single(ctx.clone()),
            &TenantPath::parse(ctx, &arch_key).unwrap(),
        )
        .unwrap()
        .unwrap()
        .bytes;
    let (key_id, arch_dek) = derive_segment_dek(lake.org_kek(), org, "archive", &day);
    let keys = ObjectKeys {
        org_id: org,
        class_label: "archive",
        day: &day,
        data_key_id: &key_id,
        rel_key: &arch_key,
        day_dek: &arch_dek,
    };
    decode_archive(&keys, raw).unwrap()
}

fn batch(session: &str, content: bool) -> LakeBatch {
    LakeBatch {
        partition: 0,
        bus_offset: 1,
        lane: "decision".into(),
        records: vec![record("evt-1", session, content)],
        archive_bytes: b"raw batch bytes".to_vec(),
    }
}

fn open_fs(dir: &Path, kek: &AeadKey) -> LakeStore<FilesystemBlobStore> {
    let blobs = FilesystemBlobStore::open(&dir.join("blobs")).unwrap();
    LakeStore::open(&dir.join("catalogue.sqlite3"), blobs, kek.clone()).unwrap()
}

#[test]
fn erased_session_stays_erased_when_the_bus_replays_its_batch() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-lake-replay-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let kek = AeadKey::generate().unwrap();
    let ctx = SingleCtx::new(OrgId::new("org-replay").unwrap());

    let lake = open_fs(&dir, &kek);
    lake.append(&ctx, FencingToken::new(1), &batch("sess-gone", true))
        .unwrap();
    lake.erase_session(&ctx, "sess-gone", "subject request", NOW_MS)
        .unwrap();
    drop(lake);

    let restarted = open_fs(&dir, &kek);
    let fence = FencingToken::new(2);
    restarted
        .append(&ctx, fence, &batch("sess-gone", true))
        .unwrap();
    {
        let mem = restarted.lock_mem().unwrap();
        let pending = &mem.get("org-replay").unwrap()[0];
        assert!(pending.batch.archive_bytes.is_empty());
        assert_eq!(pending.archive, ArchiveState::Raw);
        assert!(pending.erased_sessions.contains("sess-gone"));
        let rec = &pending.batch.records[0];
        assert!(rec.content_fields.is_empty());
        assert!(rec.fields.is_empty());
        assert!(rec.observables.is_empty());
    }
    let flushed = restarted
        .flush(&ctx, fence, NOW_MS.saturating_add(1_000), NOW_MS)
        .unwrap();
    assert_eq!(flushed.rows_flushed, 1);
    assert_eq!(flushed.archive_segments_written, 0);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn mixed_batch_replay_scrubs_erased_session_and_writes_reduced_archive() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-lake-mixed-replay-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let kek = AeadKey::generate().unwrap();
    let ctx = SingleCtx::new(OrgId::new("org-mixed-replay").unwrap());
    let raw_bytes = b"mixed raw wire bytes".to_vec();
    let mixed = LakeBatch {
        partition: 0,
        bus_offset: 1,
        lane: "decision".into(),
        records: vec![
            record("evt-erased", "sess-gone", true),
            record("evt-active", "sess-live", true),
        ],
        archive_bytes: raw_bytes.clone(),
    };

    let lake = open_fs(&dir, &kek);
    lake.append(&ctx, FencingToken::new(1), &mixed).unwrap();
    lake.erase_session(&ctx, "sess-gone", "gdpr", NOW_MS)
        .unwrap();
    drop(lake);

    let restarted = open_fs(&dir, &kek);
    let fence = FencingToken::new(2);
    restarted.append(&ctx, fence, &mixed).unwrap();
    {
        let mem = restarted.lock_mem().unwrap();
        let pending = &mem.get("org-mixed-replay").unwrap()[0];
        assert!(pending.batch.archive_bytes.is_empty());
        assert_eq!(
            pending.archive,
            ArchiveState::Reduced {
                digest: sha256_digest(&raw_bytes)
            }
        );
        let erased = &pending.batch.records[0];
        assert!(erased.content_fields.is_empty());
        assert!(erased.fields.is_empty());
        assert!(erased.observables.is_empty());
        let active = &pending.batch.records[1];
        assert!(!active.content_fields.is_empty());
        assert!(!active.fields.is_empty());
        assert!(!active.observables.is_empty());
    }
    let flushed = restarted
        .flush(&ctx, fence, NOW_MS.saturating_add(1_000), NOW_MS)
        .unwrap();
    assert_eq!(flushed.rows_flushed, 2);
    assert_eq!(flushed.archive_segments_written, 1);

    let entries = read_single_archive(&restarted, &ctx);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].payload.is_none());
    assert_eq!(entries[0].payload_sha256, sha256_digest(&raw_bytes));
    let kept: Vec<LakeRecord> =
        serde_json::from_slice(entries[0].records_json.as_deref().unwrap()).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].root_session_id, "sess-live");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn retention_expired_replay_clears_content_but_keeps_metadata_and_reduced_archive() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-lake-retire-replay-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let kek = AeadKey::generate().unwrap();
    let ctx = SingleCtx::new(OrgId::new("org-retire-replay").unwrap());
    let b = batch("sess-retire", true);
    let expected_digest = sha256_digest(&b.archive_bytes);

    let lake = open_fs(&dir, &kek);
    lake.append(&ctx, FencingToken::new(1), &b).unwrap();
    lake.lock_cat()
        .unwrap()
        .execute(
            "UPDATE lake_content_keys
             SET state = 'destroyed', wrapped_key = '', destroyed_at_ms = ?2,
                 destruction_record_id = ?3
             WHERE organisation_id = ?1 AND root_session_id = 'sess-retire'",
            rusqlite::params![
                ctx.organisation_id().as_str(),
                NOW_MS,
                format!("retire-sess-retire-{NOW_MS}")
            ],
        )
        .unwrap();
    drop(lake);

    let restarted = open_fs(&dir, &kek);
    let fence = FencingToken::new(2);
    restarted.append(&ctx, fence, &b).unwrap();
    {
        let mem = restarted.lock_mem().unwrap();
        let pending = &mem.get("org-retire-replay").unwrap()[0];
        assert!(pending.batch.archive_bytes.is_empty());
        assert!(pending.erased_sessions.is_empty());
        assert_eq!(
            pending.archive,
            ArchiveState::Reduced {
                digest: expected_digest
            }
        );
        let rec = &pending.batch.records[0];
        assert!(rec.content_fields.is_empty());
        assert_eq!(
            rec.fields.get("target").map(String::as_str),
            Some("/etc/passwd")
        );
        assert_eq!(rec.observables.len(), 1);
    }
    let flushed = restarted
        .flush(&ctx, fence, NOW_MS.saturating_add(1_000), NOW_MS)
        .unwrap();
    assert_eq!(flushed.rows_flushed, 1);
    assert_eq!(flushed.archive_segments_written, 1);

    let entries = read_single_archive(&restarted, &ctx);
    assert!(entries[0].payload.is_none());
    assert_eq!(entries[0].payload_sha256, expected_digest);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn flush_rejects_bus_checkpoint_offset_above_i64_max() {
    let kek = AeadKey::generate().unwrap();
    let ctx = SingleCtx::new(OrgId::new("org-offset-max").unwrap());
    let fence = FencingToken::new(1);
    let lake = LakeStore::open_in_memory(MemoryBlobStore::default(), kek).unwrap();
    let high = LakeBatch {
        bus_offset: u64::MAX,
        ..batch("sess-max", false)
    };
    lake.append(&ctx, fence, &high).unwrap();
    let err = lake
        .flush(&ctx, fence, NOW_MS.saturating_add(1_000), NOW_MS)
        .unwrap_err();
    assert_eq!(err.code, CODE_LAKE_IO);
    assert!(err.message.contains("i64::MAX"));
    let day = day_from_ms(NOW_MS).unwrap();
    assert_eq!(lake.daily_put_stats(&ctx, &day).unwrap(), (0, 0));
    assert!(
        lake.blobs()
            .list(
                &TenantCtx::Single(ctx.clone()),
                &TenantRelPath::parse_prefix("").unwrap(),
            )
            .unwrap()
            .is_empty()
    );
}

#[test]
fn session_erased_before_its_rows_arrive_is_never_archived() {
    let kek = AeadKey::generate().unwrap();
    let ctx = SingleCtx::new(OrgId::new("org-early").unwrap());
    let fence = FencingToken::new(1);
    let lake = LakeStore::open_in_memory(MemoryBlobStore::default(), kek).unwrap();

    lake.erase_session(&ctx, "sess-early", "subject request", NOW_MS)
        .unwrap();
    lake.append(&ctx, fence, &batch("sess-early", false))
        .unwrap();
    lake.append(
        &ctx,
        fence,
        &LakeBatch {
            bus_offset: 2,
            ..batch("sess-kept", false)
        },
    )
    .unwrap();
    let flushed = lake
        .flush(&ctx, fence, NOW_MS.saturating_add(1_000), NOW_MS)
        .unwrap();
    assert_eq!(flushed.rows_flushed, 2);
    assert_eq!(flushed.archive_segments_written, 1);
}
