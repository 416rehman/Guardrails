// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;

use grdr_blob::FilesystemBlobStore;
use grdr_crypto::AeadKey;
use grdr_ports::{
    EventsPort, FencingToken, LakeBatch, LakeRecord, OrgId, RetentionClass, SingleCtx,
};

use grdr_ports_testkit::MemoryBlobStore;

use crate::LakeStore;

const NOW_MS: i64 = 1_700_000_000_000;

fn record(event_id: &str, session: &str, content: bool) -> LakeRecord {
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
        fields: BTreeMap::new(),
        content_fields,
        observables: Vec::new(),
    }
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
    let flushed = restarted
        .flush(&ctx, fence, NOW_MS.saturating_add(1_000), NOW_MS)
        .unwrap();
    assert_eq!(flushed.rows_flushed, 1);
    assert_eq!(flushed.archive_segments_written, 0);

    std::fs::remove_dir_all(&dir).ok();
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
