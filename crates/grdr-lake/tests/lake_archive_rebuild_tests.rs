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
    BlobPort, CODE_LAKE_IO, EventsPort, FencingToken, LakeBatch, LakeQueryIr, LakeRecord, OrgId,
    RetentionClass, SingleCtx, TenantCtx, TenantPath,
};
use rusqlite::{Connection, OpenFlags};

const OBSERVED_MS: i64 = 1_700_000_000_000;
const SESSION: &str = "sess-archive";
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

#[derive(Debug, PartialEq, Eq)]
struct CatalogueState {
    segments: Vec<(String, i64)>,
    puts: i64,
}

fn fixture(name: &str) -> Fixture {
    let dir = TempDir(
        std::env::temp_dir().join(format!("grdr-lake-archive-{name}-{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&dir.0);
    let catalogue = dir.0.join("catalogue.sqlite3");
    let blobs = FilesystemBlobStore::open(&dir.0.join("blobs")).unwrap();
    let lake = LakeStore::open(&catalogue, blobs, AeadKey::generate().unwrap()).unwrap();
    Fixture {
        _dir: dir,
        catalogue,
        lake,
        ctx: SingleCtx::new(OrgId::new("org-archive").unwrap()),
    }
}

fn record(seq: u64, class: RetentionClass) -> LakeRecord {
    LakeRecord {
        event_id: format!("evt-{seq}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: class,
        category: "tool".into(),
        root_session_id: SESSION.into(),
        session_id: SESSION.into(),
        tool_call_id: None,
        observed_time_ms: OBSERVED_MS,
        monotonic_ns: seq,
        received_at_ms: OBSERVED_MS,
        schema_rev: 1,
        fields: BTreeMap::new(),
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    }
}

fn activity(seqs: std::ops::Range<u64>) -> Vec<LakeRecord> {
    seqs.map(|seq| record(seq, RetentionClass::Activity))
        .collect()
}

fn expected_ids(seqs: std::ops::Range<u64>) -> Vec<String> {
    seqs.map(|seq| format!("evt-{seq}")).collect()
}

impl Fixture {
    fn flush(&self, offset: u64, records: Vec<LakeRecord>, archived: bool) {
        let archive_bytes = if archived {
            b"raw".to_vec()
        } else {
            Vec::new()
        };
        self.lake
            .append(
                &self.ctx,
                FENCE,
                &LakeBatch {
                    partition: 0,
                    bus_offset: offset,
                    lane: "activity".into(),
                    records,
                    archive_bytes,
                },
            )
            .unwrap();
        self.lake
            .flush(&self.ctx, FENCE, OBSERVED_MS + 1_000, OBSERVED_MS)
            .unwrap();
    }

    fn timeline(&self) -> Result<Vec<String>, grdr_model::CodedError> {
        let result = self.lake.execute_query_ir(
            &TenantCtx::Single(self.ctx.clone()),
            &LakeQueryIr::Timeline {
                root_session_id: SESSION.into(),
                time_window: None,
                include_content: false,
                limit: 100_000,
            },
        )?;
        Ok(result.rows.into_iter().filter_map(|r| r.event_id).collect())
    }

    fn state(&self) -> CatalogueState {
        let conn =
            Connection::open_with_flags(&self.catalogue, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT object_key, row_count FROM lake_segments
                 WHERE logical_deleted_at_ms IS NULL AND retention_class = 'activity'
                 ORDER BY object_key",
            )
            .unwrap();
        let segments = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        let puts = conn
            .query_row("SELECT SUM(put_count) FROM lake_put_ledger", [], |r| {
                r.get(0)
            })
            .unwrap();
        CatalogueState { segments, puts }
    }

    fn path(&self, object_key: &str) -> TenantPath {
        TenantPath::parse(&self.ctx, object_key).unwrap()
    }

    fn delete_blob(&self, object_key: &str) {
        assert!(
            self.lake
                .blobs()
                .delete(&self.ctx, &self.path(object_key))
                .unwrap()
        );
    }

    fn flip_one_byte(&self, object_key: &str) {
        let path = self.path(object_key);
        let mut bytes = self
            .lake
            .blobs()
            .get(&TenantCtx::Single(self.ctx.clone()), &path)
            .unwrap()
            .unwrap()
            .bytes;
        // Flip inside the encrypted footer tag so both whole-blob digest and range-read footer auth fail.
        let pos = bytes.len() - 16;
        bytes[pos] ^= 0x01;
        self.lake.blobs().put(&self.ctx, &path, &bytes).unwrap();
    }

    fn rebuild(&self) -> Result<grdr_lake::LakeRebuildResult, grdr_model::CodedError> {
        self.lake
            .rebuild_oversized_segments(&self.ctx, FENCE, OBSERVED_MS)
    }
}

fn segment_keys(state: &CatalogueState) -> Vec<String> {
    state.segments.iter().map(|(key, _)| key.clone()).collect()
}

#[test]
fn a_deleted_segment_blob_is_rebuilt_from_the_archive() {
    let fx = fixture("deleted");
    fx.flush(1, activity(0..120), true);
    let before = fx.state();
    fx.delete_blob(&before.segments[0].0);
    assert_ne!(fx.timeline().unwrap_or_default(), expected_ids(0..120));

    let result = fx.rebuild().unwrap();

    assert_eq!(result.segments_recovered, 1);
    assert_eq!(result.segments_rewritten, 1);
    assert_eq!(result.rows_rewritten, 120);
    assert_eq!(result.archive_segments_unreadable, 0);
    assert_eq!(fx.timeline().unwrap(), expected_ids(0..120));
    assert_ne!(segment_keys(&fx.state()), segment_keys(&before));
    assert_eq!(fx.rebuild().unwrap().segments_rewritten, 0);
}

#[test]
fn a_segment_blob_that_fails_its_digest_is_rebuilt_from_the_archive() {
    let fx = fixture("digest");
    fx.flush(1, activity(0..60), true);
    fx.flip_one_byte(&fx.state().segments[0].0);
    assert!(fx.timeline().is_err());

    let result = fx.rebuild().unwrap();

    assert_eq!(result.segments_recovered, 1);
    assert_eq!(fx.timeline().unwrap(), expected_ids(0..60));
}

#[test]
fn an_archive_missing_rows_gives_a_coded_error_and_changes_nothing() {
    let fx = fixture("short");
    fx.flush(1, activity(0..40), true);
    fx.flush(2, activity(40..100), false);
    let before = fx.state();
    assert_eq!(before.segments.len(), 2);
    let damaged = before
        .segments
        .iter()
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    fx.delete_blob(&damaged[0]);
    fx.delete_blob(&damaged[1]);

    let err = fx.rebuild().unwrap_err();

    assert_eq!(err.code, CODE_LAKE_IO);
    assert_eq!(fx.state(), before);
}

#[test]
fn a_damaged_archive_that_leaves_rows_short_is_reported_and_changes_nothing() {
    let fx = fixture("damaged-archive");
    fx.flush(1, activity(0..50), true);
    let before = fx.state();
    fx.delete_blob(&before.segments[0].0);
    damage_archive_objects(&fx);

    let err = fx.rebuild().unwrap_err();

    assert_eq!(err.code, CODE_LAKE_IO);
    assert!(
        err.message.contains("1 archive segments unreadable"),
        "{}",
        err.message
    );
    assert_eq!(fx.state(), before);
}

fn damage_archive_objects(fx: &Fixture) {
    let conn =
        Connection::open_with_flags(&fx.catalogue, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let key: String = conn
        .query_row("SELECT object_key FROM lake_archive_segments", [], |r| {
            r.get(0)
        })
        .unwrap();
    fx.flip_one_byte(&key);
}

#[test]
fn rows_held_by_a_surviving_sibling_are_not_duplicated() {
    let fx = fixture("sibling");
    fx.flush(1, activity(0..100), true);
    fx.flush(2, activity(100..200), true);
    let before = fx.state();
    assert_eq!(before.segments.len(), 2);
    let lost = before
        .segments
        .iter()
        .find(|(_, rows)| *rows == 100)
        .unwrap()
        .0
        .clone();
    fx.delete_blob(&lost);

    let result = fx.rebuild().unwrap();

    assert_eq!(result.segments_recovered, 1);
    assert_eq!(fx.timeline().unwrap(), expected_ids(0..200));
    assert_eq!(fx.state().segments.len(), 2);
}

#[test]
fn only_the_archived_rows_of_the_lost_class_are_recovered() {
    let fx = fixture("class");
    let mut records = activity(0..30);
    records.extend((30..50).map(|seq| record(seq, RetentionClass::Decision)));
    fx.flush(1, records, true);
    let before = fx.state();
    assert_eq!(before.segments, vec![(before.segments[0].0.clone(), 30)]);
    fx.delete_blob(&before.segments[0].0);

    let result = fx.rebuild().unwrap();

    assert_eq!(result.rows_rewritten, 30);
    assert_eq!(fx.timeline().unwrap(), expected_ids(0..50));
    assert_eq!(
        fx.state()
            .segments
            .iter()
            .map(|(_, rows)| rows)
            .sum::<i64>(),
        30
    );
}
