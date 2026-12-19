// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use grdr_jobs::SqliteJobJournal;
use grdr_ports::JobPort;

use super::{EmbeddedStorage, LeaseConfig};
use crate::store::lake_task::StoreCycleOutcome;

const BASE_MS: i64 = 1_767_225_600_000;

fn scratch_dir() -> PathBuf {
    std::env::temp_dir().join(format!("grdr-lake-replicas-{}", Uuid::now_v7().simple()))
}

fn lease(holder: &str) -> LeaseConfig {
    LeaseConfig {
        holder: holder.into(),
        ttl: Duration::from_millis(700),
        renew: Duration::from_millis(50),
    }
}

fn ingest(storage: &EmbeddedStorage, ids: std::ops::Range<u32>) {
    for i in ids {
        let payload = format!(
            r#"{{"receipt_id":"rcp-{i}","session_id":"sess-replicas","target":"cargo test","verdict":"allow"}}"#
        );
        storage
            .append_event("dev-1", payload.as_bytes(), BASE_MS)
            .unwrap();
    }
}

fn last_cycle(storage: &EmbeddedStorage) -> StoreCycleOutcome {
    storage.lake_health(BASE_MS).unwrap().activity.last_cycle
}

fn parquet_files(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                parquet_files(&path)
            } else {
                usize::from(path.extension().is_some_and(|ext| ext == "parquet"))
            }
        })
        .sum()
}

#[test]
fn only_the_lease_holder_writes_segments_and_a_clean_stop_hands_over() {
    let root = scratch_dir();
    fs::create_dir_all(&root).unwrap();
    let jobs: Arc<dyn JobPort + Send + Sync> =
        Arc::new(SqliteJobJournal::open(&root.join("shared-jobs.sqlite3")).unwrap());
    let a = EmbeddedStorage::open_on_jobs(&root.join("a"), jobs.clone(), lease("a")).unwrap();
    let b = EmbeddedStorage::open_on_jobs(&root.join("b"), jobs.clone(), lease("b")).unwrap();

    ingest(&a, 0..5);
    a.run_store_cycle(BASE_MS.saturating_add(1_000));
    b.run_store_cycle(BASE_MS.saturating_add(1_000));
    assert!(matches!(
        last_cycle(&a),
        StoreCycleOutcome::Succeeded { .. }
    ));
    assert!(matches!(last_cycle(&b), StoreCycleOutcome::Standby { .. }));
    assert!(b.flush_lake(BASE_MS.saturating_add(2_000)).is_err());
    assert!(
        b.compact_lake(BASE_MS.saturating_add(2_000))
            .unwrap()
            .is_none()
    );

    let flushed = a.flush_lake(BASE_MS.saturating_add(2_000)).unwrap();
    assert_eq!(flushed.rows_flushed, 5);
    assert!(parquet_files(&root.join("a").join("blobs")) > 0);
    assert_eq!(parquet_files(&root.join("b").join("blobs")), 0);

    a.release_store_writer();
    b.lease.renew().unwrap();
    b.run_store_cycle(BASE_MS.saturating_add(3_000));
    assert!(matches!(
        last_cycle(&b),
        StoreCycleOutcome::Succeeded { .. }
    ));

    drop(a);
    drop(b);
    fs::remove_dir_all(&root).ok();
}

#[test]
fn a_recent_compaction_attempt_waits_out_the_retry_backoff() {
    let root = scratch_dir();
    let mut storage = EmbeddedStorage::open(&root).unwrap();
    storage.schedule.compaction_day_end_delay_ms = 0;
    storage.schedule.compaction_spread_ms = 0;
    let org = storage.org_ctx.organisation_id().as_str().to_string();
    let started = BASE_MS.saturating_add(1_000);
    storage
        .store_activity
        .lock()
        .unwrap()
        .compaction_attempt_ms
        .insert(org.clone(), started);

    storage.run_store_cycle(started.saturating_add(1_000));
    let activity = storage.lake_health(started).unwrap().activity;
    assert_eq!(activity.compaction_attempt_ms.get(&org), Some(&started));
    assert!(!activity.last_compaction_ms.contains_key(&org));

    let after_backoff = started.saturating_add(storage.schedule.compaction_retry_backoff_ms);
    storage.run_store_cycle(after_backoff);
    let activity = storage.lake_health(after_backoff).unwrap().activity;
    assert_eq!(activity.last_compaction_ms.get(&org), Some(&after_backoff));

    drop(storage);
    fs::remove_dir_all(&root).ok();
}
