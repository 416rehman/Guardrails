// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod archive;
mod compaction;
mod crypto;
mod erasure;
mod errors;
mod export_scan;
mod fence;
mod flush;
mod lake_columns;
mod manifest_verify;
mod query;
mod query_build;
mod query_content;
mod query_engine;
mod query_policy;
mod query_rows;
mod query_scan;
mod query_segments;
mod query_shape;
mod rebuild;
mod record_batch;
mod retention;
mod schema;
mod segment_bounds;
mod segment_catalogue;
mod segment_crypto;
mod segment_file;
mod segment_filter;
mod segment_read;
mod segment_split;
mod store;

pub use export_scan::{ExportScanCursor, ExportScanPage, ExportScanRange};
pub use rebuild::LakeRebuildResult;
pub use store::LakeStore;

#[cfg(test)]
mod query_tests;
#[cfg(test)]
mod segment_hostile_tests;
#[cfg(test)]
mod segment_tests;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use grdr_blob::FilesystemBlobStore;
    use grdr_crypto::AeadKey;
    use grdr_ports::{
        BlobPort, CODE_LAKE_INVALID_QUERY, EventsPort, FencingToken, LakeBatch, LakeObservable,
        LakeQueryIr, LakeRecord, OrgId, RetentionClass, SingleCtx, TenantCtx, TenantPath,
    };
    use grdr_ports_testkit::MemoryBlobStore;

    use super::*;

    fn test_record(
        event_id: &str,
        root_session_id: &str,
        observed_time_ms: i64,
        received_at_ms: i64,
    ) -> LakeRecord {
        let mut fields = BTreeMap::new();
        fields.insert("action_class".into(), "exec".into());
        fields.insert("target".into(), "cargo test".into());
        let mut content_fields = BTreeMap::new();
        content_fields.insert("prompt_body".into(), "top-secret-prompt".into());
        LakeRecord {
            event_id: event_id.into(),
            device_id: "dev-1".into(),
            epoch: 1,
            lane: "evidence".into(),
            seq: 1,
            retention_class: RetentionClass::Content,
            category: "tool".into(),
            root_session_id: root_session_id.into(),
            session_id: root_session_id.into(),
            tool_call_id: None,
            observed_time_ms,
            monotonic_ns: 1_000,
            received_at_ms,
            schema_rev: 1,
            fields,
            content_fields,
            observables: vec![LakeObservable {
                observable_type: "host".into(),
                value: "vault.example.test".into(),
            }],
        }
    }

    #[test]
    fn scan_export_range_pages_committed_metadata_in_sequence_order() {
        let store =
            LakeStore::open_in_memory(MemoryBlobStore::default(), AeadKey::generate().unwrap())
                .unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-lake-export").unwrap());
        let other = SingleCtx::new(OrgId::new("org-other-export").unwrap());
        let fence = FencingToken::new(1);
        let now = 1_700_000_000_000i64;
        let mut records = Vec::new();
        for (id, dev, seq, time) in [
            ("four", "dev-a", 4, now),
            ("one", "dev-b", 1, now),
            ("two", "dev-a", 1, now),
            ("old", "dev-a", 2, now - 500),
            ("three", "dev-a", 3, now),
        ] {
            records.push(LakeRecord {
                device_id: dev.into(),
                seq,
                ..test_record(id, "session", time, now)
            });
        }
        store
            .append(
                &ctx,
                fence,
                &LakeBatch {
                    partition: 0,
                    bus_offset: 1,
                    lane: "evidence".into(),
                    records,
                    archive_bytes: Vec::new(),
                },
            )
            .unwrap();
        let mut range = ExportScanRange {
            sequences: 1..=3,
            observed_time_ms: now..=now,
            retention_class: None,
            after: None,
            page_size: std::num::NonZeroUsize::new(2).unwrap(),
        };
        assert!(
            store
                .scan_export_range(&ctx, &range)
                .unwrap()
                .records
                .is_empty()
        );
        store.flush(&ctx, fence, now, now).unwrap();
        assert!(
            store
                .scan_export_range(&other, &range)
                .unwrap()
                .records
                .is_empty()
        );
        let first = store.scan_export_range(&ctx, &range).unwrap();
        assert_eq!(
            first
                .records
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            ["two", "one"]
        );
        assert!(first.records.iter().all(|r| r.content_fields.is_empty()));
        range.after = first.next;
        let second = store.scan_export_range(&ctx, &range).unwrap();
        assert_eq!(
            second
                .records
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            ["three"]
        );
        assert!(second.next.is_none());
    }

    #[test]
    fn lake_store_passes_events_port_contract() {
        let kek = AeadKey::generate().unwrap();
        let store = LakeStore::open_in_memory(MemoryBlobStore::default(), kek)
            .unwrap()
            .with_pitr_lag_ms(0);
        grdr_ports_testkit::assert_events_port_contract(&store).unwrap();
    }

    #[test]
    fn lake_store_seals_segments_and_reduces_archive_blobs_on_erasure() {
        let dir =
            std::env::temp_dir().join(format!("grdr-lake-fs-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&dir);
        let kek = AeadKey::generate().unwrap();
        let blobs = FilesystemBlobStore::open(&dir.join("blobs")).unwrap();
        let lake = LakeStore::open(&dir.join("catalogue.sqlite3"), blobs, kek.clone()).unwrap();

        let org = OrgId::new("org-lake-seal").unwrap();
        let ctx = SingleCtx::new(org.clone());
        let read_ctx = TenantCtx::Single(ctx.clone());
        let fence = FencingToken::new(1);
        let now_ms = 1_700_000_000_000i64;
        let rec = test_record("evt-seal-1", "sess-seal", now_ms, now_ms);

        lake.append(
            &ctx,
            fence,
            &LakeBatch {
                partition: 0,
                bus_offset: 1,
                lane: "evidence".into(),
                records: vec![rec],
                archive_bytes: b"raw-secret-archive-bytes".to_vec(),
            },
        )
        .unwrap();
        let flush_res = lake.flush(&ctx, fence, now_ms + 1_000, now_ms).unwrap();
        assert_eq!(flush_res.rows_flushed, 1);
        assert_eq!(flush_res.archive_segments_written, 1);

        let manifest = lake.manifest(&read_ctx).unwrap().unwrap();
        let seg_key = &manifest.entries[0].object_key;
        let raw_blob =
            std::fs::read(dir.join("blobs").join("org=org-lake-seal").join(seg_key)).unwrap();
        assert!(!String::from_utf8_lossy(&raw_blob).contains("top-secret-prompt"));
        assert!(!String::from_utf8_lossy(&raw_blob).contains("vault.example.test"));

        let arch_files: Vec<_> = std::fs::read_dir(
            dir.join("blobs")
                .join("org=org-lake-seal")
                .join("class=archive")
                .join("lane=evidence"),
        )
        .unwrap()
        .collect();
        assert_eq!(arch_files.len(), 1);
        let arch_path = arch_files[0].as_ref().unwrap().path();
        let arch_seg_file = std::fs::read_dir(&arch_path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let raw_arch_before = std::fs::read(&arch_seg_file).unwrap();
        assert!(!String::from_utf8_lossy(&raw_arch_before).contains("raw-secret-archive-bytes"));
        let rel_arch_key = format!(
            "class=archive/lane=evidence/{}/{}",
            arch_path.file_name().unwrap().to_string_lossy(),
            arch_seg_file.file_name().unwrap().to_string_lossy()
        );
        let day_dir = arch_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .strip_prefix("day=")
            .unwrap()
            .to_string();
        let (arch_key_id, arch_dek) =
            crate::crypto::derive_segment_dek(&kek, &org, "archive", &day_dir);
        let arch_keys = crate::segment_crypto::ObjectKeys {
            org_id: &org,
            class_label: "archive",
            day: &day_dir,
            data_key_id: &arch_key_id,
            rel_key: &rel_arch_key,
            day_dek: &arch_dek,
        };
        let before = crate::archive::decode_archive(&arch_keys, raw_arch_before.clone()).unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(
            before[0].payload.as_deref(),
            Some(&b"raw-secret-archive-bytes"[..])
        );

        let reopened_blobs = FilesystemBlobStore::open(&dir.join("blobs")).unwrap();
        let reopened =
            LakeStore::open(&dir.join("catalogue.sqlite3"), reopened_blobs, kek).unwrap();
        let timeline = reopened
            .execute_query_ir(
                &read_ctx,
                &LakeQueryIr::Timeline {
                    root_session_id: "sess-seal".into(),
                    time_window: None,
                    include_content: true,
                    limit: 10,
                },
            )
            .unwrap();
        assert_eq!(timeline.rows.len(), 1);
        assert_eq!(
            timeline.rows[0]
                .columns
                .get("content.prompt_body")
                .map(String::as_str),
            Some("top-secret-prompt")
        );

        let wrong_kek = AeadKey::generate().unwrap();
        let wrong_blobs = FilesystemBlobStore::open(&dir.join("blobs")).unwrap();
        let wrong_lake =
            LakeStore::open(&dir.join("catalogue.sqlite3"), wrong_blobs, wrong_kek).unwrap();
        assert!(
            wrong_lake
                .execute_query_ir(
                    &read_ctx,
                    &LakeQueryIr::Timeline {
                        root_session_id: "sess-seal".into(),
                        time_window: None,
                        include_content: true,
                        limit: 10,
                    },
                )
                .is_err()
        );

        let receipt = reopened
            .erase_session(&ctx, "sess-seal", "GDPR", now_ms + 2_000)
            .unwrap();
        assert_eq!(receipt.archive_segments_reduced, 1);

        let arch_after = std::fs::read(&arch_seg_file).unwrap();
        assert_ne!(raw_arch_before, arch_after);
        let after = crate::archive::decode_archive(&arch_keys, arch_after).unwrap();
        assert_eq!(after.len(), 1);
        assert!(after[0].payload.is_none());
        assert_eq!(after[0].payload_sha256, before[0].payload_sha256);
        let reduced_records: Vec<LakeRecord> =
            serde_json::from_slice(after[0].records_json.as_deref().unwrap()).unwrap();
        assert_eq!(reduced_records.len(), 1);
        assert!(reduced_records[0].content_fields.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lake_pitr_lag_and_adversarial_queries_enforced() {
        let kek = AeadKey::generate().unwrap();
        let lake = LakeStore::open_in_memory(MemoryBlobStore::default(), kek).unwrap();
        let org = OrgId::new("org-pitr").unwrap();
        let ctx = SingleCtx::new(org);
        let read_ctx = TenantCtx::Single(ctx.clone());
        let fence = FencingToken::new(1);
        let rx_ms = 1_700_000_000_000i64;
        let backdated_obs = rx_ms - (120 * 86_400_000);
        let rec = test_record("evt-pitr-1", "sess-pitr", backdated_obs, rx_ms);

        lake.append(
            &ctx,
            fence,
            &LakeBatch {
                partition: 0,
                bus_offset: 1,
                lane: "evidence".into(),
                records: vec![rec],
                archive_bytes: Vec::new(),
            },
        )
        .unwrap();
        let flush = lake.flush(&ctx, fence, rx_ms + 1_000, rx_ms).unwrap();
        assert_eq!(flush.rows_flushed, 1);

        let manifest = lake.manifest(&read_ctx).unwrap().unwrap();
        let seg_key = &manifest.entries[0].object_key;
        let rx_day = crate::crypto::day_from_ms(rx_ms - (30 * 86_400_000)).unwrap();
        assert!(seg_key.contains(&format!("day={rx_day}")));

        let expired_ms = rx_ms + 86_400_000;
        let c1 = lake.compact_and_retain(&ctx, fence, expired_ms).unwrap();
        assert_eq!(c1.segments_logically_deleted, 1);
        assert_eq!(c1.segments_physically_deleted, 0);
        assert!(
            lake.blobs()
                .get(&read_ctx, &TenantPath::parse(&ctx, seg_key).unwrap())
                .unwrap()
                .is_some()
        );

        let after_pitr = expired_ms + (7 * 86_400_000);
        let c2 = lake.compact_and_retain(&ctx, fence, after_pitr).unwrap();
        assert_eq!(c2.segments_physically_deleted, 1);
        assert!(
            lake.blobs()
                .get(&read_ctx, &TenantPath::parse(&ctx, seg_key).unwrap())
                .unwrap()
                .is_none()
        );

        for bad_sql in [
            "SELECT event_id FROM activity WHERE target = 'x' OR 1=1",
            "SELECT content.prompt_body FROM content",
            "SELECT event_id FROM unknown_table",
            "SELECT event_id FROM activity; DROP TABLE lake_segments",
        ] {
            let err = lake
                .execute_query_ir(
                    &read_ctx,
                    &LakeQueryIr::Hunt {
                        sql_select: bad_sql.into(),
                        time_window: None,
                        include_content: false,
                        limit: 10,
                    },
                )
                .unwrap_err();
            assert_eq!(err.code, CODE_LAKE_INVALID_QUERY);
        }

        let bad_cursor = lake
            .execute_query_ir(
                &read_ctx,
                &LakeQueryIr::Export {
                    retention_class: None,
                    cursor: Some("not-a-number".into()),
                    include_content: false,
                    limit: 10,
                },
            )
            .unwrap_err();
        assert_eq!(bad_cursor.code, CODE_LAKE_INVALID_QUERY);

        // Verify SetCtx Aggregate separates rows by OrgId rather than merging tenants.
        let org_a = OrgId::new("org-pitr").unwrap();
        let org_b = OrgId::new("org-pitr-b").unwrap();
        let ctx_b = SingleCtx::new(org_b.clone());
        let rec_a2 = test_record("evt-a-2", "sess-a2", rx_ms, rx_ms);
        lake.append(
            &ctx,
            fence,
            &LakeBatch {
                partition: 0,
                bus_offset: 2,
                lane: "evidence".into(),
                records: vec![rec_a2],
                archive_bytes: Vec::new(),
            },
        )
        .unwrap();
        let rec_b = test_record("evt-b-1", "sess-b", rx_ms, rx_ms);
        lake.append(
            &ctx_b,
            fence,
            &LakeBatch {
                partition: 0,
                bus_offset: 1,
                lane: "evidence".into(),
                records: vec![rec_b],
                archive_bytes: Vec::new(),
            },
        )
        .unwrap();
        let both = TenantCtx::set("snap-agg", vec![org_a, org_b]).unwrap();
        let agg = lake
            .execute_query_ir(
                &both,
                &LakeQueryIr::Aggregate {
                    retention_class: RetentionClass::Content,
                    time_window: None,
                    group_by: vec!["action_class".into()],
                    aggregations: vec![grdr_ports::LakeAggSpec {
                        alias: "cnt".into(),
                        op: grdr_ports::LakeAggOp::Count,
                        field: None,
                    }],
                    predicates: vec![],
                },
            )
            .unwrap();
        assert_eq!(agg.rows.len(), 2);
    }

    #[test]
    fn lake_flush_preserves_memtable_when_blob_put_fails() {
        struct FailPutBlobs;
        impl BlobPort for FailPutBlobs {
            fn put(
                &self,
                _ctx: &SingleCtx,
                _path: &TenantPath,
                _bytes: &[u8],
            ) -> Result<grdr_ports::BlobMetadata, grdr_model::CodedError> {
                Err(grdr_model::CodedError::new(
                    grdr_ports::CODE_BLOB_IO,
                    "simulated blob failure",
                    "retry",
                ))
            }
            fn put_versioned(
                &self,
                ctx: &SingleCtx,
                path: &TenantPath,
                bytes: &[u8],
                _cond: &grdr_ports::BlobVersionCondition,
            ) -> Result<grdr_ports::BlobMetadata, grdr_model::CodedError> {
                self.put(ctx, path, bytes)
            }
            fn get(
                &self,
                _ctx: &TenantCtx,
                _path: &TenantPath,
            ) -> Result<Option<grdr_ports::BlobObject>, grdr_model::CodedError> {
                Ok(None)
            }
            fn get_range(
                &self,
                _ctx: &TenantCtx,
                _path: &TenantPath,
                _range: grdr_ports::ByteRange,
            ) -> Result<Option<Vec<u8>>, grdr_model::CodedError> {
                Ok(None)
            }
            fn list(
                &self,
                _ctx: &TenantCtx,
                _prefix: &grdr_ports::TenantRelPath,
            ) -> Result<Vec<grdr_ports::BlobMetadata>, grdr_model::CodedError> {
                Ok(Vec::new())
            }
            fn delete(
                &self,
                _ctx: &SingleCtx,
                _path: &TenantPath,
            ) -> Result<bool, grdr_model::CodedError> {
                Ok(false)
            }
        }

        let kek = AeadKey::generate().unwrap();
        let lake = LakeStore::open_in_memory(FailPutBlobs, kek).unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-fail-flush").unwrap());
        let fence = FencingToken::new(1);
        let now_ms = 1_700_000_000_000i64;
        lake.append(
            &ctx,
            fence,
            &LakeBatch {
                partition: 0,
                bus_offset: 1,
                lane: "evidence".into(),
                records: vec![test_record("evt-fail", "sess-fail", now_ms, now_ms)],
                archive_bytes: Vec::new(),
            },
        )
        .unwrap();
        assert!(lake.flush(&ctx, fence, now_ms + 1_000, now_ms).is_err());

        // Memtable must still hold the unflushed record so queries do not lose it.
        let res = lake
            .execute_query_ir(
                &TenantCtx::Single(ctx),
                &LakeQueryIr::Timeline {
                    root_session_id: "sess-fail".into(),
                    time_window: None,
                    include_content: true,
                    limit: 10,
                },
            )
            .unwrap();
        assert_eq!(res.rows.len(), 1);
    }
}
