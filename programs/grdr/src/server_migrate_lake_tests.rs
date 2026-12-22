// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::atomic::{AtomicUsize, Ordering};

use grdr_blob::{S3BlobConfig, S3BlobStore, S3Credentials};
use grdr_ports::{
    BlobMetadata, BlobObject, BlobVersionCondition, ByteRange, CODE_BLOB_IO, TenantRelPath,
};
use grdr_server_config::ObjectStoreCredentials;

use super::*;

const SEGMENTS: &[(&str, &str, &[u8])] = &[
    (ORG, "class=decision/day=2026-11-24/seg-2.json", b"second"),
    (ORG, "class=decision/day=2026-11-25/seg-3.json", b"third"),
    (ORG, "manifests/daily.json", b"manifest"),
    (
        "org-other",
        "class=trace/day=2026-11-24/seg-1.json",
        b"other",
    ),
];
/// The seeded fixture holds one more object, `seg-1.json`.
const LIVE_OBJECTS: u64 = 5;

/// A bucket stand-in over the filesystem blob store that counts uploads and can fail or
/// corrupt them, so the migration's resume and parity checks have something to catch.
struct Bucket<B = FilesystemBlobStore> {
    inner: B,
    puts: Arc<AtomicUsize>,
    fail_from_put: Option<usize>,
    corrupt: bool,
}

impl Bucket {
    fn open(dir: &Path, puts: &Arc<AtomicUsize>) -> Self {
        Self::over(FilesystemBlobStore::open(dir).unwrap(), puts)
    }
}

impl<B: BlobPort> Bucket<B> {
    fn over(inner: B, puts: &Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            puts: Arc::clone(puts),
            fail_from_put: None,
            corrupt: false,
        }
    }
}

impl<B: BlobPort> BlobPort for Bucket<B> {
    fn put(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
    ) -> Result<BlobMetadata, CodedError> {
        let seen = self.puts.fetch_add(1, Ordering::SeqCst);
        if self.fail_from_put.is_some_and(|limit| seen >= limit) {
            return Err(CodedError::new(
                CODE_BLOB_IO,
                "The bucket refused the upload.",
                "Retry.",
            ));
        }
        if self.corrupt {
            let mut altered = bytes.to_vec();
            altered.push(b'!');
            return self.inner.put(ctx, path, &altered);
        }
        self.inner.put(ctx, path, bytes)
    }

    fn put_versioned(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
        condition: &BlobVersionCondition,
    ) -> Result<BlobMetadata, CodedError> {
        let seen = self.puts.fetch_add(1, Ordering::SeqCst);
        if self.fail_from_put.is_some_and(|limit| seen >= limit) {
            return Err(CodedError::new(
                CODE_BLOB_IO,
                "The bucket refused the upload.",
                "Retry.",
            ));
        }
        if self.corrupt {
            let mut altered = bytes.to_vec();
            altered.push(b'!');
            return self.inner.put_versioned(ctx, path, &altered, condition);
        }
        self.inner.put_versioned(ctx, path, bytes, condition)
    }

    fn get(&self, ctx: &TenantCtx, path: &TenantPath) -> Result<Option<BlobObject>, CodedError> {
        self.inner.get(ctx, path)
    }

    fn get_range(
        &self,
        ctx: &TenantCtx,
        path: &TenantPath,
        range: ByteRange,
    ) -> Result<Option<Vec<u8>>, CodedError> {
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

impl<B: BlobPort> objects::LakeBucket for Bucket<B> {}

fn lake() -> S3Lake {
    S3Lake {
        endpoint: "https://s3.example.invalid".into(),
        bucket: "grdr-lake".into(),
        region: "eu-west-1".into(),
        prefix: Some("lake".into()),
        path_style: true,
        credentials: ObjectStoreCredentials {
            access_key_id: "AKIDLAKE".into(),
            secret_access_key: "s3cr3t".to_owned().into(),
            session_token: None,
        },
        ca_pem: None,
    }
}

/// A fixture whose embedded lake holds [`LIVE_OBJECTS`] objects and the lake's own hidden
/// scratch and version files.
fn lake_fixture(label: &str) -> Fixture {
    let fx = Fixture::new(label);
    let blobs = FilesystemBlobStore::open(&fx.src.join("blobs")).unwrap();
    for (org, rel, bytes) in SEGMENTS {
        let ctx = SingleCtx::new(OrgId::new(*org).unwrap());
        blobs
            .put(&ctx, &TenantPath::parse(&ctx, rel).unwrap(), bytes)
            .unwrap();
    }
    for hidden in [".tmp/blob-1.tmp", ".versions/seg-1__1.ver"] {
        let file = fx.src.join("blobs").join(format!("org={ORG}")).join(hidden);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, b"scratch").unwrap();
    }
    fx
}

fn bucket_opts<'a>(fx: &'a Fixture, data_dir: &'a Path, lake: &'a S3Lake) -> MigrateOptions<'a> {
    let mut opts = fx.opts("ha");
    opts.target_object_store_dir = None;
    opts.target_data_dir = Some(data_dir);
    opts.target_s3_lake = Some(lake);
    opts
}

fn targets_on(bucket: Bucket, cluster: &Targets) -> Targets {
    Targets {
        relational: Arc::clone(&cluster.relational),
        organisations: Arc::clone(&cluster.organisations),
        leases: Arc::clone(&cluster.leases),
        bus: None,
        outbox: None,
        outbox_rows: Arc::clone(&cluster.outbox_rows),
        lake_bucket: Some(Box::new(bucket)),
    }
}

fn blobs_record(report: &MigrationReport) -> &ParityRecord {
    report
        .verification
        .iter()
        .find(|record| record.item == "blobs")
        .unwrap()
}

fn held(bucket_dir: &Path) -> Vec<BlobMetadata> {
    let store = FilesystemBlobStore::open(bucket_dir).unwrap();
    let all = TenantRelPath::parse_prefix("").unwrap();
    [ORG, "org-other"]
        .into_iter()
        .flat_map(|org| {
            let ctx = TenantCtx::single(OrgId::new(org).unwrap());
            store.list(&ctx, &all).unwrap()
        })
        .collect()
}

#[test]
fn a_lake_moves_into_a_bucket_with_every_live_object_and_nothing_else() {
    let fx = lake_fixture("bucket-parity");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let bucket_dir = fx.base.join("bucket");
    let puts = Arc::new(AtomicUsize::new(0));
    let targets = targets_on(Bucket::open(&bucket_dir, &puts), &offline());

    let report = migrate_with_targets(&bucket_opts(&fx, &data, &lake), &targets).unwrap();

    assert!(report.verification.iter().all(ParityRecord::matches));
    let blobs = blobs_record(&report);
    assert_eq!(
        (blobs.source_count, blobs.target_count),
        (LIVE_OBJECTS, LIVE_OBJECTS)
    );
    assert_eq!(
        report.lake,
        LakeReport::Bucket {
            endpoint: lake.endpoint.clone(),
            bucket: lake.bucket.clone(),
            prefix: lake.prefix.clone(),
        }
    );
    assert_eq!(puts.load(Ordering::SeqCst), LIVE_OBJECTS as usize);
    let listed = held(&bucket_dir);
    assert_eq!(listed.len(), LIVE_OBJECTS as usize);
    let read = TenantCtx::Single(ctx());
    let path = TenantPath::parse(&ctx(), "manifests/daily.json").unwrap();
    assert_eq!(
        FilesystemBlobStore::open(&bucket_dir)
            .unwrap()
            .get(&read, &path)
            .unwrap()
            .unwrap()
            .bytes,
        b"manifest"
    );
    let state = data.join("state");
    assert!(state.join("lake-catalogue.sqlite3").is_file());
    assert!(
        state.join("respond-ops.json").is_file(),
        "the response state has no object-store directory to live in"
    );
    assert!(!data.join("blobs").exists());
    assert_eq!(fx.leftovers(), 0);
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

#[test]
fn resuming_after_a_failed_upload_finishes_without_uploading_verified_objects_again() {
    let fx = lake_fixture("bucket-resume");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let bucket_dir = fx.base.join("bucket");
    let cluster = offline();
    let puts = Arc::new(AtomicUsize::new(0));
    let mut failing = Bucket::open(&bucket_dir, &puts);
    failing.fail_from_put = Some(2);

    let err = migrate_with_targets(
        &bucket_opts(&fx, &data, &lake),
        &targets_on(failing, &cluster),
    )
    .unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_INCOMPLETE, "{err:?}");
    assert_eq!(held(&bucket_dir).len(), 2);
    assert!(!data.join("state").exists());
    assert_eq!(
        unfinished(&cluster).unwrap_err().code,
        CODE_IMPORT_UNFINISHED
    );

    let mut rerun = bucket_opts(&fx, &data, &lake);
    assert_eq!(
        migrate_with_targets(
            &rerun,
            &targets_on(Bucket::open(&bucket_dir, &puts), &cluster)
        )
        .unwrap_err()
        .code,
        CODE_MIGRATE_TARGET_NOT_EMPTY
    );

    rerun.resume = true;
    let uploads_before = puts.load(Ordering::SeqCst);
    let report = migrate_with_targets(
        &rerun,
        &targets_on(Bucket::open(&bucket_dir, &puts), &cluster),
    )
    .unwrap();
    assert!(report.verification.iter().all(ParityRecord::matches));
    assert_eq!(
        puts.load(Ordering::SeqCst) - uploads_before,
        LIVE_OBJECTS as usize - 2,
        "objects verified in the bucket are not uploaded again"
    );
    assert_eq!(held(&bucket_dir).len(), LIVE_OBJECTS as usize);
    unfinished(&cluster).unwrap();
}

#[test]
fn a_bucket_that_already_holds_the_lake_is_refused_without_a_resume() {
    let fx = lake_fixture("bucket-not-empty");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let bucket_dir = fx.base.join("bucket");
    let puts = Arc::new(AtomicUsize::new(0));
    let stray = Bucket::open(&bucket_dir, &puts);
    stray
        .put(
            &ctx(),
            &TenantPath::parse(&ctx(), "class=decision/day=2026-01-01/old.json").unwrap(),
            b"old",
        )
        .unwrap();
    puts.store(0, Ordering::SeqCst);
    let cluster = offline();

    let err = migrate_with_targets(
        &bucket_opts(&fx, &data, &lake),
        &targets_on(stray, &cluster),
    )
    .unwrap_err();

    assert_eq!(err.code, CODE_MIGRATE_BUCKET_NOT_EMPTY, "{err:?}");
    assert_eq!(puts.load(Ordering::SeqCst), 0);
    assert!(!data.exists());
    assert!(matches!(import_lease_state(&cluster), LeaseState::Vacant));
}

#[test]
fn an_object_the_bucket_stores_wrongly_fails_the_migration() {
    let fx = lake_fixture("bucket-corrupt");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let puts = Arc::new(AtomicUsize::new(0));
    let mut corrupting = Bucket::open(&fx.base.join("bucket"), &puts);
    corrupting.corrupt = true;
    let cluster = offline();

    let err = migrate_with_targets(
        &bucket_opts(&fx, &data, &lake),
        &targets_on(corrupting, &cluster),
    )
    .unwrap_err();

    assert_eq!(err.code, CODE_MIGRATE_INCOMPLETE, "{err:?}");
    assert!(
        err.message.contains(CODE_MIGRATE_PARITY),
        "expected {CODE_MIGRATE_PARITY} in migration error message"
    );
    assert!(!data.join("state").exists());
    assert_eq!(
        unfinished(&cluster).unwrap_err().code,
        CODE_IMPORT_UNFINISHED
    );
}

#[test]
fn a_dry_run_counts_the_lake_without_a_bucket() {
    let fx = lake_fixture("bucket-dry");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let mut opts = bucket_opts(&fx, &data, &lake);
    opts.dry_run = true;

    let planned = plan(&opts).unwrap();
    let report = execute(&planned, &opts, None).unwrap();

    assert!(report.dry_run);
    assert_eq!(blobs_record(&report).source_count, LIVE_OBJECTS);
    assert!(!data.exists());
}

#[test]
fn a_target_cannot_name_both_a_bucket_and_an_object_store_directory() {
    let fx = lake_fixture("bucket-and-dir");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let mut opts = bucket_opts(&fx, &data, &lake);
    opts.target_object_store_dir = Some(&fx.bucket);

    let err = migrate_with_targets(&opts, &offline()).unwrap_err();

    assert_eq!(err.code, CODE_MIGRATE_INVALID_TARGET);
    assert!(!fx.bucket.exists());
}

#[test]
fn a_bucket_target_needs_the_clusters_data_directory() {
    let fx = lake_fixture("bucket-no-data-dir");
    let lake = lake();
    let mut opts = fx.opts("ha");
    opts.target_object_store_dir = None;
    opts.target_s3_lake = Some(&lake);

    let err = migrate_with_targets(&opts, &offline()).unwrap_err();

    assert_eq!(err.code, CODE_MIGRATE_INVALID_TARGET);
    assert!(
        err.message.contains("data_dir"),
        "expected data_dir in migration error message"
    );
}

#[test]
fn lake_entries_a_bucket_key_cannot_carry_refuse_the_migration() {
    for (label, stray) in [("dir", "stray-dir/file"), ("file", "stray-file")] {
        let fx = lake_fixture(&format!("bucket-stray-{label}"));
        let (data, lake) = (fx.base.join("cluster-data"), lake());
        let path = fx.src.join("blobs").join(stray);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"stray").unwrap();

        let err = plan(&bucket_opts(&fx, &data, &lake))
            .and_then(|planned| execute(&planned, &bucket_opts(&fx, &data, &lake), None))
            .unwrap_err();

        assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{label}: {err:?}");
    }
}

#[test]
fn a_lake_object_with_a_name_no_key_can_carry_refuses_the_migration() {
    let fx = lake_fixture("bucket-bad-name");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let odd = fx
        .src
        .join("blobs")
        .join(format!("org={ORG}"))
        .join("spaced name.json");
    std::fs::write(odd, b"x").unwrap();
    let opts = bucket_opts(&fx, &data, &lake);

    let err = plan(&opts)
        .and_then(|planned| execute(&planned, &opts, None))
        .unwrap_err();

    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID);
}

#[test]
fn apply_to_preflight_propagates_bucket_ca_pem_when_unset() {
    let fx = lake_fixture("bucket-ca-preflight");
    let mut s3 = lake();
    s3.ca_pem = Some("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".into());
    let data = fx.base.join("cluster-data");
    let layout = ClusterLayout::resolve("ha", &bucket_opts(&fx, &data, &s3)).unwrap();
    let mut pf = crate::server_preflight::PreflightOptions::for_profile("ha");
    layout.apply_to_preflight(&mut pf);
    assert_eq!(pf.boot_ca_pem, s3.ca_pem.as_deref());
}

#[test]
fn resuming_checks_empty_source_org_directories_for_stray_bucket_objects() {
    let fx = lake_fixture("bucket-empty-org-resume");
    let blobs = fx.src.join("blobs");
    std::fs::create_dir_all(blobs.join("org=org-empty")).unwrap();
    let bucket_dir = fx.base.join("bucket");
    let puts = Arc::new(AtomicUsize::new(0));
    let bucket = Bucket::open(&bucket_dir, &puts);
    let empty_ctx = SingleCtx::new(OrgId::new("org-empty").unwrap());
    bucket
        .put(
            &empty_ctx,
            &TenantPath::parse(&empty_ctx, "class=decision/day=2026-01-01/stray.json").unwrap(),
            b"stray",
        )
        .unwrap();

    let record = objects::copy_into_bucket(&blobs, Some(&bucket), true).unwrap();
    assert!(!record.matches(), "{record:?}");
    assert_eq!(record.target_count, LIVE_OBJECTS + 1);
}

#[test]
fn an_oversized_object_refuses_bucket_migration_before_any_write() {
    let fx = lake_fixture("bucket-oversized");
    let (data, lake) = (fx.base.join("cluster-data"), lake());
    let big = fx
        .src
        .join("blobs")
        .join(format!("org={ORG}"))
        .join("class=decision/day=2026-11-26/huge.json");
    std::fs::create_dir_all(big.parent().unwrap()).unwrap();
    let file = std::fs::File::create(&big).unwrap();
    file.set_len(grdr_blob::MAX_S3_RESPONSE_BYTES as u64 + 1)
        .unwrap();
    drop(file);
    let puts = Arc::new(AtomicUsize::new(0));
    let cluster = offline();
    let targets = targets_on(Bucket::open(&fx.base.join("bucket"), &puts), &cluster);

    let err = migrate_with_targets(&bucket_opts(&fx, &data, &lake), &targets).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{err:?}");
    assert!(
        err.next_step.contains("grdr server lake rebuild"),
        "{}",
        err.next_step
    );
    assert_eq!(puts.load(Ordering::SeqCst), 0);
    assert!(matches!(import_lease_state(&cluster), LeaseState::Vacant));
}

/// A disposable versioned bucket such as SeaweedFS, set through `GRDR_TEST_S3_ENDPOINT`,
/// `GRDR_TEST_S3_BUCKET`, `GRDR_TEST_S3_REGION`, `GRDR_TEST_S3_ACCESS_KEY` and
/// `GRDR_TEST_S3_SECRET_KEY`. Each run writes under its own prefix.
fn live_store() -> S3BlobStore {
    let var = |name: &str| std::env::var(name).unwrap();
    let config = S3BlobConfig::new(
        var("GRDR_TEST_S3_ENDPOINT"),
        var("GRDR_TEST_S3_BUCKET"),
        var("GRDR_TEST_S3_REGION"),
        S3Credentials::new(
            var("GRDR_TEST_S3_ACCESS_KEY"),
            var("GRDR_TEST_S3_SECRET_KEY"),
        ),
    )
    .with_allow_insecure_loopback_http()
    .with_key_prefix(format!("grdr-live-{}", uuid::Uuid::now_v7().simple()));
    S3BlobStore::connect(config).unwrap()
}

#[test]
#[ignore = "requires GRDR_TEST_S3_* pointing to a disposable versioned bucket"]
fn a_live_bucket_receives_the_lake_and_a_resume_uploads_nothing_twice() {
    let fx = lake_fixture("live-bucket");
    let blobs = fx.src.join("blobs");
    let puts = Arc::new(AtomicUsize::new(0));
    let bucket = Bucket::over(live_store(), &puts);

    let first = objects::copy_into_bucket(&blobs, Some(&bucket), false).unwrap();
    assert!(first.matches(), "{first:?}");
    assert_eq!(first.target_count, LIVE_OBJECTS);
    assert_eq!(puts.load(Ordering::SeqCst), LIVE_OBJECTS as usize);

    let again = objects::copy_into_bucket(&blobs, Some(&bucket), true).unwrap();
    assert!(again.matches(), "{again:?}");
    assert_eq!(puts.load(Ordering::SeqCst), LIVE_OBJECTS as usize);
    assert_eq!(
        objects::ensure_bucket_empty(&blobs, &bucket)
            .unwrap_err()
            .code,
        CODE_MIGRATE_BUCKET_NOT_EMPTY
    );
}

#[test]
#[ignore = "requires GRDR_TEST_S3_* pointing to a disposable versioned bucket"]
fn a_live_bucket_listing_pages_through_more_objects_than_one_response_holds() {
    const MANY: usize = 1_050;
    let fx = Fixture::new("live-pages");
    let dir = fx.src.join("blobs").join(format!("org={ORG}")).join("many");
    std::fs::create_dir_all(&dir).unwrap();
    for index in 0..MANY {
        std::fs::write(dir.join(format!("o-{index:05}.bin")), index.to_string()).unwrap();
    }
    let puts = Arc::new(AtomicUsize::new(0));
    let bucket = Bucket::over(live_store(), &puts);

    let record = objects::copy_into_bucket(&fx.src.join("blobs"), Some(&bucket), false).unwrap();

    assert!(record.matches(), "{record:?}");
    assert!(record.target_count > 1_000, "{record:?}");
}
