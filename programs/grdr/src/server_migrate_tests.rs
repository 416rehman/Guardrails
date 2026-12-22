// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use grdr_blob::FilesystemBlobStore;
use grdr_bus_log::SqliteLogBus;
use grdr_bus_nats::{NatsConfig, NatsJetStreamBus};
use grdr_crypto::AeadKey;
use grdr_jobs::SqliteJobJournal;
use grdr_lake::LakeStore;
use grdr_model::{CodedError, Device, InstallProfile};
use grdr_ports::{
    BlobPort, BusAppendMessage, BusPort, CODE_BUS_STALE_FENCE, CODE_LAKE_STALE_FENCE, DeviceRepo,
    EventsPort, FencingToken, JobEnqueueRequest, JobPort, KvSnapshotRepo, LeaseAcquireOutcome,
    LeaseState, OperatorKvRepo, OrgId, SingleCtx, TenantCtx, TenantPath,
};
use grdr_ports_testkit::MemoryJobJournal;
use grdr_rel_postgres::PostgresRelationalStore;
use grdr_rel_sqlite::SqliteRelationalStore;
use grdr_server_config::dir_lock::DirLock;
use grdr_server_config::state_layout::{
    CODE_IMPORT_UNFINISHED, IMPORT_LEASE, event_store_lease, refuse_unfinished_import,
};
use jiff::Timestamp;

use super::*;

#[path = "server_migrate_lake_tests.rs"]
mod lake_tests;
#[path = "server_migrate_outbox_tests.rs"]
mod outbox_tests;

const ORG: &str = "org-embedded";
const ORG_RECORD: &str = r#"{"id":"org-embedded","name":"Embedded Co"}"#;
const STATE_FILES: &[(&str, &[u8])] = &[
    ("deployment.id", b"dep-0001"),
    ("federation.json", b"{\"sealed\":\"federation\"}"),
    ("operator.key", b"operator-key-bytes"),
];
const ANCHOR_FILE: (&str, &[u8]) = (
    "operator-audit.anchor",
    b"{\"entry_count\":4,\"head_digest\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"key_id\":\"kid\",\"signature_b64\":\"c2ln\"}",
);
/// The embedded server's keys, which a cluster holds in its Keys back end instead of on disk.
const KEY_FILES: [&str; 2] = ["signing.key", "lake.kek"];

/// A cluster organisation directory held in memory: `(organisation_id, initial, record)`,
/// with the operator realm's `(namespace, key) -> value` rows beside it.
#[derive(Default)]
struct MemoryDirectory(
    Mutex<Vec<(String, bool, String)>>,
    Mutex<BTreeMap<(String, String), String>>,
);

impl OperatorKvRepo for MemoryDirectory {
    fn put_operator_kv(&self, ns: &str, key: &str, value: &str) -> Result<(), CodedError> {
        self.1
            .lock()
            .unwrap()
            .insert((ns.to_owned(), key.to_owned()), value.to_owned());
        Ok(())
    }

    fn put_operator_kv_if_unchanged(
        &self,
        ns: &str,
        key: &str,
        expected: Option<&str>,
        value: &str,
    ) -> Result<bool, CodedError> {
        let mut rows = self.1.lock().unwrap();
        let slot = (ns.to_owned(), key.to_owned());
        if rows.get(&slot).map(String::as_str) != expected {
            return Ok(false);
        }
        rows.insert(slot, value.to_owned());
        Ok(true)
    }

    fn get_operator_kv(&self, ns: &str, key: &str) -> Result<Option<String>, CodedError> {
        Ok(self
            .1
            .lock()
            .unwrap()
            .get(&(ns.to_owned(), key.to_owned()))
            .cloned())
    }

    fn list_operator_kv(&self, ns: &str) -> Result<Vec<(String, String)>, CodedError> {
        Ok(self
            .1
            .lock()
            .unwrap()
            .iter()
            .filter(|((n, _), _)| n == ns)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect())
    }

    fn delete_operator_kv(&self, ns: &str, key: &str) -> Result<(), CodedError> {
        self.1
            .lock()
            .unwrap()
            .remove(&(ns.to_owned(), key.to_owned()));
        Ok(())
    }

    fn delete_operator_kv_if_unchanged(
        &self,
        ns: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError> {
        let mut rows = self.1.lock().unwrap();
        let slot = (ns.to_owned(), key.to_owned());
        if rows.get(&slot).map(String::as_str) != Some(expected) {
            return Ok(false);
        }
        rows.remove(&slot);
        Ok(true)
    }
}

/// Writes an operator realm row where the embedded server keeps it: beside its directory.
fn put_source_operator(src: &Path, ns: &str, key: &str, value: &str) {
    let conn = rusqlite::Connection::open(src.join("organisation.sqlite3")).unwrap();
    conn.execute_batch(grdr_ports::SQLITE_OPERATOR_KV_SQL)
        .unwrap();
    conn.execute(
        "INSERT INTO operator_kv VALUES (?1, ?2, ?3, '2026-01-01')",
        [ns, key, value],
    )
    .unwrap();
}

impl organisations::DirectoryTarget for MemoryDirectory {
    fn initial(&self) -> Result<Option<String>, CodedError> {
        let rows = self.0.lock().unwrap();
        Ok(rows.iter().find(|r| r.1).map(|r| r.2.clone()))
    }

    fn record(&self, org: &OrgId) -> Result<Option<String>, CodedError> {
        let rows = self.0.lock().unwrap();
        Ok(rows
            .iter()
            .find(|r| r.0 == org.as_str())
            .map(|r| r.2.clone()))
    }

    fn bootstrap(&self, org: &OrgId, record: &str) -> Result<(), CodedError> {
        let mut rows = self.0.lock().unwrap();
        if !rows.iter().any(|r| r.1) {
            rows.push((org.as_str().to_owned(), true, record.to_owned()));
        }
        Ok(())
    }

    fn insert(&self, org: &OrgId, record: &str) -> Result<(), CodedError> {
        self.0
            .lock()
            .unwrap()
            .push((org.as_str().to_owned(), false, record.to_owned()));
        Ok(())
    }
}
const DELEGATION: &str = "dlg-7";
/// The highest fence the seeded embedded install's bus consumer accepted.
const SOURCE_FENCE: u64 = 70;
/// The lake catalogue's fence, below the bus consumer's.
const LAKE_FENCE: i64 = 55;
const EMBEDDED_HOLDER: &str = "grdr-server/local";

struct Fixture {
    base: PathBuf,
    src: PathBuf,
    bucket: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "grdr-migrate-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let src = base.join("embedded");
        std::fs::create_dir_all(&src).unwrap();
        seed_source(&src);
        Self {
            bucket: base.join("cluster-bucket"),
            src,
            base,
        }
    }

    fn opts<'a>(&'a self, to: &'a str) -> MigrateOptions<'a> {
        MigrateOptions {
            to_profile: Some(to),
            from_data_dir: &self.src,
            target_data_dir: None,
            target_object_store_dir: Some(&self.bucket),
            target_s3_lake: None,
            postgres_dsn: Some("postgres://grdr@127.0.0.1:1/grdr?sslmode=verify-full"),
            operator_postgres_dsn: Some(
                "postgres://grdr_operator@127.0.0.1:1/grdr?sslmode=verify-full",
            ),
            nats_url: Some("tls://127.0.0.1:1"),
            nats_credentials: None,
            ca_pem: None,
            keys_config: None,
            outbox_key_file: None,
            dry_run: false,
            resume: false,
        }
    }

    fn state(&self) -> PathBuf {
        self.base.join("cluster-bucket-state")
    }

    fn leftovers(&self) -> usize {
        std::fs::read_dir(&self.base)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .count()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn ctx() -> SingleCtx {
    SingleCtx::new(OrgId::new(ORG).unwrap())
}

fn device(id: &str) -> Device {
    Device {
        id: id.into(),
        hostname: "mig-host".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::Protected,
        daemon_version: "0.1.0".into(),
        online: true,
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        last_seen: Timestamp::from_second(1_700_000_000).unwrap(),
        public_key: None,
        last_refusal: None,
    }
}

fn messages(n: usize) -> Vec<BusAppendMessage> {
    (0..n)
        .map(|idx| BusAppendMessage {
            key: format!("dev-{idx}"),
            headers: BTreeMap::from([("kind".to_string(), "event".to_string())]),
            payload: format!("payload-{idx}").into_bytes(),
        })
        .collect()
}

fn seed_source(src: &Path) {
    let ctx = ctx();
    let rel = SqliteRelationalStore::open(&src.join("relational.sqlite3")).unwrap();
    rel.upsert_device(&ctx, &device("dev-1")).unwrap();
    rel.upsert_device(&ctx, &device("dev-2")).unwrap();
    rel.put_kv(&ctx, "settings", "retention", "{\"days\":30}")
        .unwrap();

    let bus = SqliteLogBus::open(&src.join("bus.sqlite3")).unwrap();
    let msgs = messages(1_030);
    bus.append(&ctx, "events", 0, &msgs, 1_000).unwrap();
    bus.append(&ctx, "decision", 1, &msgs[..5], 2_000).unwrap();
    let delegated = SingleCtx::with_delegation(OrgId::new(ORG).unwrap(), DELEGATION, 3).unwrap();
    bus.append(&delegated, "decision", 1, &msgs[..2], 2_500)
        .unwrap();
    let other = SingleCtx::new(OrgId::new("org-other").unwrap());
    bus.append(&other, "events", 0, &msgs[..3], 3_000).unwrap();

    let blobs = FilesystemBlobStore::open(&src.join("blobs")).unwrap();
    let path = TenantPath::parse(&ctx, "class=decision/day=2026-11-24/seg-1.json").unwrap();
    blobs.put(&ctx, &path, b"{\"ok\":true}").unwrap();

    for (name, bytes) in STATE_FILES {
        std::fs::write(src.join(name), bytes).unwrap();
    }
    grdr_crypto::write_private_key_bytes(
        &src.join(ANCHOR_FILE.0),
        ANCHOR_FILE.1,
        grdr_crypto::KeyFileScope::User,
        true,
    )
    .unwrap();
    for name in KEY_FILES {
        grdr_crypto::load_or_create_keypair(&src.join(name)).unwrap();
    }
    std::fs::write(src.join("respond-ops.json"), b"{\"respond\":1}").unwrap();
    let directory = rusqlite::Connection::open(src.join("organisation.sqlite3")).unwrap();
    directory
        .execute_batch(
            "CREATE TABLE organisation (
                 organisation_id TEXT PRIMARY KEY,
                 initial INTEGER UNIQUE CHECK (initial = 1),
                 record TEXT NOT NULL
             );",
        )
        .unwrap();
    directory
        .execute(
            "INSERT INTO organisation (organisation_id, initial, record) VALUES (?1, 1, ?2)",
            [ORG, ORG_RECORD],
        )
        .unwrap();
    rusqlite::Connection::open(src.join("operator-jobs.sqlite3"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE rows (id TEXT PRIMARY KEY, v BLOB);
             INSERT INTO rows VALUES ('a', x'01'), ('b', x'02');",
        )
        .unwrap();
    bus.subscribe(
        "store",
        "events",
        0,
        EMBEDDED_HOLDER,
        FencingToken::new(SOURCE_FENCE),
        i64::MAX,
    )
    .unwrap();
    seed_jobs(&src.join("jobs.sqlite3"));
    let lake = LakeStore::open(
        &src.join("lake-catalogue.sqlite3"),
        FilesystemBlobStore::open(&src.join("blobs")).unwrap(),
        AeadKey::generate().unwrap(),
    )
    .unwrap();
    drop(lake);
    let catalogue = rusqlite::Connection::open(src.join("lake-catalogue.sqlite3")).unwrap();
    catalogue
        .execute(
            "INSERT INTO lake_fencing VALUES (?1, ?2, 0, 0)",
            rusqlite::params![ORG, LAKE_FENCE],
        )
        .unwrap();
}

/// Two jobs, one finished with a recorded step, issued under fences the cluster must pass.
fn seed_jobs(path: &Path) {
    let journal = SqliteJobJournal::open(path).unwrap();
    let ctx = ctx();
    let now = Timestamp::now().as_millisecond();
    for key in ["sim:a", "sim:b"] {
        journal
            .enqueue(
                &ctx,
                &JobEnqueueRequest {
                    kind: "policy_change.simulate".into(),
                    idempotency_key: key.into(),
                    payload_json: "{\"summary\":1}".into(),
                    not_before_ms: now,
                },
            )
            .unwrap();
    }
    let claimed = journal
        .claim(
            &ctx,
            &["policy_change.simulate"],
            "grdr-server",
            now,
            60_000,
        )
        .unwrap()
        .unwrap();
    let grdr_ports::JobState::Running { fence, .. } = claimed.state else {
        panic!("a claimed job runs");
    };
    journal
        .record_step(
            &ctx,
            &claimed.id,
            0,
            "simulate",
            fence,
            "{\"ok\":true}",
            now,
        )
        .unwrap();
    journal.complete(&ctx, &claimed.id, fence, now).unwrap();
    for _ in 0..30 {
        journal
            .acquire_lease(&event_store_lease(ORG), EMBEDDED_HOLDER, now, 1)
            .unwrap();
    }
}

/// What a cluster server does when it opens the migrated state: take the event-store lease
/// from the cluster database and write the copied bus consumer and lake catalogue with it.
fn assert_cluster_writes(fx: &Fixture, leases: &dyn JobPort, profile: ProfileKind) {
    let now = Timestamp::now().as_millisecond();
    let holder = "grdr-server/cluster-0/1";
    let LeaseAcquireOutcome::Acquired(record) = leases
        .acquire_lease(&event_store_lease(ORG), holder, now, 15_000)
        .unwrap()
    else {
        panic!("a migrated cluster must grant the event-store lease");
    };
    let LeaseState::Held {
        fence, expiry_ms, ..
    } = record.state
    else {
        panic!("an acquired lease is held");
    };
    assert!(fence.value() > SOURCE_FENCE, "fence {fence:?} restarted");

    // `ha` keeps the copied bus file; `distributed` replays the bus onto a fresh stream.
    if profile == ProfileKind::Ha {
        let bus = SqliteLogBus::open(&fx.state().join("bus.sqlite3")).unwrap();
        let stale = bus
            .subscribe(
                "store",
                "events",
                0,
                holder,
                FencingToken::new(1),
                expiry_ms,
            )
            .unwrap_err();
        assert_eq!(stale.code, CODE_BUS_STALE_FENCE);
        bus.subscribe("store", "events", 0, holder, fence, expiry_ms)
            .unwrap();
    }

    let lake = LakeStore::open(
        &fx.state().join("lake-catalogue.sqlite3"),
        FilesystemBlobStore::open(&fx.bucket).unwrap(),
        AeadKey::generate().unwrap(),
    )
    .unwrap();
    let stale = lake
        .flush(&ctx(), FencingToken::new(1), now, now)
        .unwrap_err();
    assert_eq!(stale.code, CODE_LAKE_STALE_FENCE);
    lake.flush(&ctx(), fence, now, now).unwrap();
}

fn offline_with(bus: Option<NatsJetStreamBus>) -> Targets {
    offline_targets(
        PostgresRelationalStore::open_offline().unwrap(),
        Arc::new(MemoryDirectory::default()),
        Arc::new(MemoryJobJournal::default()),
        bus,
        None,
    )
}

fn offline() -> Targets {
    offline_with(None)
}

fn source_key(fx: &Fixture, name: &str) -> grdr_crypto::SigningKeypair {
    grdr_crypto::read_existing_keypair_with_scope(
        &fx.src.join(name),
        grdr_crypto::KeyFileScope::User,
    )
    .unwrap()
    .unwrap()
}

/// The cluster's servers open the embedded server's keys through the Keys back end, and no
/// key file reached `state_dir`.
fn assert_keys_imported(fx: &Fixture, targets: &Targets, state_dir: &Path) {
    for name in KEY_FILES {
        assert!(!state_dir.join(name).exists(), "{name} was copied to disk");
    }
    let limits = grdr_schema::limits::load_embedded_limits()
        .unwrap()
        .server
        .keys;
    let port = grdr_keys::open_key_port(
        &grdr_keys::KeyBackendConfig::default(),
        &state_dir.join("root.key"),
        &limits,
    )
    .unwrap();
    let records = grdr_keys::KvSecretRecords::new(targets.relational.as_ref(), ctx());
    let secrets = grdr_keys::ServerSecrets::open_or_create(port.as_ref(), &records).unwrap();
    assert_eq!(
        secrets.signing_key().seed_b64(),
        source_key(fx, "signing.key").seed_b64(),
        "the server key travels unchanged, so the operator audit ledger verifies on the cluster"
    );
    assert_eq!(
        secrets.lake_kek().seed_b64(),
        source_key(fx, "lake.kek").seed_b64(),
        "the lake KEK travels unchanged, so existing lake objects still open"
    );
}

fn import_lease_state(t: &Targets) -> LeaseState {
    t.leases
        .inspect_lease(IMPORT_LEASE, Timestamp::now().as_millisecond())
        .unwrap()
        .state
}

fn unfinished(t: &Targets) -> Result<(), CodedError> {
    refuse_unfinished_import(t.leases.as_ref(), Timestamp::now().as_millisecond())
}

#[test]
fn migrate_refuses_missing_or_unsupported_targets_before_touching_anything() {
    let fx = Fixture::new("args");
    let mut opts = fx.opts("ha");
    opts.postgres_dsn = None;
    assert_eq!(
        migrate_embedded(&opts).unwrap_err().code,
        CODE_MIGRATE_INVALID_TARGET
    );
    assert_eq!(
        migrate_embedded(&fx.opts("embedded")).unwrap_err().code,
        CODE_MIGRATE_INVALID_TARGET
    );
    let mut no_operator = fx.opts("ha");
    no_operator.operator_postgres_dsn = None;
    let refused = migrate_embedded(&no_operator).unwrap_err();
    assert_eq!(refused.code, CODE_MIGRATE_INVALID_TARGET);
    assert!(refused.message.contains("--operator-postgres-dsn"));
    let mut shared_role = fx.opts("ha");
    shared_role.operator_postgres_dsn = shared_role.postgres_dsn;
    let unready = migrate_embedded(&shared_role).unwrap_err();
    assert_eq!(unready.code, CODE_MIGRATE_TARGET_UNREADY);
    assert!(
        unready.message.contains("postgres_operator_dsn"),
        "preflight refuses an operator DSN that logs in as the application role: {}",
        unready.message
    );
    let mut no_profile = fx.opts("ha");
    no_profile.to_profile = None;
    assert_eq!(
        migrate_embedded(&no_profile).unwrap_err().code,
        CODE_MIGRATE_INVALID_TARGET
    );
    let mut dist = fx.opts("distributed");
    dist.nats_url = None;
    assert_eq!(
        migrate_embedded(&dist).unwrap_err().code,
        CODE_MIGRATE_INVALID_TARGET
    );
    let inside = fx.src.join("nested-bucket");
    let mut overlap = fx.opts("ha");
    overlap.target_object_store_dir = Some(&inside);
    assert_eq!(
        migrate_embedded(&overlap).unwrap_err().code,
        CODE_MIGRATE_INVALID_TARGET
    );
    assert!(!fx.bucket.exists());
    assert!(!inside.exists());
}

#[test]
fn migrate_fails_preflight_on_unreachable_database_without_writing() {
    let fx = Fixture::new("unreachable");
    for to in ["ha", "distributed"] {
        let err = migrate_embedded(&fx.opts(to)).unwrap_err();
        assert_eq!(err.code, CODE_MIGRATE_TARGET_UNREADY, "{err:?}");
    }
    let mut dry = fx.opts("ha");
    dry.dry_run = true;
    assert_eq!(
        migrate_embedded(&dry).unwrap_err().code,
        CODE_MIGRATE_TARGET_UNREADY
    );
    assert!(!fx.bucket.exists());
    assert!(!fx.state().exists());
}

#[test]
fn migrate_refuses_unknown_entries_and_a_running_server() {
    let fx = Fixture::new("source");
    std::fs::write(fx.src.join("notes.txt"), b"mine").unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &offline()).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID);
    assert!(err.message.contains("notes.txt"), "{err:?}");
    std::fs::remove_file(fx.src.join("notes.txt")).unwrap();

    let running = DirLock::acquire(&fx.src).unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &offline()).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_RUNNING, "{err:?}");
    drop(running);

    assert!(!fx.bucket.exists());
}

#[test]
fn migrate_to_ha_moves_all_state_with_parity_and_refuses_a_second_run() {
    let fx = Fixture::new("ha");
    let targets = offline();
    let report = migrate_with_targets(&fx.opts("ha"), &targets).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    let count = |item: &str| {
        report
            .verification
            .iter()
            .find(|r| r.item == item)
            .map(|r| r.target_count)
    };
    assert_eq!(count("device"), Some(2));
    assert_eq!(count("kv:settings"), Some(1));
    assert_eq!(count("blobs"), Some(1));
    assert_eq!(count("jobs.sqlite3"), Some(2));
    assert_eq!(count("organisation"), Some(1));
    assert_eq!(count("bus.sqlite3").map(|n| n > 1_000), Some(true));
    assert_eq!(report.state_dir, fx.state().display().to_string());

    let state = fx.state();
    for (name, bytes) in STATE_FILES {
        assert_eq!(std::fs::read(state.join(name)).unwrap(), *bytes, "{name}");
    }
    let copied_anchor = grdr_crypto::read_verified_key_bytes(
        &state.join(ANCHOR_FILE.0),
        grdr_crypto::MAX_KEY_FILE_BYTES,
        grdr_crypto::KeyFileScope::User,
    )
    .unwrap()
    .unwrap();
    assert_eq!(copied_anchor.as_slice(), ANCHOR_FILE.1);
    for name in KEY_FILES {
        assert_eq!(count(name), Some(1), "{name} has a parity record");
    }
    assert_keys_imported(&fx, &targets, &state);
    assert!(state.join("lake-catalogue.sqlite3").is_file());
    assert!(!state.join("jobs.sqlite3").exists());
    assert!(state.join("operator-jobs.sqlite3").is_file());
    assert!(!state.join("organisation.sqlite3").exists());
    assert_eq!(
        targets.organisations.initial().unwrap().as_deref(),
        Some(ORG_RECORD)
    );
    let read = TenantCtx::Single(ctx());
    let jobs = SqliteJobJournal::open_read_only(&fx.src.join("jobs.sqlite3"))
        .unwrap()
        .export_jobs()
        .unwrap();
    for export in &jobs {
        assert_eq!(
            targets
                .leases
                .get_job(&read, &export.job.id)
                .unwrap()
                .as_ref(),
            Some(&export.job)
        );
    }
    assert!(jobs.iter().any(|e| !e.steps.is_empty()));
    assert!(fx.bucket.join("respond-ops.json").is_file());
    assert!(!fx.bucket.join(".grdr-migrate.json").exists());
    assert!(!state.join(".grdr-migrate.json").exists());
    assert_eq!(fx.leftovers(), 0);
    let migrated_bus = SqliteLogBus::open(&state.join("bus.sqlite3")).unwrap();
    assert_eq!(
        migrated_bus
            .fetch(&read, "events", 0, None, 2_000)
            .unwrap()
            .len(),
        1_030
    );

    let pg = &targets.relational;
    assert_eq!(pg.list_devices(&read).unwrap().len(), 2);
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
    unfinished(&targets).unwrap();
    let blobs = FilesystemBlobStore::open(&fx.bucket).unwrap();
    let path = TenantPath::parse(&ctx(), "class=decision/day=2026-11-24/seg-1.json").unwrap();
    assert_eq!(
        blobs.get(&read, &path).unwrap().unwrap().bytes,
        b"{\"ok\":true}"
    );

    assert_eq!(
        migrate_with_targets(&fx.opts("ha"), &targets)
            .unwrap_err()
            .code,
        CODE_MIGRATE_BUCKET_NOT_EMPTY
    );
    let other_bucket = fx.base.join("second-bucket");
    let mut again = fx.opts("ha");
    again.target_object_store_dir = Some(&other_bucket);
    again.resume = true;
    assert_eq!(
        migrate_with_targets(&again, &targets).unwrap_err().code,
        CODE_MIGRATE_TARGET_NOT_EMPTY
    );
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

/// Online deployment keys placed on an embedded server move with it and still open, bound
/// to the same deployment, from the cluster's state directory.
#[test]
fn placed_online_keys_open_after_migrating_to_ha() {
    use crate::airgap::server_keys::{KeysBackendArgs, ServerProfileArg};

    let fx = Fixture::new("online-keys");
    let embedded = KeysBackendArgs {
        data_dir: Some(fx.src.clone()),
        ..KeysBackendArgs::default()
    };
    let placed = embedded
        .open()
        .unwrap()
        .place("dep-ceremony", None)
        .unwrap();
    assert_eq!(placed.deployment_id, "dep-0001");
    embedded.open().unwrap().rotate_root().unwrap();

    migrate_with_targets(&fx.opts("ha"), &offline()).unwrap();
    assert!(!fx.state().join("deployment-keys.lock").exists());
    assert!(!fx.state().join("root.key.lock").exists());
    let cluster = KeysBackendArgs {
        profile: ServerProfileArg::Ha,
        object_store_dir: Some(fx.bucket.clone()),
        ..KeysBackendArgs::default()
    };
    assert_eq!(cluster.identity_dir().unwrap(), fx.state());
    let (deployment_id, fleet) = cluster.open_for_signing().unwrap().fleet_signer().unwrap();
    assert_eq!(deployment_id, "dep-0001");
    let placed_fleet = placed
        .keys
        .iter()
        .find(|k| k.role == grdr_update::TufRole::Fleet)
        .unwrap();
    assert_eq!(fleet.key_id(), placed_fleet.key_id);
    let rotated = cluster
        .open_for_rotate(false)
        .unwrap()
        .rotate_root()
        .unwrap();
    assert_eq!(rotated.root_version, Some(3));
    assert!(rotated.deployment_keys_rewrapped);
    assert!(fx.state().join("deployment-keys.lock").is_file());
    assert!(fx.state().join("root.key.lock").is_file());
}

#[test]
fn oversized_key_files_are_refused_during_migration() {
    use grdr_crypto::{KeyFileScope, write_private_key_bytes};

    let fx = Fixture::new("oversized-keys");
    let limits = grdr_schema::limits::load_embedded_limits()
        .unwrap()
        .server
        .keys;
    let too_big_set = vec![
        b'x';
        usize::try_from(limits.max_deployment_key_set_bytes)
            .unwrap()
            .saturating_add(1)
    ];
    write_private_key_bytes(
        &fx.src.join("deployment-keys.json"),
        &too_big_set,
        KeyFileScope::User,
        true,
    )
    .unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &offline()).unwrap_err();
    assert!(
        err.message.contains("exceeds max size") || err.message.contains("deployment-keys.json"),
        "{err:?}"
    );
}

#[test]
fn a_migrated_cluster_writes_past_every_fence_the_embedded_install_issued() {
    let fx = Fixture::new("fences");
    let targets = offline();
    migrate_with_targets(&fx.opts("ha"), &targets).unwrap();
    assert_cluster_writes(&fx, targets.leases.as_ref(), ProfileKind::Ha);
}

#[test]
fn migrate_refuses_a_database_a_cluster_server_is_writing() {
    let fx = Fixture::new("running-cluster");
    let targets = offline();
    targets
        .leases
        .acquire_lease(
            &event_store_lease(ORG),
            "grdr-server/cluster-0/1",
            Timestamp::now().as_millisecond(),
            60_000,
        )
        .unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &targets).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_TARGET_UNREADY, "{err:?}");
    assert!(!fx.bucket.exists());
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

#[test]
fn migrate_writes_state_into_the_configured_data_dir() {
    let fx = Fixture::new("data-dir");
    let data_dir = fx.base.join("cluster-data");
    let mut opts = fx.opts("ha");
    opts.target_data_dir = Some(&data_dir);
    let targets = offline();
    let report = migrate_with_targets(&opts, &targets).unwrap();
    assert_eq!(report.state_dir, data_dir.display().to_string());
    assert_keys_imported(&fx, &targets, &data_dir);
    assert!(!fx.state().exists());
}

#[cfg(unix)]
#[test]
fn migrated_state_is_private_whatever_the_source_mode() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new("modes");
    std::fs::set_permissions(
        fx.src.join("lake-catalogue.sqlite3"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    migrate_with_targets(&fx.opts("ha"), &offline()).unwrap();
    let mode = std::fs::metadata(fx.state().join("lake-catalogue.sqlite3"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "lake-catalogue.sqlite3 is {mode:o}");
}

#[cfg(unix)]
#[test]
fn a_source_key_other_users_can_read_is_refused_before_anything_moves() {
    use std::os::unix::fs::PermissionsExt;
    for name in KEY_FILES {
        let fx = Fixture::new("loose-key");
        std::fs::set_permissions(fx.src.join(name), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let targets = offline();
        let err = migrate_with_targets(&fx.opts("ha"), &targets).unwrap_err();
        assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{name}: {err:?}");
        assert!(err.message.contains(name), "{name}: {err:?}");
        assert!(!fx.bucket.exists() && !fx.state().exists());
        assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
    }
}

#[test]
fn migrate_moves_the_operator_realm_outside_every_tenant() {
    let fx = Fixture::new("operator-realm");
    let rel = SqliteRelationalStore::open(&fx.src.join("relational.sqlite3")).unwrap();
    let operator_rows = [
        ("operator.governance", "state", r#"{"rev":1,"owner":"op"}"#),
        ("operator.audit", "ledger", r#"{"entries":[]}"#),
        ("bff.operator.v1", "sess-1", r#"{"principal":"op"}"#),
        ("gitops.binding", "binding", r#"{"source":"none"}"#),
    ];
    for (ns, key, value) in operator_rows {
        put_source_operator(&fx.src, ns, key, value);
        // Operator state an older release kept in a tenant namespace must not follow it.
        rel.put_kv(&ctx(), ns, "legacy-key", r#"{"stale":true}"#)
            .unwrap();
    }
    assert_eq!(
        copy::discover_organisations(&fx.src.join("relational.sqlite3")).unwrap(),
        vec![OrgId::new(ORG).unwrap()],
        "operator rows add no organisation"
    );

    let targets = offline();
    let report = migrate_with_targets(&fx.opts("ha"), &targets).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    let read = TenantCtx::Single(ctx());
    let pg = &targets.relational;
    for (ns, key, value) in operator_rows {
        let item = format!("operator_kv:{ns}");
        assert!(
            report
                .verification
                .iter()
                .any(|r| r.item == item && r.target_count == 1),
            "{item} verified"
        );
        assert!(
            !report
                .verification
                .iter()
                .any(|r| r.item == format!("kv:{ns}"))
        );
        let stored = targets
            .organisations
            .get_operator_kv(ns, key)
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stored).unwrap(),
            serde_json::from_str::<serde_json::Value>(value).unwrap()
        );
        assert!(
            pg.list_kv(&read, ns).unwrap().is_empty(),
            "{ns} stays out of tenant_kv"
        );
        assert!(
            pg.get_operator_kv(ns, key).unwrap().is_none(),
            "{ns} is written through the directory role only"
        );
    }
    assert_eq!(pg.list_kv(&read, "settings").unwrap().len(), 1);
}

#[test]
fn operator_only_store_discovers_no_organisation() {
    let fx = Fixture::new("operator-only");
    let path = fx.base.join("operator-only.sqlite3");
    let rel = SqliteRelationalStore::open(&path).unwrap();
    rel.put_operator_kv("operator.governance", "state", r#"{"rev":1}"#)
        .unwrap();
    assert!(copy::discover_organisations(&path).unwrap().is_empty());
}

#[test]
fn migrate_refuses_a_database_that_already_holds_rows() {
    let fx = Fixture::new("occupied");
    let targets = offline();
    targets
        .relational
        .upsert_device(&ctx(), &device("dev-live"))
        .unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &targets).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_TARGET_NOT_EMPTY);
    assert!(!fx.bucket.exists());
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

#[test]
fn migrate_refuses_a_cluster_whose_operator_realm_already_started() {
    let fx = Fixture::new("operator-occupied");
    put_source_operator(
        &fx.src,
        "operator.governance",
        "state",
        r#"{"rev":1,"owner":"embedded"}"#,
    );
    let targets = offline();
    let live = r#"{"rev":7,"owner":"cluster"}"#;
    targets
        .organisations
        .put_operator_kv("operator.governance", "state", live)
        .unwrap();
    targets
        .organisations
        .put_operator_kv("operator.audit", "ledger", r#"{"entries":[1]}"#)
        .unwrap();

    for resume in [false, true] {
        let mut opts = fx.opts("ha");
        opts.resume = resume;
        let err = migrate_with_targets(&opts, &targets).unwrap_err();
        assert_eq!(err.code, CODE_MIGRATE_TARGET_NOT_EMPTY, "{err:?}");
        assert!(err.message.contains("operator.audit"), "{err:?}");
    }
    let kept = targets
        .organisations
        .get_operator_kv("operator.governance", "state")
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&kept).unwrap(),
        serde_json::from_str::<serde_json::Value>(live).unwrap()
    );
    assert!(!fx.bucket.exists());
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

#[test]
fn migrate_failure_mid_copy_leaves_directories_clean_and_blocks_the_cluster_until_resumed() {
    let fx = Fixture::new("partial");
    put_source_operator(&fx.src, "operator.governance", "state", r#"{"rev":1}"#);
    let catalogue = fx.src.join("lake-catalogue.sqlite3");
    let good = std::fs::read(&catalogue).unwrap();
    std::fs::write(&catalogue, vec![0x5a; 8_192]).unwrap();
    let targets = offline();

    let err = migrate_with_targets(&fx.opts("ha"), &targets).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_INCOMPLETE, "{err:?}");
    assert!(!fx.bucket.exists());
    assert!(!fx.state().exists());
    assert_eq!(fx.leftovers(), 0);
    assert!(matches!(
        import_lease_state(&targets),
        LeaseState::Held { .. }
    ));
    assert_eq!(
        unfinished(&targets).unwrap_err().code,
        CODE_IMPORT_UNFINISHED
    );

    std::fs::write(&catalogue, good).unwrap();
    assert_eq!(
        migrate_with_targets(&fx.opts("ha"), &targets)
            .unwrap_err()
            .code,
        CODE_MIGRATE_TARGET_NOT_EMPTY
    );
    let mut resume = fx.opts("ha");
    resume.resume = true;
    let report = migrate_with_targets(&resume, &targets).unwrap();
    assert!(report.verification.iter().all(ParityRecord::matches));
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

#[test]
fn migrate_interrupted_after_the_database_is_marked_resumes_only_from_the_same_install() {
    let fx = Fixture::new("resume");
    let targets = offline();
    let plan = plan(&fx.opts("ha")).unwrap();
    let fingerprint = plan.inventory.fingerprint.clone();
    let lease = target::take_import_lease(targets.leases.as_ref(), &fingerprint).unwrap();
    assert!(lease.fresh);
    target::write_marker(
        &targets.relational,
        &ctx(),
        MarkerState::InProgress,
        "elsewhere",
        &fingerprint,
    )
    .unwrap();
    let err = unfinished(&targets).unwrap_err();
    assert_eq!(err.code, CODE_IMPORT_UNFINISHED);

    assert_eq!(
        migrate_with_targets(&fx.opts("ha"), &targets)
            .unwrap_err()
            .code,
        CODE_MIGRATE_TARGET_NOT_EMPTY
    );

    let stranger = Fixture::new("stranger");
    std::fs::write(stranger.src.join("deployment.id"), b"dep-other").unwrap();
    let mut foreign = stranger.opts("ha");
    foreign.resume = true;
    let err = migrate_with_targets(&foreign, &targets).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_TARGET_NOT_EMPTY, "{err:?}");
    assert!(!stranger.bucket.exists());

    let mut resume = fx.opts("ha");
    resume.resume = true;
    let report = migrate_with_targets(&resume, &targets).unwrap();
    assert!(report.verification.iter().all(ParityRecord::matches));
    unfinished(&targets).unwrap();
}

#[test]
fn failure_on_second_source_key_writes_no_server_secret_or_root_key() {
    use grdr_keys::{KvSecretRecords, SecretRecords, ServerSecret};

    let fx = Fixture::new("second-key-missing");
    let targets = offline();
    let plan = plan(&fx.opts("ha")).unwrap();
    let staged =
        StagedPair::create(Some(&fx.bucket), &fx.state(), &plan.inventory.fingerprint).unwrap();
    std::fs::remove_file(fx.src.join("lake.kek")).unwrap();

    let err = keys::import_into(
        &plan,
        &targets,
        &staged,
        Some(ctx().organisation_id().clone()),
    )
    .unwrap_err();
    staged.discard();
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{err:?}");
    let records = KvSecretRecords::new(targets.relational.as_ref(), ctx());
    assert_eq!(records.read(ServerSecret::SigningKey).unwrap(), None);
    assert_eq!(records.read(ServerSecret::LakeKek).unwrap(), None);
    assert!(!fx.state().exists());
}

#[test]
fn conflicting_second_target_secret_writes_no_first_secret() {
    use grdr_keys::{KvSecretRecords, SecretRecords, ServerSecret};

    let fx = Fixture::new("second-key-conflict");
    let targets = offline();
    let limits = grdr_schema::limits::load_embedded_limits()
        .unwrap()
        .server
        .keys;
    let state_dir = fx.state();
    let fingerprint = source::inspect_source(&fx.src).unwrap().fingerprint;
    stage::prepare_stamped_target(&state_dir, &fingerprint).unwrap();
    let port = grdr_keys::open_key_port(
        &grdr_keys::KeyBackendConfig::default(),
        &state_dir.join("root.key"),
        &limits,
    )
    .unwrap();
    let records = KvSecretRecords::new(targets.relational.as_ref(), ctx());
    let other_kek = grdr_crypto::SigningKeypair::generate().unwrap();
    grdr_keys::import_secret(port.as_ref(), &records, ServerSecret::LakeKek, other_kek).unwrap();
    drop(port);

    let mut resume = fx.opts("ha");
    resume.resume = true;
    let plan = plan(&resume).unwrap();
    let staged =
        StagedPair::create(Some(&fx.bucket), &state_dir, &plan.inventory.fingerprint).unwrap();
    let err = keys::import_into(
        &plan,
        &targets,
        &staged,
        Some(ctx().organisation_id().clone()),
    )
    .unwrap_err();
    staged.discard();
    assert_eq!(err.code, CODE_MIGRATE_TARGET_NOT_EMPTY, "{err:?}");
    assert_eq!(records.read(ServerSecret::SigningKey).unwrap(), None);
}

#[test]
fn resume_after_staged_commit_reuses_target_root_key_without_foreign_key_error() {
    let fx = Fixture::new("resume-root-key");
    let targets = offline();
    let first_plan = plan(&fx.opts("ha")).unwrap();
    let fingerprint = first_plan.inventory.fingerprint.clone();
    let lease = target::take_import_lease(targets.leases.as_ref(), &fingerprint).unwrap();
    assert!(lease.fresh);
    target::write_marker(
        &targets.relational,
        &ctx(),
        MarkerState::InProgress,
        &fx.src.display().to_string(),
        &fingerprint,
    )
    .unwrap();
    let staged = StagedPair::create(Some(&fx.bucket), &fx.state(), &fingerprint).unwrap();
    let orgs = vec![ctx()];
    copy_everything(&first_plan, &orgs, Some(&targets), Some(&staged)).unwrap();
    keys::import_into(
        &first_plan,
        &targets,
        &staged,
        Some(ctx().organisation_id().clone()),
    )
    .unwrap();
    staged.commit().unwrap();
    assert!(fx.state().join("root.key").is_file());

    // Simulate a crash after staged.commit() before MarkerState::Complete and lease release.
    let mut resume = fx.opts("ha");
    resume.resume = true;
    let report = migrate_with_targets(&resume, &targets).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    assert_keys_imported(&fx, &targets, &fx.state());
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

#[test]
fn bad_or_unreachable_keys_config_fails_before_mutating_targets() {
    let fx = Fixture::new("bad-keys-config");
    let targets = offline();

    let mut malformed = fx.opts("ha");
    malformed.keys_config = Some(r#"{"backend":"sk-should-not-echo"}"#);
    let err = migrate_with_targets(&malformed, &targets).unwrap_err();
    assert_eq!(err.code, grdr_ports::CODE_KEYS_CONFIG, "{err:?}");
    assert!(!err.message.contains("sk-should-not-echo"), "{err:?}");
    assert!(!fx.bucket.exists());
    assert!(!fx.state().exists());
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));

    let missing_socket = fx.base.join("missing-pkcs11.sock");
    let cfg = serde_json::json!({
        "backend": "pkcs11",
        "socket": missing_socket,
    })
    .to_string();
    let mut unreachable = fx.opts("ha");
    unreachable.keys_config = Some(&cfg);
    let err = migrate_with_targets(&unreachable, &targets).unwrap_err();
    assert!(err.code.starts_with("GRDR-KEYS-"), "{err:?}");
    assert!(!fx.bucket.exists());
    assert!(!fx.state().exists());
    assert!(matches!(import_lease_state(&targets), LeaseState::Vacant));
}

#[test]
fn staged_pair_rolls_back_the_object_store_when_the_state_dir_cannot_move() {
    let fx = Fixture::new("commit");
    let earlier = fx.bucket.join("earlier.json");
    std::fs::create_dir_all(&fx.bucket).unwrap();
    std::fs::write(&earlier, b"kept").unwrap();
    let pair = StagedPair::create(Some(&fx.bucket), &fx.state(), "fp").unwrap();
    std::fs::write(pair.lake_staging().unwrap().join("new.json"), b"new").unwrap();
    std::fs::remove_dir_all(&pair.state.staging).unwrap();
    assert!(pair.commit().is_err());
    assert_eq!(std::fs::read(&earlier).unwrap(), b"kept");
    assert!(!fx.bucket.join("new.json").exists());
    assert!(!fx.state().exists());
    assert_eq!(fx.leftovers(), 0);
}

#[test]
fn staged_target_dirs_are_reused_only_by_the_same_resumed_migration() {
    let fx = Fixture::new("stamps");
    let pair = StagedPair::create(Some(&fx.bucket), &fx.state(), "fp-a").unwrap();
    pair.commit().unwrap();
    for (resume, fp, ok) in [
        (false, "fp-a", false),
        (true, "fp-b", false),
        (true, "fp-a", true),
    ] {
        let got = stage::target_dir_state(&fx.bucket, "object-store directory", resume, fp);
        assert_eq!(got.is_ok(), ok, "resume={resume} fp={fp}");
        if let Err(err) = got {
            assert_eq!(err.code, CODE_MIGRATE_BUCKET_NOT_EMPTY);
        }
    }
}

fn subscribe_and_commit(src: &Path) {
    let src_bus = SqliteLogBus::open(&src.join("bus.sqlite3")).unwrap();
    let sub = src_bus
        .subscribe(
            "store",
            "events",
            0,
            EMBEDDED_HOLDER,
            FencingToken::new(SOURCE_FENCE),
            i64::MAX,
        )
        .unwrap();
    src_bus
        .commit("store", "events", 0, 999, None, sub.fence)
        .unwrap();
}

#[test]
fn migrate_to_distributed_replays_only_the_unconsumed_bus_tail() {
    let fx = Fixture::new("distributed");
    subscribe_and_commit(&fx.src);

    let nats = NatsJetStreamBus::connect(NatsConfig::embedded_default()).unwrap();
    let targets = offline_with(Some(nats));
    let report = migrate_with_targets(&fx.opts("distributed"), &targets).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    let tail = report
        .verification
        .iter()
        .find(|r| r.item == "bus_tail")
        .unwrap();
    // events/0 committed through 999 leaves ORG's last 30 and org-other's 3 (offsets after
    // the floor); the uncommitted decision stream moves whole: 5 plain and 2 delegated.
    assert_eq!(tail.target_count, 30 + 3 + 5 + 2);
    assert!(!fx.state().join("bus.sqlite3").exists());
    assert_keys_imported(&fx, &targets, &fx.state());
    assert_cluster_writes(&fx, targets.leases.as_ref(), ProfileKind::Distributed);

    let bus = targets.bus.as_ref().unwrap();
    let decisions = bus
        .fetch(&TenantCtx::Single(ctx()), "decision", 1, None, 100)
        .unwrap();
    let delegated: Vec<_> = decisions
        .iter()
        .filter(|m| m.delegation_id.as_deref() == Some(DELEGATION))
        .collect();
    assert_eq!(delegated.len(), 2);
    assert!(delegated.iter().all(|m| m.delegation_epoch == Some(3)));
    assert!(decisions.iter().all(|m| m.headers.contains_key("kind")));
}

#[test]
fn bus_replay_resumes_without_duplicating_what_already_landed() {
    let fx = Fixture::new("replay");
    let bus_path = fx.src.join("bus.sqlite3");
    let nats = NatsJetStreamBus::connect(NatsConfig::embedded_default()).unwrap();
    let partitions = bus::source_partitions(&bus_path).unwrap();
    let first = bus::replay_unconsumed_tail(&bus_path, &partitions, Some(&nats), 64).unwrap();
    assert!(first.matches(), "{first:?}");
    assert!(bus::ensure_target_empty(&nats, &partitions).is_err());
    let second = bus::replay_unconsumed_tail(&bus_path, &partitions, Some(&nats), 64).unwrap();
    assert_eq!(first, second);
    let dry = bus::replay_unconsumed_tail(&bus_path, &partitions, None, 64).unwrap();
    assert_eq!(dry.source_digest, first.target_digest);
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN and GRDR_TEST_POSTGRES_OPERATOR_DSN pointing to a disposable, schema-applied PostgreSQL database"]
fn migrate_into_live_postgres_fences_the_cluster_until_it_completes() {
    let dsn = std::env::var("GRDR_TEST_POSTGRES_DSN").unwrap();
    let config = grdr_rel_postgres::PostgresConfig::parse_dsn(&dsn)
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
    let pg = Arc::new(PostgresRelationalStore::connect(config).unwrap());
    pg.check_runtime_schema().unwrap();
    let operator_dsn = std::env::var("GRDR_TEST_POSTGRES_OPERATOR_DSN").unwrap();
    let operator_config = grdr_rel_postgres::PostgresConfig::parse_dsn(&operator_dsn)
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
    let directory =
        grdr_rel_postgres::PostgresOrganisationDirectory::connect(operator_config).unwrap();
    let targets = Targets {
        leases: pg.clone(),
        outbox_rows: pg.clone(),
        relational: pg,
        organisations: Arc::new(directory),
        bus: None,
        outbox: None,
        lake_bucket: None,
    };
    let fx = Fixture::new("live");
    let catalogue = fx.src.join("lake-catalogue.sqlite3");
    let good = std::fs::read(&catalogue).unwrap();
    std::fs::write(&catalogue, vec![0x5a; 8_192]).unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &targets).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_INCOMPLETE, "{err:?}");
    assert_eq!(
        unfinished(&targets).unwrap_err().code,
        CODE_IMPORT_UNFINISHED
    );

    std::fs::write(&catalogue, good).unwrap();
    let mut resume = fx.opts("ha");
    resume.resume = true;
    let report = migrate_with_targets(&resume, &targets).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    unfinished(&targets).unwrap();
    let read = TenantCtx::Single(ctx());
    assert_eq!(targets.relational.list_devices(&read).unwrap().len(), 2);
    assert_cluster_writes(&fx, targets.leases.as_ref(), ProfileKind::Ha);
}

#[test]
fn migrate_needs_the_operator_role_for_the_organisation_directory() {
    let fx = Fixture::new("operator-dsn");
    let mut opts = fx.opts("ha");
    opts.operator_postgres_dsn = None;
    let err = migrate_with_targets(&opts, &offline()).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_INVALID_TARGET, "{err:?}");
    assert!(err.next_step.contains("GRDR_OPERATOR_POSTGRES_DSN"));
    assert!(!fx.bucket.exists());
}

#[test]
fn migrate_refuses_rows_whose_organisation_the_directory_does_not_list() {
    let fx = Fixture::new("orphan-rows");
    std::fs::remove_file(fx.src.join("organisation.sqlite3")).unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &offline()).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{err:?}");
    assert!(err.message.contains(ORG), "{err:?}");
    assert!(!fx.bucket.exists());
}

#[test]
fn migrate_refuses_a_directory_another_installation_started() {
    let fx = Fixture::new("foreign-directory");
    let targets = offline();
    let other = OrgId::new("org-other-install").unwrap();
    targets.organisations.bootstrap(&other, "{}").unwrap();
    let err = migrate_with_targets(&fx.opts("ha"), &targets).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_TARGET_NOT_EMPTY, "{err:?}");
    let read = TenantCtx::Single(ctx());
    assert!(targets.relational.list_devices(&read).unwrap().is_empty());
    assert!(
        targets
            .organisations
            .record(&OrgId::new(ORG).unwrap())
            .unwrap()
            .is_none()
    );
}
