// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{OutboxDeliveryKey, OutboxImportPort, OutboxSnapshot};
use grdr_ports_testkit::{MemoryOutboxImport, assert_outbox_import_port_contract};
use serde_json::Value;

use super::*;
use crate::server_migrate::report::InternalEgressReport;

/// The embedded outbox schema, read from the server that writes it.
const EMBEDDED_OUTBOX_SQL: &str = include_str!("../../grdr-server/src/outbox_sqlite.sql");
/// Rows as an embedded server stores them; `grdr-server` decodes the same file with its own
/// types, so these are rows a cluster server can read.
const FIXTURE: &str = include_str!("../tests/fixtures/migrate/embedded-outbox.json");

fn fixture(pointer: &str) -> Value {
    let all: Value = serde_json::from_str(FIXTURE).unwrap();
    all.pointer(pointer).unwrap().clone()
}

fn dead_letter() -> String {
    fixture("/dead_letter").to_string()
}

fn splunk_spec(secret_store: &str) -> String {
    let mut spec = fixture("/destinations/splunk");
    *spec.pointer_mut("/sink_kind/secret_ref/store").unwrap() = secret_store.into();
    spec.to_string()
}

fn outbox_file(src: &Path) -> rusqlite::Connection {
    let path = src.join("outbox-jobs.sqlite3");
    drop(SqliteJobJournal::open(&path).unwrap());
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(EMBEDDED_OUTBOX_SQL).unwrap();
    conn
}

fn seed_outbox_rows(src: &Path, org: &str, secret_store: &str, dead_letter: &str) {
    let conn = outbox_file(src);
    let webhook = fixture("/destinations/hook").to_string();
    for (id, spec) in [("splunk", splunk_spec(secret_store)), ("hook", webhook)] {
        conn.execute(
            "INSERT INTO outbox_destination VALUES (?1, ?2, ?3)",
            rusqlite::params![org, id, spec],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO outbox_dlq VALUES (?1, 'item-1', ?2, 1700000000)",
        rusqlite::params![org, dead_letter],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbox_org_egress VALUES (?1, ?2)",
        rusqlite::params![org, fixture("/egress").to_string()],
    )
    .unwrap();
}

fn seed_outbox(src: &Path, secret_store: &str) {
    seed_outbox_rows(src, ORG, secret_store, &dead_letter());
}

fn empty_source_outbox(src: &Path) {
    outbox_file(src)
        .execute_batch(
            "DELETE FROM outbox_destination; DELETE FROM outbox_dlq; DELETE FROM outbox_org_egress;",
        )
        .unwrap();
}

fn write_outbox_key(fx: &Fixture) -> PathBuf {
    let path = fx.base.join("outbox.key");
    use std::io::Write as _;
    crate::fs_safe::create_private_file(&path)
        .unwrap()
        .write_all(&[9; 32])
        .unwrap();
    path
}

fn targets_with(outbox: Arc<MemoryOutboxImport>) -> Targets {
    offline_targets(
        PostgresRelationalStore::open_offline().unwrap(),
        Arc::new(MemoryJobJournal::default()),
        None,
        Some(outbox),
    )
}

/// Runs a migration expected to fail before writing, and checks nothing reached the target.
fn refused(
    fx: &Fixture,
    opts: &MigrateOptions<'_>,
    outbox: &Arc<MemoryOutboxImport>,
) -> CodedError {
    let err = migrate_with_targets(opts, &targets_with(Arc::clone(outbox))).unwrap_err();
    assert!(outbox.export_outbox(&ctx()).unwrap().is_empty(), "{err:?}");
    assert!(!fx.bucket.exists(), "{err:?}");
    assert!(!fx.state().exists(), "{err:?}");
    err
}

#[test]
fn the_memory_outbox_keeps_the_import_port_contract() {
    assert_outbox_import_port_contract(&MemoryOutboxImport::default(), "org-a", "org-b").unwrap();
}

#[test]
fn migrate_moves_destinations_dead_letters_and_egress_and_reports_the_new_signing_key() {
    let fx = Fixture::new("outbox");
    seed_outbox(&fx.src, "env");
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);

    let mut dry = fx.opts("ha");
    dry.outbox_key_file = Some(&key);
    dry.dry_run = true;
    let planned = execute(&plan(&dry).unwrap(), &dry, None).unwrap();
    let planned_signing = planned.delivery_signing.unwrap();
    assert_eq!(planned_signing.destinations, [format!("{ORG}/hook")]);
    assert_eq!(planned_signing.key_id, None);

    let outbox = Arc::new(MemoryOutboxImport::default());
    let report = migrate_with_targets(&opts, &targets_with(Arc::clone(&outbox))).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    let rows = report
        .verification
        .iter()
        .find(|v| v.item == "outbox-jobs.sqlite3")
        .unwrap();
    assert_eq!(rows.target_count, 4);
    assert!(
        !report
            .verification
            .iter()
            .any(|v| v.item == "outbox-secrets")
    );
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("t0k"));
    let signing = report.delivery_signing.unwrap();
    assert_eq!(signing.destinations, [format!("{ORG}/hook")]);
    let OutboxDeliveryKey::Opened(signer) = outbox.delivery_signer().unwrap() else {
        panic!("the memory outbox did not open its own signing key");
    };
    assert_eq!(Some(signer.public_key_b64), signing.public_key_b64);
    assert_eq!(
        report.internal_egress,
        [InternalEgressReport {
            organisation: ORG.to_owned(),
            ranges: vec!["10.20.0.0/16".to_owned()],
        }]
    );

    let moved = outbox.export_outbox(&ctx()).unwrap();
    let ids: Vec<&str> = moved
        .destinations
        .iter()
        .map(|d| d.destination_id.as_str())
        .collect();
    assert_eq!(ids, ["hook", "splunk"]);
    assert_eq!(moved.dead_letters.len(), 1);
    assert_eq!(moved.dead_letters[0].dead_lettered_at_secs, 1_700_000_000);
    assert!(moved.egress_json.is_some());

    let err =
        crate::server_migrate::outbox::ensure_org_empty(Some(outbox.as_ref()), &ctx()).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_TARGET_NOT_EMPTY);
}

#[test]
fn a_keystore_secret_refuses_the_migration_before_any_write() {
    let fx = Fixture::new("outbox-keystore");
    seed_outbox(&fx.src, "keystore");
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let err = refused(&fx, &opts, &Arc::default());
    assert_eq!(err.code, CODE_MIGRATE_OUTBOX_SECRET, "{err:?}");
    assert!(err.message.contains("`splunk`"), "{err:?}");
    assert!(err.message.contains("`hec`"), "{err:?}");
    assert!(err.next_step.contains("openbao"), "{err:?}");
    opts.dry_run = true;
    assert_eq!(plan(&opts).err().unwrap().code, CODE_MIGRATE_OUTBOX_SECRET);
}

#[test]
fn queued_exports_refuse_the_migration_before_any_write() {
    let fx = Fixture::new("outbox-queued");
    seed_outbox(&fx.src, "env");
    let journal = SqliteJobJournal::open(&fx.src.join("outbox-jobs.sqlite3")).unwrap();
    journal
        .enqueue(
            &ctx(),
            &JobEnqueueRequest {
                kind: "outbox.deliver.hook".into(),
                idempotency_key: "queued-1".into(),
                payload_json: "{}".into(),
                not_before_ms: 0,
            },
        )
        .unwrap();
    drop(journal);
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let err = refused(&fx, &opts, &Arc::default());
    assert_eq!(err.code, CODE_MIGRATE_OUTBOX_QUEUED, "{err:?}");
    assert!(err.message.contains(&format!("{ORG}: 1")), "{err:?}");
}

#[test]
fn an_outbox_key_that_does_not_open_the_cluster_signing_key_refuses_before_any_write() {
    let fx = Fixture::new("outbox-wrong-key");
    seed_outbox(&fx.src, "env");
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let outbox = Arc::new(MemoryOutboxImport::with_delivery_key_sealed_by("cluster"));
    let err = refused(&fx, &opts, &outbox);
    assert_eq!(err.code, CODE_MIGRATE_OUTBOX_KEY, "{err:?}");
    assert!(err.next_step.contains("storage.outbox.key_file"), "{err:?}");
}

#[test]
fn an_unreadable_outbox_row_is_named_and_refused_before_any_write() {
    let fx = Fixture::new("outbox-bad-row");
    seed_outbox_rows(
        &fx.src,
        ORG,
        "env",
        r#"{"item_id":"item-1","reason":"no destination"}"#,
    );
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let err = refused(&fx, &opts, &Arc::default());
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{err:?}");
    assert!(err.message.contains("outbox_dlq"), "{err:?}");
    assert!(err.message.contains("item-1"), "{err:?}");
}

#[test]
fn outbox_rows_for_an_organisation_the_server_does_not_hold_are_refused() {
    let fx = Fixture::new("outbox-stray-org");
    seed_outbox_rows(&fx.src, "org-elsewhere", "env", &dead_letter());
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let err = refused(&fx, &opts, &Arc::default());
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{err:?}");
    assert!(err.message.contains("org-elsewhere"), "{err:?}");
}

#[test]
fn an_outbox_with_rows_needs_the_cluster_outbox_key() {
    let fx = Fixture::new("outbox-no-key");
    seed_outbox(&fx.src, "env");
    let err = migrate_with_targets(&fx.opts("ha"), &targets_with(Arc::default())).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_INVALID_TARGET, "{err:?}");
    assert!(err.message.contains("outbox key"), "{err:?}");

    let short = fx.base.join("short.key");
    std::fs::write(&short, [1_u8; 8]).unwrap();
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&short);
    assert!(migrate_with_targets(&opts, &targets_with(Arc::default())).is_err());
    assert!(!fx.bucket.exists());
}

#[test]
fn an_empty_outbox_verifies_without_an_outbox_key() {
    let fx = Fixture::new("outbox-empty");
    drop(outbox_file(&fx.src));
    let targets = offline_targets(
        PostgresRelationalStore::open_offline().unwrap(),
        Arc::new(MemoryJobJournal::default()),
        None,
        None,
    );
    let report = migrate_with_targets(&fx.opts("ha"), &targets).unwrap();
    assert!(report.verification.iter().all(ParityRecord::matches));
    assert!(report.delivery_signing.is_none());
}

/// Stands in for a cluster outbox whose database cannot be written: the signing key is
/// neither opened nor refused.
struct UnwritableOutbox;

impl OutboxImportPort for UnwritableOutbox {
    fn import_outbox(&self, _: &SingleCtx, _: &OutboxSnapshot) -> Result<(), CodedError> {
        Err(unwritable())
    }

    fn export_outbox(&self, _: &SingleCtx) -> Result<OutboxSnapshot, CodedError> {
        Err(unwritable())
    }

    fn count_rows(&self, _: &SingleCtx) -> Result<usize, CodedError> {
        Ok(0)
    }

    fn delivery_signer(&self) -> Result<OutboxDeliveryKey, CodedError> {
        Err(unwritable())
    }
}

fn unwritable() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "permission denied for table grdr_delivery_key",
        "Grant the role INSERT.",
    )
}

#[test]
fn a_database_error_opening_the_signing_key_is_not_reported_as_a_wrong_key() {
    let fx = Fixture::new("outbox-signer-io");
    seed_outbox(&fx.src, "env");
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let targets = offline_targets(
        PostgresRelationalStore::open_offline().unwrap(),
        Arc::new(MemoryJobJournal::default()),
        None,
        Some(Arc::new(UnwritableOutbox)),
    );
    let err = migrate_with_targets(&opts, &targets).unwrap_err();
    assert_eq!(err.code, CODE_STORE_IO, "{err:?}");
    assert!(err.message.contains("grdr_delivery_key"), "{err:?}");
    assert!(!fx.bucket.exists());
}

#[test]
fn an_egress_setting_a_server_cannot_read_is_refused_before_any_write() {
    let fx = Fixture::new("outbox-bad-egress");
    seed_outbox(&fx.src, "env");
    outbox_file(&fx.src)
        .execute(
            "UPDATE outbox_org_egress SET settings_json = '{\"allow\":[\"hec.example\"]}'",
            [],
        )
        .unwrap();
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let err = refused(&fx, &opts, &Arc::default());
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID, "{err:?}");
    assert!(err.message.contains("outbox_org_egress"), "{err:?}");
}

/// An earlier attempt imported the outbox and stopped; the operator then deleted the
/// destinations and replayed the dead letters on the embedded server. The resumed run must
/// leave the cluster outbox as empty as the source, not keep the stale rows.
#[test]
fn a_resumed_run_removes_what_an_earlier_attempt_imported_and_the_source_no_longer_holds() {
    let fx = Fixture::new("outbox-resume-emptied");
    seed_outbox(&fx.src, "env");
    let key = write_outbox_key(&fx);
    let outbox = Arc::new(MemoryOutboxImport::default());
    let targets = targets_with(Arc::clone(&outbox));
    let mut first = fx.opts("ha");
    first.outbox_key_file = Some(&key);
    let earlier = plan(&first).unwrap();
    let fingerprint = &earlier.inventory.fingerprint;
    target::take_import_lease(targets.leases.as_ref(), fingerprint).unwrap();
    target::write_marker(
        &targets.relational,
        &ctx(),
        MarkerState::InProgress,
        &fx.src.display().to_string(),
        fingerprint,
    )
    .unwrap();
    outbox::copy_outbox(&earlier.outbox, Some(outbox.as_ref()), &[ctx()]).unwrap();
    assert_eq!(outbox.count_rows(&ctx()).unwrap(), 4);

    empty_source_outbox(&fx.src);
    let mut resume = fx.opts("ha");
    resume.resume = true;
    let err = plan(&resume).err().unwrap();
    assert_eq!(err.code, CODE_MIGRATE_INVALID_TARGET, "{err:?}");
    assert!(err.message.contains("outbox key"), "{err:?}");

    resume.outbox_key_file = Some(&key);
    let report = migrate_with_targets(&resume, &targets).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    assert!(outbox.export_outbox(&ctx()).unwrap().is_empty());
    assert!(report.delivery_signing.is_none());
    assert!(report.internal_egress.is_empty());
}
