// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ports::OutboxImportPort;
use grdr_ports_testkit::{MemoryOutboxImport, assert_outbox_import_port_contract};

use super::*;

/// The embedded outbox schema, read from the server that writes it.
const EMBEDDED_OUTBOX_SQL: &str = include_str!("../../grdr-server/src/outbox_sqlite.sql");
const DEAD_LETTER: &str = r#"{"item_id":"item-1","destination_id":"hook","dedup_key":"d","reason":"HTTP 503","dead_lettered_at_secs":1700000000,"stored_job":{}}"#;

fn splunk_spec(secret_store: &str) -> String {
    format!(
        r#"{{"destination_id":"splunk","endpoint_url":"https://hec.example/services?token=t0k","host_constraints":[],"paused":false,"sink_kind":{{"kind":"splunk_hec","secret_ref":{{"key":"hec","store":"{secret_store}"}},"index":"main"}}}}"#
    )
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
    let webhook = r#"{"destination_id":"hook","endpoint_url":"https://hook.example/in","host_constraints":[],"paused":true,"sink_kind":{"kind":"webhook_ed25519"}}"#;
    for (id, spec) in [
        ("splunk", splunk_spec(secret_store).as_str()),
        ("hook", webhook),
    ] {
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
        "INSERT INTO outbox_org_egress VALUES (?1, '{\"allow\":[\"hec.example\"]}')",
        rusqlite::params![org],
    )
    .unwrap();
}

fn seed_outbox(src: &Path, secret_store: &str) {
    seed_outbox_rows(src, ORG, secret_store, DEAD_LETTER);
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
    assert_eq!(
        Some(outbox.delivery_signer().unwrap().public_key_b64),
        signing.public_key_b64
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

    let inventory = crate::server_migrate::source::inspect_source(&fx.src).unwrap();
    let source = crate::server_migrate::outbox::read_source(&inventory).unwrap();
    let err =
        crate::server_migrate::outbox::ensure_org_empty(&source, Some(outbox.as_ref()), &ctx())
            .unwrap_err();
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
    seed_outbox_rows(&fx.src, "org-elsewhere", "env", DEAD_LETTER);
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
