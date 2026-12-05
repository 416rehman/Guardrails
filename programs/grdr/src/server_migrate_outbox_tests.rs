// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_identity::keystore::OsKeystore;
use grdr_identity::secret_store::SecretStore;
use grdr_ports::OutboxImportPort;
use grdr_ports_testkit::{MemoryOutboxImport, assert_outbox_import_port_contract};
use grdr_server_config::outbox_keystore::{KEYSTORE_ENTROPY, KEYSTORE_NAMESPACE, keystore_key};

use super::*;

/// The embedded outbox schema, read from the server that writes it.
const EMBEDDED_OUTBOX_SQL: &str = include_str!("../../grdr-server/src/outbox_sqlite.sql");
const HEC_SECRET: &[u8] = b"hec-token-value";

fn splunk_spec(secret_store: &str) -> String {
    format!(
        r#"{{"destination_id":"splunk","endpoint_url":"https://hec.example/services","host_constraints":[],"paused":false,"sink_kind":{{"kind":"splunk_hec","secret_ref":{{"key":"hec","store":"{secret_store}"}},"index":"main"}}}}"#
    )
}

fn seed_outbox(src: &Path, secret_store: &str) {
    let conn = rusqlite::Connection::open(src.join("outbox-jobs.sqlite3")).unwrap();
    conn.execute_batch(EMBEDDED_OUTBOX_SQL).unwrap();
    let webhook = r#"{"destination_id":"hook","endpoint_url":"https://hook.example/in","host_constraints":[],"paused":true,"sink_kind":{"kind":"webhook_ed25519"}}"#;
    let dead = r#"{"item_id":"item-1","destination_id":"hook","dedup_key":"d","reason":"HTTP 503","dead_lettered_at_secs":1700000000,"stored_job":{}}"#;
    for (id, spec) in [
        ("splunk", splunk_spec(secret_store).as_str()),
        ("hook", webhook),
    ] {
        conn.execute(
            "INSERT INTO outbox_destination VALUES (?1, ?2, ?3)",
            rusqlite::params![ORG, id, spec],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO outbox_dlq VALUES (?1, 'item-1', ?2, 1700000000)",
        rusqlite::params![ORG, dead],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbox_org_egress VALUES (?1, '{\"allow\":[\"hec.example\"]}')",
        rusqlite::params![ORG],
    )
    .unwrap();
}

/// Provisions the embedded host's keystore; `None` where this host has no usable keystore.
fn provision_source_secret(src: &Path) -> Option<()> {
    let store = OsKeystore::open_platform(
        Some(src.join("outbox-secrets")),
        KEYSTORE_ENTROPY.to_vec(),
        KEYSTORE_NAMESPACE,
    )
    .ok()?;
    let org = OrgId::new(ORG).unwrap();
    block(store.store_secret(&keystore_key(&org, "hec"), HEC_SECRET)).ok()
}

fn block<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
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

#[test]
fn the_memory_outbox_keeps_the_import_port_contract() {
    assert_outbox_import_port_contract(&MemoryOutboxImport::default(), "org-a", "org-b").unwrap();
}

#[test]
fn migrate_moves_destinations_dead_letters_egress_and_their_keystore_secrets() {
    let fx = Fixture::new("outbox");
    seed_outbox(&fx.src, "keystore");
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let outbox = Arc::new(MemoryOutboxImport::default());
    if provision_source_secret(&fx.src).is_none() {
        let err = migrate_with_targets(&opts, &targets_with(outbox)).unwrap_err();
        assert_eq!(err.code, CODE_MIGRATE_OUTBOX_SECRET, "{err:?}");
        return;
    }

    let mut dry = fx.opts("ha");
    dry.outbox_key_file = Some(&key);
    dry.dry_run = true;
    let planned_plan = plan(&dry).unwrap();
    let planned = execute(&planned_plan, &dry, None).unwrap();

    let report = migrate_with_targets(&opts, &targets_with(Arc::clone(&outbox))).unwrap();
    assert!(
        report.verification.iter().all(ParityRecord::matches),
        "{report:?}"
    );
    let record = |r: &MigrationReport, item: &str| {
        r.verification
            .iter()
            .find(|v| v.item == item)
            .cloned()
            .unwrap()
    };
    let rows = record(&report, "outbox-jobs.sqlite3");
    assert_eq!(rows.target_count, 4);
    assert_eq!(
        rows.source_digest,
        record(&planned, "outbox-jobs.sqlite3").source_digest
    );
    assert_eq!(record(&report, "outbox-secrets").target_count, 1);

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

    let cluster = OsKeystore::open_platform(
        Some(fx.state().join("outbox-secrets")),
        KEYSTORE_ENTROPY.to_vec(),
        KEYSTORE_NAMESPACE,
    )
    .unwrap();
    let org = OrgId::new(ORG).unwrap();
    let value = block(cluster.load_secret(&keystore_key(&org, "hec")))
        .unwrap()
        .unwrap();
    assert_eq!(value.as_slice(), HEC_SECRET);

    let inventory = crate::server_migrate::source::inspect_source(&fx.src).unwrap();
    let source = crate::server_migrate::outbox::read_source(&inventory).unwrap();
    let err = crate::server_migrate::outbox::ensure_target_empty(&source, Some(outbox.as_ref()))
        .unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_TARGET_NOT_EMPTY);
}

#[test]
fn a_keystore_secret_this_host_cannot_open_refuses_the_migration_before_any_write() {
    let fx = Fixture::new("outbox-lost-secret");
    seed_outbox(&fx.src, "keystore");
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let outbox = Arc::new(MemoryOutboxImport::default());
    let err = migrate_with_targets(&opts, &targets_with(Arc::clone(&outbox))).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_OUTBOX_SECRET, "{err:?}");
    assert!(err.message.contains("splunk"), "{err:?}");
    assert!(err.message.contains("hec"), "{err:?}");
    assert!(!err.message.contains("hec-token"), "{err:?}");
    assert!(outbox.export_outbox(&ctx()).unwrap().is_empty());
    assert!(!fx.bucket.exists());
    assert!(!fx.state().exists());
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
fn env_and_openbao_references_move_without_reading_the_keystore() {
    let fx = Fixture::new("outbox-env");
    seed_outbox(&fx.src, "env");
    let key = write_outbox_key(&fx);
    let mut opts = fx.opts("ha");
    opts.outbox_key_file = Some(&key);
    let outbox = Arc::new(MemoryOutboxImport::default());
    let report = migrate_with_targets(&opts, &targets_with(Arc::clone(&outbox))).unwrap();
    assert!(report.verification.iter().all(ParityRecord::matches));
    assert_eq!(outbox.export_outbox(&ctx()).unwrap().row_count(), 4);
    assert!(!fx.state().join("outbox-secrets").exists());
}
