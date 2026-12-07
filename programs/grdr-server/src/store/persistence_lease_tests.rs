// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use grdr_jobs::SqliteJobJournal;
use grdr_ports::JobPort;
use grdr_server_config::dir_lock::CODE_DIR_IN_USE;

use super::*;
use crate::store::EmbeddedStorage;
use crate::store::StoreData;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(format!("grdr-lease-{name}-{}", Uuid::new_v4())))
    }

    fn replica(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// One lease store that several "replicas" share, as PostgreSQL is in a cluster.
    fn shared_jobs(&self) -> Arc<dyn JobPort + Send + Sync> {
        Arc::new(SqliteJobJournal::open(&self.0.join("shared-jobs.sqlite3")).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn quick(holder: &str) -> LeaseConfig {
    LeaseConfig {
        holder: holder.into(),
        ttl: Duration::from_millis(600),
        renew: Duration::from_millis(150),
        start: LeaseStart::AwaitExpiry,
    }
}

fn org() -> grdr_ports::OrgId {
    grdr_ports::OrgId::new("org_lease_test").unwrap()
}

fn holds(storage: &EmbeddedStorage) -> bool {
    storage.claim_store_writer().is_ok()
}

#[test]
fn replica_names_keep_only_label_characters() {
    assert_eq!(sanitise_replica_name("grdr-0.pod\n:/x"), "grdr-0.podx");
    assert_eq!(
        sanitise_replica_name(&"a".repeat(80)).len(),
        REPLICA_NAME_MAX
    );
}

#[test]
fn shared_holders_are_unique_per_process_and_exclusive_ones_are_stable() {
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    let a = LeaseConfig::shared(&limits);
    let b = LeaseConfig::shared(&limits);
    assert_ne!(a.holder, b.holder);
    assert!(a.holder.starts_with("grdr-server/"));
    assert_eq!(
        LeaseConfig::exclusive(&limits).holder,
        LeaseConfig::exclusive(&limits).holder
    );
    assert_eq!(a.ttl, Duration::from_millis(15_000));
    assert_eq!(a.renew, Duration::from_millis(5_000));
}

#[test]
fn a_second_process_on_one_data_dir_is_refused() {
    let dir = Scratch::new("dir-lock");
    let first = EmbeddedStorage::open(&dir.0, &org()).unwrap();
    let err = EmbeddedStorage::open(&dir.0, &org()).err().unwrap();
    assert_eq!(err.code, CODE_DIR_IN_USE);
    drop(first);
    let reopened = EmbeddedStorage::open(&dir.0, &org()).unwrap();
    assert!(holds(&reopened));
}

#[test]
fn a_standby_replica_refuses_every_store_write_and_takes_over_after_release() {
    let scratch = Scratch::new("standby");
    let jobs = scratch.shared_jobs();
    let first =
        EmbeddedStorage::open_on_jobs(&scratch.replica("a"), &org(), jobs.clone(), quick("a"))
            .unwrap();
    let second =
        EmbeddedStorage::open_on_jobs(&scratch.replica("b"), &org(), jobs.clone(), quick("b"))
            .unwrap();
    assert!(holds(&first));
    assert!(!holds(&second));

    let standby = |err: CodedError| assert_eq!(err.code, CODE_STORE_WRITER_STANDBY);
    standby(second.append_and_commit_event("dev-a", b"{}").unwrap_err());
    standby(
        second
            .persist_store_data(&StoreData::default())
            .unwrap_err(),
    );
    standby(
        second
            .kv_put_if_unchanged("server_state", "audit", None, "[]")
            .unwrap_err(),
    );
    standby(second.kv_delete("server_state", "audit").unwrap_err());
    standby(second.delete_finding("f-1").unwrap_err());
    let before = second.kv_get("server_state", "audit").unwrap();
    assert!(before.is_none(), "a standby wrote the store");

    let held = first.claim_store_writer().unwrap();
    first.append_and_commit_event("dev-a", b"{}").unwrap();
    first.persist_store_data(&StoreData::default()).unwrap();

    first.release_store_writer();
    assert!(!holds(&first));
    second.lease.renew().unwrap();
    let taken = second.claim_store_writer().unwrap();
    assert!(taken > held);
    second.append_and_commit_event("dev-a", b"{}").unwrap();
}

#[test]
fn the_holder_keeps_writing_while_its_background_renewal_runs() {
    let scratch = Scratch::new("renewal");
    let jobs = scratch.shared_jobs();
    let first =
        EmbeddedStorage::open_on_jobs(&scratch.replica("a"), &org(), jobs.clone(), quick("a"))
            .unwrap();
    std::thread::sleep(Duration::from_millis(1_500));
    assert!(holds(&first), "renewal must keep the lease past its expiry");
    first.append_and_commit_event("dev-a", b"{}").unwrap();
    let second =
        EmbeddedStorage::open_on_jobs(&scratch.replica("b"), &org(), jobs.clone(), quick("b"))
            .unwrap();
    assert!(!holds(&second), "a renewed lease must not lapse to another");
}

#[test]
fn a_restart_after_a_clean_stop_writes_at_once() {
    let scratch = Scratch::new("restart");
    let jobs = scratch.shared_jobs();
    let mut slow = quick("first-process");
    slow.ttl = Duration::from_secs(600);
    slow.renew = Duration::from_secs(60);
    let first =
        EmbeddedStorage::open_on_jobs(&scratch.replica("a"), &org(), jobs.clone(), slow).unwrap();
    let fence = first.claim_store_writer().unwrap();
    drop(first);

    let mut next = quick("second-process");
    next.ttl = Duration::from_secs(600);
    next.renew = Duration::from_secs(60);
    let started = std::time::Instant::now();
    let second = EmbeddedStorage::open_on_jobs(&scratch.replica("a"), &org(), jobs, next).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(second.claim_store_writer().unwrap() > fence);
}

#[test]
fn an_embedded_restart_after_a_crash_writes_at_once() {
    let dir = Scratch::new("crash");
    std::fs::create_dir_all(&dir.0).unwrap();
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    // A crashed embedded server leaves its lease row held for a whole expiry, but the
    // operating system has already dropped its directory lock.
    let journal =
        SqliteJobJournal::open(&dir.0.join(grdr_server_config::state_layout::JOBS_FILE)).unwrap();
    let LeaseAcquireOutcome::Acquired(record) = journal
        .acquire_lease(
            &grdr_server_config::state_layout::event_store_lease(org().as_str()),
            &LeaseConfig::exclusive(&limits).holder,
            Timestamp::now().as_millisecond(),
            3_600_000,
        )
        .unwrap()
    else {
        panic!("a fresh journal must grant the lease");
    };
    let LeaseState::Held { fence, .. } = record.state else {
        panic!("an acquired lease is held");
    };
    drop(journal);

    let started = std::time::Instant::now();
    let next = EmbeddedStorage::open(&dir.0, &org()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(next.claim_store_writer().unwrap() > fence);
}

#[test]
fn a_lease_left_by_a_crashed_replica_lapses_after_one_expiry() {
    let scratch = Scratch::new("lapse");
    let jobs = scratch.shared_jobs();
    let crashed =
        EmbeddedStorage::open_on_jobs(&scratch.replica("a"), &org(), jobs.clone(), quick("a"))
            .unwrap();
    let fence = crashed.claim_store_writer().unwrap();
    // Stop renewing without releasing, as a killed process would.
    crashed.lease.stop_renewing_without_release_for_test();

    let next =
        EmbeddedStorage::open_on_jobs(&scratch.replica("b"), &org(), jobs.clone(), quick("b"))
            .unwrap();
    assert!(next.claim_store_writer().unwrap() > fence);
    assert!(next.lease.config().ttl < Duration::from_secs(1));
}

/// Two cluster replicas on one PostgreSQL database: one writes, the other stands by and
/// takes over with a strictly higher fence once the first stops.
#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable, schema-applied PostgreSQL database"]
fn postgres_replicas_share_one_writer_and_fail_over_with_a_higher_fence() {
    let dsn = std::env::var("GRDR_TEST_POSTGRES_DSN").unwrap();
    let pg = Arc::new(
        grdr_rel_postgres::PostgresRelationalStore::connect(
            grdr_rel_postgres::PostgresConfig::parse_dsn(&dsn)
                .unwrap()
                .with_transport_policy(
                    grdr_ports::transport::BackendTransportPolicy::AdapterDefault,
                ),
        )
        .unwrap(),
    );
    pg.check_runtime_schema().unwrap();
    let jobs: Arc<dyn JobPort + Send + Sync> = pg;
    let scratch = Scratch::new("postgres");
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    let first = EmbeddedStorage::open_on_jobs(
        &scratch.replica("a"),
        &org(),
        jobs.clone(),
        LeaseConfig::shared(&limits),
    )
    .unwrap();
    let mut quick_standby = LeaseConfig::shared(&limits);
    quick_standby.ttl = Duration::from_millis(600);
    quick_standby.renew = Duration::from_millis(150);
    let second =
        EmbeddedStorage::open_on_jobs(&scratch.replica("b"), &org(), jobs.clone(), quick_standby)
            .unwrap();
    assert!(holds(&first));
    assert!(!holds(&second));
    let held = first.claim_store_writer().unwrap();
    first.append_and_commit_event("dev-a", b"{}").unwrap();
    assert_eq!(
        second
            .append_and_commit_event("dev-a", b"{}")
            .unwrap_err()
            .code,
        CODE_STORE_WRITER_STANDBY
    );
    assert_eq!(
        second
            .persist_store_data(&StoreData::default())
            .unwrap_err()
            .code,
        CODE_STORE_WRITER_STANDBY
    );

    first.release_store_writer();
    second.lease.renew().unwrap();
    assert!(second.claim_store_writer().unwrap() > held);
    second.append_and_commit_event("dev-a", b"{}").unwrap();
}

#[test]
fn release_and_immediate_takeover_never_races_background_renewal() {
    fn fast_churn(holder: &str) -> LeaseConfig {
        LeaseConfig {
            holder: holder.into(),
            ttl: Duration::from_millis(500),
            renew: Duration::from_millis(10),
            start: LeaseStart::AwaitExpiry,
        }
    }

    let scratch = Scratch::new("churn");
    let jobs = scratch.shared_jobs();
    for round in 0..8 {
        let holder_a = format!("a-{round}");
        let holder_b = format!("b-{round}");
        let first = Arc::new(
            EmbeddedStorage::open_on_jobs(
                &scratch.replica(&holder_a),
                &org(),
                jobs.clone(),
                fast_churn(&holder_a),
            )
            .unwrap(),
        );
        let second = Arc::new(
            EmbeddedStorage::open_on_jobs(
                &scratch.replica(&holder_b),
                &org(),
                jobs.clone(),
                fast_churn(&holder_b),
            )
            .unwrap(),
        );
        let held = first.claim_store_writer().unwrap();
        assert!(!holds(&second));

        // Let both background threads run several renewals before handoff.
        std::thread::sleep(Duration::from_millis(35));

        let releaser = {
            let first = Arc::clone(&first);
            std::thread::spawn(move || first.release_store_writer())
        };
        releaser.join().unwrap();

        let renewer = {
            let second = Arc::clone(&second);
            std::thread::spawn(move || {
                for _ in 0..4 {
                    second.lease.renew().unwrap();
                }
            })
        };
        second.lease.renew().unwrap();
        renewer.join().unwrap();

        let taken = second.claim_store_writer().unwrap();
        assert!(taken > held, "round {round} did not advance fencing token");
        second.append_and_commit_event("dev-a", b"{}").unwrap();
        second.release_store_writer();
    }
}
