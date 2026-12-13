// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use jiff::civil::Date;

use grdr_keys::{
    KekVersionRecord, KeyMode, KeyRing, LocalRootKeys, LocalRootSource, OnlineKeySet, OrgKeyState,
    PROBE_ORGANISATION, data_key_purpose,
};
use grdr_ports::{
    CODE_TENANT_INVALID_ID, Clock, KeyFailure, KeyPort, OrgId, RootBinding, SingleCtx,
};
use grdr_schema::limits::{RetryPolicy, ServerKeysLimits, load_embedded_limits};

use support::{DOWN, REVOKED, Stalled, Switchable, TestClock, UP, temp_dir};

struct Fixture {
    ring: KeyRing,
    root: Arc<Switchable<LocalRootKeys>>,
    path: std::path::PathBuf,
    clock: Arc<TestClock>,
    limits: ServerKeysLimits,
}

fn retry(max_attempts: u32) -> RetryPolicy {
    RetryPolicy {
        max_attempts,
        initial_backoff_ms: 1,
        max_backoff_ms: 2,
        multiplier: 2.0,
        jitter: 0.0,
    }
}

fn fixture_with(limits: ServerKeysLimits) -> Fixture {
    let path = temp_dir().join("root.key");
    let root = Arc::new(Switchable::new(local(&path)));
    let clock = Arc::new(TestClock::new());
    let ring = KeyRing::new(root.clone(), limits.clone(), retry(2), clock.clone());
    Fixture {
        ring,
        root,
        path,
        clock,
        limits,
    }
}

fn fixture() -> Fixture {
    fixture_with(load_embedded_limits().unwrap().server.keys)
}

fn local(path: &std::path::Path) -> LocalRootKeys {
    LocalRootKeys::open(LocalRootSource::File(path.to_path_buf()), 64).unwrap()
}

fn secs(v: u64) -> i64 {
    i64::try_from(v).unwrap()
}

fn org(id: &str) -> OrgId {
    OrgId::new(id).unwrap()
}

fn ctx(id: &str) -> SingleCtx {
    SingleCtx::new(org(id))
}

/// A fresh ring with an empty cache, as after a restart, over the same root.
fn restarted(f: &Fixture) -> KeyRing {
    KeyRing::new(f.root.clone(), f.limits.clone(), retry(1), f.clock.clone())
}

#[test]
fn data_keys_round_trip_and_stay_bound_to_their_scope() {
    let f = fixture();
    let a = f
        .ring
        .create_kek_version(&ctx("org-a"), 1, KeyMode::OperatorKms)
        .unwrap();
    let b = f
        .ring
        .create_kek_version(&ctx("org-b"), 1, KeyMode::OperatorKms)
        .unwrap();
    let purpose = data_key_purpose("decision", Date::constant(2026, 12, 5)).unwrap();
    let wrapped = f
        .ring
        .wrap_secret(&ctx("org-a"), &a, &purpose, b"dek-bytes")
        .unwrap();

    let opened = restarted(&f)
        .unwrap_secret(&ctx("org-a"), &a, &purpose, &wrapped)
        .unwrap();
    assert_eq!(&*opened, b"dek-bytes");
    let cross = f
        .ring
        .unwrap_secret(&ctx("org-b"), &b, &purpose, &wrapped)
        .unwrap_err();
    assert_eq!(cross.failure, KeyFailure::Integrity);
    let next_day = data_key_purpose("decision", Date::constant(2026, 12, 6)).unwrap();
    let mut moved = wrapped.clone();
    moved.purpose = next_day.clone();
    assert_eq!(
        f.ring
            .unwrap_secret(&ctx("org-a"), &a, &next_day, &moved)
            .unwrap_err()
            .failure,
        KeyFailure::Integrity
    );
}

#[test]
fn a_secret_for_one_purpose_cannot_be_substituted_into_another_slot() {
    let f = fixture();
    let c = ctx("org-a");
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    let integration = f
        .ring
        .wrap_secret(&c, &rec, "integration-secret/psa", b"api-token")
        .unwrap();
    let data_slot = data_key_purpose("decision", Date::constant(2026, 12, 5)).unwrap();
    let err = f
        .ring
        .unwrap_secret(&c, &rec, &data_slot, &integration)
        .unwrap_err();
    assert_eq!(err.failure, KeyFailure::Integrity);
    let mut relabelled = integration.clone();
    relabelled.purpose = data_slot.clone();
    let err = f
        .ring
        .unwrap_secret(&c, &rec, &data_slot, &relabelled)
        .unwrap_err();
    assert_eq!(err.failure, KeyFailure::Integrity);
}

#[test]
fn a_request_for_one_organisation_cannot_use_another_organisations_record() {
    let f = fixture();
    let rec = f
        .ring
        .create_kek_version(&ctx("org-a"), 1, KeyMode::OperatorKms)
        .unwrap();
    let err = f.ring.load_kek(&ctx("org-b"), &rec).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Invalid);
    assert!(
        f.ring
            .wrap_secret(&ctx("org-b"), &rec, "content-key/s1", b"x")
            .is_err()
    );
}

#[test]
fn kek_record_round_trips_and_is_bound_to_its_organisation() {
    let f = fixture();
    let rec = f
        .ring
        .create_kek_version(&ctx("org-a"), 1, KeyMode::OperatorKms)
        .unwrap();
    let json = serde_json::to_string(&rec).unwrap();
    let back: KekVersionRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back, rec);
    restarted(&f).load_kek(&ctx("org-a"), &back).unwrap();
    let mut other_org = rec.clone();
    other_org.organisation_id = org("org-b");
    assert_eq!(
        restarted(&f)
            .load_kek(&ctx("org-b"), &other_org)
            .unwrap_err()
            .failure,
        KeyFailure::Integrity
    );
}

#[test]
fn a_conflicting_create_of_one_version_never_serves_the_losing_key() {
    let f = fixture();
    let c = ctx("org-a");
    let other_replica = restarted(&f);
    let lost = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    let won = other_replica
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    assert_ne!(lost.wrapped, won.wrapped);
    assert_eq!(f.root.unwraps(), 0, "creating a version caches nothing");

    f.ring.load_kek(&c, &lost).unwrap();
    let wrapped = f
        .ring
        .wrap_secret(&c, &won, "content-key/s1", b"session")
        .unwrap();
    let opened = restarted(&f)
        .unwrap_secret(&c, &won, "content-key/s1", &wrapped)
        .unwrap();
    assert_eq!(&*opened, b"session");
}

#[test]
fn unreachable_customer_key_takes_the_organisation_to_key_unavailable_and_back() {
    let f = fixture();
    let c = ctx("org-a");
    let o = org("org-a");
    let err = f
        .ring
        .create_kek_version(&c, 1, KeyMode::CustomerManaged)
        .unwrap_err();
    assert_eq!(
        err.failure,
        KeyFailure::Invalid,
        "no customer key configured"
    );
    f.ring.set_customer_key(o.clone(), f.root.clone()).unwrap();
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::CustomerManaged)
        .unwrap();
    let wrapped = f
        .ring
        .wrap_secret(&c, &rec, "content-key/s1", b"session")
        .unwrap();

    f.root.set(DOWN);
    f.clock.advance_secs(secs(f.limits.customer_hard_ttl_s) - 1);
    f.ring.maintain().unwrap();
    assert!(matches!(
        f.ring.state(&o).unwrap(),
        OrgKeyState::Degraded { .. }
    ));
    let opened = f
        .ring
        .unwrap_secret(&c, &rec, "content-key/s1", &wrapped)
        .unwrap();
    assert_eq!(&*opened, b"session");

    f.clock.advance_secs(1);
    assert_eq!(f.ring.maintain().unwrap().expired, 1);
    assert!(matches!(
        f.ring.state(&o).unwrap(),
        OrgKeyState::KeyUnavailable {
            failure: KeyFailure::Unavailable,
            mode: KeyMode::CustomerManaged,
            ..
        }
    ));
    let err = f
        .ring
        .unwrap_secret(&c, &rec, "content-key/s1", &wrapped)
        .unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);

    f.root.set(UP);
    let opened = f
        .ring
        .unwrap_secret(&c, &rec, "content-key/s1", &wrapped)
        .unwrap();
    assert_eq!(&*opened, b"session");
    assert_eq!(f.ring.state(&o).unwrap(), OrgKeyState::Available);
}

#[test]
fn revoked_customer_key_moves_to_deleting_after_the_window_across_restarts() {
    let f = fixture();
    let c = ctx("org-cmk");
    let o = org("org-cmk");
    f.ring.set_customer_key(o.clone(), f.root.clone()).unwrap();
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::CustomerManaged)
        .unwrap();

    f.root.set(REVOKED);
    assert_eq!(
        f.ring.load_kek(&c, &rec).unwrap_err().failure,
        KeyFailure::Denied
    );
    let OrgKeyState::KeyUnavailable {
        since: persisted, ..
    } = f.ring.state(&o).unwrap()
    else {
        panic!("expected key-unavailable");
    };
    assert!(!f.ring.revocation_expired(&o, persisted).unwrap());

    let days = i64::from(f.limits.revoked_to_deleting_days);
    f.clock.advance_secs(days * 86_400 - 1);
    let after_restart = restarted(&f);
    after_restart
        .set_customer_key(o.clone(), f.root.clone())
        .unwrap();
    assert!(after_restart.load_kek(&c, &rec).is_err());
    assert!(!after_restart.revocation_expired(&o, persisted).unwrap());
    f.clock.advance_secs(1);
    assert!(
        after_restart.revocation_expired(&o, persisted).unwrap(),
        "the deadline counts from the persisted start, not this process's first failure"
    );

    f.root.set(UP);
    after_restart.load_kek(&c, &rec).unwrap();
    assert!(!after_restart.revocation_expired(&o, persisted).unwrap());
}

#[test]
fn operator_side_refusals_never_count_toward_deletion() {
    let f = fixture();
    let c = ctx("org-op");
    let o = org("org-op");
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    f.root.set(REVOKED);
    assert_eq!(
        f.ring.load_kek(&c, &rec).unwrap_err().failure,
        KeyFailure::Denied
    );
    let OrgKeyState::KeyUnavailable { since, mode, .. } = f.ring.state(&o).unwrap() else {
        panic!("expected key-unavailable");
    };
    assert_eq!(mode, KeyMode::OperatorKms);
    f.clock
        .advance_secs(i64::from(f.limits.revoked_to_deleting_days + 1) * 86_400);
    assert!(f.ring.load_kek(&c, &rec).is_err());
    assert!(!f.ring.revocation_expired(&o, since).unwrap());
}

#[test]
fn a_missing_local_root_file_is_not_a_revocation() {
    let f = fixture();
    let c = ctx("org-a");
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    std::fs::remove_file(&f.path).unwrap();
    let mut unknown = rec.clone();
    unknown.wrapped.ciphertext = unknown.wrapped.ciphertext.replacen("v1.", "v9.", 1);
    let err = restarted(&f).load_kek(&c, &unknown).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Invalid);
}

#[test]
fn operator_mode_rides_out_a_kms_outage_until_the_hard_lifetime() {
    let f = fixture();
    let c = ctx("org-op");
    let o = org("org-op");
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    f.ring.load_kek(&c, &rec).unwrap();
    f.root.set(DOWN);
    f.clock.advance_secs(secs(f.limits.operator_hard_ttl_s) - 1);
    f.ring.maintain().unwrap();
    f.ring.load_kek(&c, &rec).unwrap();
    assert!(matches!(
        f.ring.state(&o).unwrap(),
        OrgKeyState::Degraded { .. }
    ));
    f.clock.advance_secs(1);
    f.ring.maintain().unwrap();
    assert!(matches!(
        f.ring.state(&o).unwrap(),
        OrgKeyState::KeyUnavailable {
            mode: KeyMode::OperatorKms,
            ..
        }
    ));
    assert_eq!(
        f.ring.load_kek(&c, &rec).unwrap_err().failure,
        KeyFailure::Unavailable
    );
}

#[test]
fn soft_expiry_is_refreshed_in_the_background_not_on_the_request_path() {
    let f = fixture();
    let c = ctx("org-a");
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    f.ring.load_kek(&c, &rec).unwrap();
    assert_eq!(f.root.unwraps(), 1);
    f.clock.advance_secs(secs(f.limits.operator_soft_ttl_max_s));
    f.ring.load_kek(&c, &rec).unwrap();
    assert_eq!(f.root.unwraps(), 1, "a request never waits on a refresh");
    let report = f.ring.maintain().unwrap();
    assert_eq!(report.refreshed, 1);
    assert_eq!(f.root.unwraps(), 2);
    f.clock.advance_secs(secs(f.limits.operator_hard_ttl_s) - 1);
    f.ring.load_kek(&c, &rec).unwrap();
    assert_eq!(f.root.unwraps(), 2, "the refresh restarted both lifetimes");
}

#[test]
fn idle_keys_are_wiped_at_their_hard_lifetime_and_the_cache_is_bounded() {
    let mut limits = load_embedded_limits().unwrap().server.keys;
    limits.kek_cache_max_entries = 16;
    let f = fixture_with(limits);
    let mut records = Vec::new();
    for i in 0..20 {
        let c = ctx(&format!("org-{i}"));
        let rec = f
            .ring
            .create_kek_version(&c, 1, KeyMode::OperatorKms)
            .unwrap();
        f.ring.load_kek(&c, &rec).unwrap();
        f.clock.advance_secs(1);
        records.push((c, rec));
    }
    assert_eq!(f.ring.maintain().unwrap().evicted_over_capacity, 4);
    let before = f.root.unwraps();
    let (c, rec) = records.last().unwrap();
    f.ring.load_kek(c, rec).unwrap();
    assert_eq!(f.root.unwraps(), before, "recently used keys stay cached");
    let (c, rec) = records.first().unwrap();
    f.ring.load_kek(c, rec).unwrap();
    assert_eq!(
        f.root.unwraps(),
        before + 1,
        "least recently used keys went first"
    );

    f.clock.advance_secs(secs(f.limits.operator_hard_ttl_s));
    f.root.set(DOWN);
    assert_eq!(f.ring.maintain().unwrap().expired, 17);
}

#[test]
fn replacing_a_customer_key_drops_keys_unwrapped_through_the_old_one() {
    let f = fixture();
    let c = ctx("org-cmk");
    let o = org("org-cmk");
    f.ring.set_customer_key(o.clone(), f.root.clone()).unwrap();
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::CustomerManaged)
        .unwrap();
    f.ring.load_kek(&c, &rec).unwrap();
    let revoked = Arc::new(Switchable::new(local(&f.path)));
    revoked.set(REVOKED);
    f.ring.set_customer_key(o, revoked).unwrap();
    assert_eq!(
        f.ring.load_kek(&c, &rec).unwrap_err().failure,
        KeyFailure::Denied
    );
}

#[test]
fn integrity_failures_do_not_mark_the_organisation_unavailable() {
    let f = fixture();
    let c = ctx("org-int");
    let mut rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    rec.version = 2;
    assert_eq!(
        f.ring.load_kek(&c, &rec).unwrap_err().failure,
        KeyFailure::Integrity
    );
    assert_eq!(
        f.ring.state(&org("org-int")).unwrap(),
        OrgKeyState::Available
    );
}

#[test]
fn a_stalled_customer_key_never_delays_another_organisation() {
    let f = fixture();
    let stalled = Arc::new(Stalled::new(local(&f.path)));
    let slow = org("org-slow");
    f.ring
        .set_customer_key(slow.clone(), stalled.clone())
        .unwrap();
    let slow_rec = f
        .ring
        .create_kek_version(&ctx("org-slow"), 1, KeyMode::CustomerManaged)
        .unwrap();
    let fast_rec = f
        .ring
        .create_kek_version(&ctx("org-fast"), 1, KeyMode::OperatorKms)
        .unwrap();
    stalled.close();

    let ring = Arc::new(f.ring);
    let blocked = {
        let ring = Arc::clone(&ring);
        std::thread::spawn(move || ring.load_kek(&ctx("org-slow"), &slow_rec))
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !stalled.entered.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "stalled unwrap never started");
        std::thread::yield_now();
    }

    let started = Instant::now();
    ring.load_kek(&ctx("org-fast"), &fast_rec).unwrap();
    ring.state(&slow).unwrap();
    ring.evict(&slow).unwrap();
    ring.state(&org("org-fast")).unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));

    stalled.release();
    blocked.join().unwrap().unwrap();
}

#[test]
fn maintenance_runs_on_its_own_thread_and_stops_when_dropped() {
    let mut limits = load_embedded_limits().unwrap().server.keys;
    limits.kek_maintenance_interval_s = 1;
    let f = fixture_with(limits);
    let c = ctx("org-a");
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    f.ring.load_kek(&c, &rec).unwrap();
    f.clock.advance_secs(secs(f.limits.operator_soft_ttl_max_s));
    let handle = f.ring.start_maintenance().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while f.root.unwraps() < 2 {
        assert!(Instant::now() < deadline, "background refresh never ran");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(handle);
}

#[test]
fn a_refresh_that_finishes_after_an_eviction_does_not_bring_the_key_back() {
    let f = fixture();
    let port = Arc::new(Switchable::new(Stalled::new(local(&f.path))));
    let ring = Arc::new(KeyRing::new(
        port.clone(),
        f.limits.clone(),
        retry(1),
        f.clock.clone(),
    ));
    let c = ctx("org-a");
    let rec = ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    ring.load_kek(&c, &rec).unwrap();
    f.clock.advance_secs(secs(f.limits.operator_soft_ttl_max_s));
    port.inner.close();
    let pass = {
        let ring = Arc::clone(&ring);
        std::thread::spawn(move || ring.maintain())
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !port.inner.entered.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "refresh never started");
        std::thread::yield_now();
    }
    ring.evict(&org("org-a")).unwrap();
    port.inner.release();
    assert_eq!(pass.join().unwrap().unwrap().refreshed, 0);
    let before = port.unwraps();
    ring.load_kek(&c, &rec).unwrap();
    assert_eq!(
        port.unwraps(),
        before + 1,
        "the evicted key was not cached again"
    );
}

#[test]
fn deployment_and_probe_bindings_cannot_be_named_as_orgs_or_substituted() {
    for reserved in [
        "grdr:probe",
        "grdr:deployment:dep-1",
        "grdr:deployment:org-a",
    ] {
        assert_eq!(
            OrgId::new(reserved).unwrap_err().code,
            CODE_TENANT_INVALID_ID,
            "{reserved}"
        );
    }

    let f = fixture();
    let c = ctx("org-a");
    let rec = f
        .ring
        .create_kek_version(&c, 1, KeyMode::OperatorKms)
        .unwrap();
    let roles = ["targets", "snapshot", "timestamp", "fleet"];
    let set =
        OnlineKeySet::place(f.root.as_ref(), "org-a", &roles, f.clock.now_timestamp()).unwrap();
    let probe = f
        .root
        .root_wrap(
            &RootBinding {
                organisation: PROBE_ORGANISATION,
                kek_version: 1,
            },
            &[9u8; 32],
        )
        .unwrap();

    for swapped_wrap in [set.kek.clone(), probe.clone()] {
        let mut forged = rec.clone();
        forged.wrapped = swapped_wrap;
        assert_eq!(
            restarted(&f).load_kek(&c, &forged).unwrap_err().failure,
            KeyFailure::Integrity
        );
    }

    for foreign_wrap in [rec.wrapped, probe] {
        let mut forged_set = set.clone();
        forged_set.kek = foreign_wrap;
        assert_eq!(
            forged_set
                .open(f.root.as_ref(), &roles)
                .unwrap_err()
                .failure,
            KeyFailure::Integrity
        );
    }
}
