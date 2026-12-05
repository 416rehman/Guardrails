// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use jiff::civil::Date;

use grdr_keys::{
    KekVersionRecord, KeyMode, KeyRing, LocalRootKeys, LocalRootSource, OrgKeyState,
    data_key_purpose,
};
use grdr_ports::{KeyFailure, OrgId};
use grdr_schema::limits::{RetryPolicy, ServerKeysLimits, load_embedded_limits};

use support::{DOWN, REVOKED, Switchable, TestClock, UP, temp_dir};

struct Fixture {
    ring: KeyRing,
    root: Arc<Switchable<LocalRootKeys>>,
    clock: Arc<TestClock>,
    limits: ServerKeysLimits,
}

fn fixture() -> Fixture {
    let root = Arc::new(Switchable::new(
        LocalRootKeys::open(LocalRootSource::File(temp_dir().join("root.key")), 64).unwrap(),
    ));
    let clock = Arc::new(TestClock::new());
    let limits = load_embedded_limits().unwrap().server.keys;
    let retry = RetryPolicy {
        max_attempts: 2,
        initial_backoff_ms: 1,
        max_backoff_ms: 2,
        multiplier: 2.0,
        jitter: 0.0,
    };
    let ring = KeyRing::new(root.clone(), limits.clone(), retry, clock.clone());
    Fixture {
        ring,
        root,
        clock,
        limits,
    }
}

fn secs(v: u64) -> i64 {
    i64::try_from(v).unwrap()
}

fn org(id: &str) -> OrgId {
    OrgId::new(id).unwrap()
}

/// A fresh ring with an empty cache, as after a restart, over the same root.
fn restarted(f: &Fixture) -> KeyRing {
    KeyRing::new(
        f.root.clone(),
        f.limits.clone(),
        RetryPolicy {
            max_attempts: 1,
            initial_backoff_ms: 1,
            max_backoff_ms: 2,
            multiplier: 2.0,
            jitter: 0.0,
        },
        f.clock.clone(),
    )
}

#[test]
fn data_keys_round_trip_and_stay_bound_to_their_scope() {
    let f = fixture();
    let a = f
        .ring
        .create_kek_version(&org("org-a"), 1, KeyMode::OperatorKms)
        .unwrap();
    let b = f
        .ring
        .create_kek_version(&org("org-b"), 1, KeyMode::OperatorKms)
        .unwrap();
    let purpose = data_key_purpose("decision", Date::constant(2026, 12, 5)).unwrap();
    let wrapped = f.ring.wrap_secret(&a, &purpose, b"dek-bytes").unwrap();

    assert_eq!(
        &*restarted(&f).unwrap_secret(&a, &wrapped).unwrap(),
        b"dek-bytes"
    );
    let cross = f.ring.unwrap_secret(&b, &wrapped).unwrap_err();
    assert_eq!(cross.failure, KeyFailure::Integrity);
    let mut moved = wrapped.clone();
    moved.purpose = data_key_purpose("decision", Date::constant(2026, 12, 6)).unwrap();
    assert_eq!(
        f.ring.unwrap_secret(&a, &moved).unwrap_err().failure,
        KeyFailure::Integrity
    );
}

#[test]
fn kek_record_round_trips_and_is_bound_to_its_organisation() {
    let f = fixture();
    let rec = f
        .ring
        .create_kek_version(&org("org-a"), 1, KeyMode::OperatorKms)
        .unwrap();
    let json = serde_json::to_string(&rec).unwrap();
    let back: KekVersionRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back, rec);
    restarted(&f).kek(&back).unwrap();
    let mut other_org = rec.clone();
    other_org.organisation_id = org("org-b");
    assert_eq!(
        restarted(&f).kek(&other_org).unwrap_err().failure,
        KeyFailure::Integrity
    );
}

#[test]
fn stopped_helper_takes_the_organisation_to_key_unavailable_and_back() {
    let f = fixture();
    let o = org("org-a");
    let rec = f
        .ring
        .create_kek_version(&o, 1, KeyMode::CustomerManaged)
        .unwrap_err();
    assert_eq!(
        rec.failure,
        KeyFailure::Invalid,
        "no customer key configured"
    );
    f.ring.set_customer_key(o.clone(), f.root.clone()).unwrap();
    let rec = f
        .ring
        .create_kek_version(&o, 1, KeyMode::CustomerManaged)
        .unwrap();
    let wrapped = f
        .ring
        .wrap_secret(&rec, "content-key/s1", b"session")
        .unwrap();

    f.root.set(DOWN);
    f.clock.advance_secs(secs(f.limits.customer_hard_ttl_s) - 1);
    assert_eq!(&*f.ring.unwrap_secret(&rec, &wrapped).unwrap(), b"session");

    f.clock.advance_secs(1);
    let err = f.ring.unwrap_secret(&rec, &wrapped).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);
    assert!(matches!(
        f.ring.state(&o).unwrap(),
        OrgKeyState::KeyUnavailable {
            failure: KeyFailure::Unavailable,
            ..
        }
    ));

    f.root.set(UP);
    assert_eq!(&*f.ring.unwrap_secret(&rec, &wrapped).unwrap(), b"session");
    assert_eq!(f.ring.state(&o).unwrap(), OrgKeyState::Available);
}

#[test]
fn revoked_customer_key_moves_to_deleting_after_the_window() {
    let f = fixture();
    let o = org("org-cmk");
    f.ring.set_customer_key(o.clone(), f.root.clone()).unwrap();
    let rec = f
        .ring
        .create_kek_version(&o, 1, KeyMode::CustomerManaged)
        .unwrap();

    f.root.set(REVOKED);
    f.ring.evict(&o).unwrap();
    assert_eq!(f.ring.kek(&rec).unwrap_err().failure, KeyFailure::Denied);
    assert!(!f.ring.revocation_expired(&o).unwrap());

    let days = i64::from(f.limits.revoked_to_deleting_days);
    f.clock.advance_secs(days * 86_400 - 1);
    assert!(f.ring.kek(&rec).is_err());
    assert!(!f.ring.revocation_expired(&o).unwrap());
    f.clock.advance_secs(1);
    assert!(f.ring.revocation_expired(&o).unwrap());

    f.root.set(UP);
    f.ring.kek(&rec).unwrap();
    assert!(!f.ring.revocation_expired(&o).unwrap());
}

#[test]
fn operator_mode_rides_out_a_kms_outage_until_the_hard_lifetime() {
    let f = fixture();
    let o = org("org-op");
    let rec = f
        .ring
        .create_kek_version(&o, 1, KeyMode::OperatorKms)
        .unwrap();
    f.root.set(DOWN);
    f.clock.advance_secs(secs(f.limits.operator_hard_ttl_s) - 1);
    f.ring.kek(&rec).unwrap();
    assert!(matches!(
        f.ring.state(&o).unwrap(),
        OrgKeyState::Degraded { .. }
    ));
    f.clock.advance_secs(1);
    assert_eq!(
        f.ring.kek(&rec).unwrap_err().failure,
        KeyFailure::Unavailable
    );
}

#[test]
fn integrity_failures_do_not_mark_the_organisation_unavailable() {
    let f = fixture();
    let o = org("org-int");
    let mut rec = f
        .ring
        .create_kek_version(&o, 1, KeyMode::OperatorKms)
        .unwrap();
    rec.version = 2;
    assert_eq!(f.ring.kek(&rec).unwrap_err().failure, KeyFailure::Integrity);
    assert_eq!(f.ring.state(&o).unwrap(), OrgKeyState::Available);
}
