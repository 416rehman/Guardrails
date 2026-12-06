// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The helper against a real PKCS#11 token (SoftHSM2). CI runs them in the `pkcs11-softhsm`
//! job of `verify.yml`; locally:
//! `GRDR_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so cargo test -p grdr-keys-pkcs11 -- --ignored`.

mod support;

use std::sync::Arc;

use grdr_keys::pkcs11_wire::{HelperReply, HelperRequest, WireBytes, WireFailure};
use grdr_keys::{KeyMode, KeyRing, OrgKeyState};
use grdr_ports::{KeyBackendKind, KeyFailure, KeyPort, OrgId, RootBinding, SingleCtx};
use grdr_ports_testkit::assert_key_port_contract;
use grdr_schema::limits::load_embedded_limits;

use support::{TestClock, Token};

const NEEDS_SOFTHSM: &str = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE";
const BINDING: RootBinding<'static> = RootBinding {
    organisation: "org-hsm",
    kek_version: 1,
};

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn the_port_contract_passes_through_the_helper() {
    let token = Token::init(NEEDS_SOFTHSM);
    let helper = token.start();
    let port = helper.port();
    assert_eq!(port.backend(), KeyBackendKind::Pkcs11);
    assert!(
        port.key_ref()
            .starts_with("pkcs11:token=grdr-test;object=grdr-root;id=%00%00%00%01"),
        "{}",
        port.key_ref()
    );
    assert_key_port_contract(&port).unwrap();
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn a_killed_helper_takes_the_organisation_to_key_unavailable_and_back() {
    let token = Token::init(NEEDS_SOFTHSM);
    let mut helper = token.start();
    let limits = load_embedded_limits().unwrap();
    let clock = Arc::new(TestClock::new());
    let ring = KeyRing::new(
        Arc::new(helper.port()),
        limits.server.keys.clone(),
        limits.retry.kms_unwrap.clone(),
        clock.clone(),
    );
    let org = OrgId::new("org-hsm").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let record = ring
        .create_kek_version(&ctx, 1, KeyMode::OperatorKms)
        .unwrap();
    let wrapped = ring
        .wrap_secret(&ctx, &record, "content-key/s1", b"session")
        .unwrap();

    helper.kill();
    let hard_ttl = i64::try_from(limits.server.keys.operator_hard_ttl_s).unwrap();
    clock.advance_secs(hard_ttl - 1);
    ring.maintain().unwrap();
    assert!(matches!(
        ring.state(&org).unwrap(),
        OrgKeyState::Degraded { .. }
    ));
    clock.advance_secs(1);
    ring.maintain().unwrap();
    assert!(matches!(
        ring.state(&org).unwrap(),
        OrgKeyState::KeyUnavailable {
            failure: KeyFailure::Unavailable,
            mode: KeyMode::OperatorKms,
            ..
        }
    ));
    let err = ring
        .unwrap_secret(&ctx, &record, "content-key/s1", &wrapped)
        .unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);

    let _restarted = token.start();
    let opened = ring
        .unwrap_secret(&ctx, &record, "content-key/s1", &wrapped)
        .unwrap();
    assert_eq!(&*opened, b"session");
    assert_eq!(ring.state(&org).unwrap(), OrgKeyState::Available);
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn the_helper_refuses_requests_for_another_root_key() {
    let token = Token::init(NEEDS_SOFTHSM);
    let helper = token.start();
    let reply = helper.raw(&HelperRequest::Wrap {
        key_ref: "pkcs11:token=other;object=grdr-root".into(),
        aad: WireBytes::copy_of(b"aad"),
        secret: WireBytes::copy_of(b"secret"),
    });
    let HelperReply::Failed(err) = reply else {
        panic!("a foreign key_ref was served");
    };
    assert_eq!(err.failure, WireFailure::Invalid);
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn rotation_survives_a_restart_and_old_versions_still_open() {
    let token = Token::init(NEEDS_SOFTHSM);
    let helper = token.start();
    let port = helper.port();
    let before = port.root_wrap(&BINDING, b"v1 secret").unwrap();
    assert!(before.ciphertext.starts_with("v1."));
    assert_eq!(port.rotate_root().unwrap(), 2);
    drop(helper);

    let restarted = token.start();
    let port = restarted.port();
    let after = port.root_wrap(&BINDING, b"v2 secret").unwrap();
    assert!(after.ciphertext.starts_with("v2."));
    assert_eq!(after.key_ref, before.key_ref);
    assert_eq!(
        port.root_unwrap(&BINDING, &before).unwrap().expose(),
        b"v1 secret"
    );
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn replicas_on_one_token_follow_each_others_rotations() {
    let token = Token::init(NEEDS_SOFTHSM);
    let first = token.start();
    let second = token.start_at(&token.socket().with_extension("2.sock"));
    let (a, b) = (first.port(), second.port());
    assert_eq!(a.key_ref(), b.key_ref());
    assert_eq!(a.rotate_root().unwrap(), 2);
    let wrapped = b.root_wrap(&BINDING, b"after rotation").unwrap();
    assert!(
        wrapped.ciphertext.starts_with("v2."),
        "{}",
        wrapped.ciphertext
    );
    assert_eq!(
        a.root_unwrap(&BINDING, &wrapped).unwrap().expose(),
        b"after rotation"
    );
    assert_eq!(b.rotate_root().unwrap(), 3);
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn the_helper_never_creates_a_root_key_when_it_serves() {
    let token = Token::empty(NEEDS_SOFTHSM);
    let failure = token.start_expecting_failure();
    assert!(failure.contains("grdr-keys-pkcs11 init"), "{failure}");

    let token = Token::init(NEEDS_SOFTHSM);
    let failure = token.init_expecting_failure();
    assert!(failure.contains("already holds"), "{failure}");
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn the_helper_will_not_start_on_a_root_key_that_is_not_aes_256() {
    let token = Token::empty(NEEDS_SOFTHSM);
    token.import_root_key(16);
    let failure = token.start_expecting_failure();
    assert!(failure.contains("AES-256"), "{failure}");
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn the_helper_will_not_start_on_an_imported_root_key() {
    let token = Token::empty(NEEDS_SOFTHSM);
    token.import_root_key(32);
    let failure = token.start_expecting_failure();
    assert!(failure.contains("generated inside the HSM"), "{failure}");
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn the_helper_will_not_start_on_an_unknown_token_or_a_bad_pin() {
    let token = Token::init(NEEDS_SOFTHSM);
    let failure = token.start_with_expecting_failure("absent-token", None);
    assert!(failure.contains("absent-token"), "{failure}");
    let failure = token.start_with_expecting_failure("grdr-test", Some(b"000000"));
    assert!(failure.contains("PinIncorrect"), "{failure}");
}

#[test]
#[ignore = "needs SoftHSM2: set GRDR_TEST_PKCS11_MODULE"]
fn the_helper_will_not_replace_a_file_that_is_not_its_socket() {
    let token = Token::init(NEEDS_SOFTHSM);
    std::fs::write(token.socket(), b"not a socket").unwrap();
    let failure = token.start_expecting_failure();
    assert!(failure.contains("not a socket"), "{failure}");
}
