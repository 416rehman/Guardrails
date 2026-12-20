// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use grdr_crypto::verify_bytes;
use grdr_keys::{CustodianKeyRecord, LocalRootKeys, LocalRootSource, OpenBaoTransit};
use grdr_ports::{KeyBackendKind, KeyFailure, KeyPort};

use support::{TransitServer, temp_dir};

const DOMAIN: &str = "grdr.test.custodian";

fn local_port() -> LocalRootKeys {
    LocalRootKeys::open(LocalRootSource::File(temp_dir().join("root.key")), 64).unwrap()
}

fn transit_port() -> OpenBaoTransit<TransitServer> {
    let port =
        OpenBaoTransit::new(TransitServer::new().unwrap(), None, "transit", "grdr-root").unwrap();
    port.verify().unwrap();
    port
}

fn places_opens_and_signs(port: &dyn KeyPort) {
    let (record, placed) = CustodianKeyRecord::place(port, "custodian-1").unwrap();
    assert_eq!(record.backend(), port.backend());
    assert_eq!(record.key_id, placed.key_id());

    let stored = serde_json::to_string(&record).unwrap();
    let reloaded: CustodianKeyRecord = serde_json::from_str(&stored).unwrap();
    let opened = reloaded.open(port).unwrap();
    assert_eq!(opened.key_id(), placed.key_id());
    let sig = opened.sign_bytes(DOMAIN, b"payload");
    verify_bytes(&record.public_key_b64, DOMAIN, b"payload", &sig).unwrap();
}

#[test]
fn local_back_end_holds_a_custodian_key() {
    places_opens_and_signs(&local_port());
}

#[test]
fn openbao_transit_holds_a_custodian_key() {
    places_opens_and_signs(&transit_port());
}

#[test]
fn the_record_holds_no_seed_in_the_clear() {
    let (record, keypair) = CustodianKeyRecord::place(&local_port(), "custodian-1").unwrap();
    let stored = serde_json::to_string(&record).unwrap();
    assert!(!stored.contains(&keypair.seed_b64()));
}

#[test]
fn a_record_moved_to_another_role_does_not_open() {
    let port = local_port();
    let (mut record, _) = CustodianKeyRecord::place(&port, "custodian-1").unwrap();
    record.role = "custodian-2".into();
    let err = record.open(&port).err().unwrap();
    assert_eq!(err.failure, KeyFailure::Integrity);
}

#[test]
fn a_record_swapped_to_another_public_key_does_not_open() {
    let port = local_port();
    let (mut record, _) = CustodianKeyRecord::place(&port, "custodian-1").unwrap();
    let (other, _) = CustodianKeyRecord::place(&port, "custodian-1").unwrap();
    record.key_id = other.key_id;
    record.public_key_b64 = other.public_key_b64;
    assert!(record.open(&port).is_err());
}

#[test]
fn another_back_end_cannot_open_the_record() {
    let (record, _) = CustodianKeyRecord::place(&local_port(), "custodian-1").unwrap();
    let err = record.open(&transit_port()).err().unwrap();
    assert_eq!(err.failure, KeyFailure::Invalid);
    assert_eq!(record.backend(), KeyBackendKind::Local);
}

#[test]
fn another_root_key_of_the_same_back_end_cannot_open_the_record() {
    let (record, _) = CustodianKeyRecord::place(&local_port(), "custodian-1").unwrap();
    assert!(record.open(&local_port()).is_err());
}

#[test]
fn a_role_that_cannot_be_a_token_is_refused() {
    let port = local_port();
    for role in ["", "has space", "quo\"te"] {
        let err = CustodianKeyRecord::place(&port, role).err().unwrap();
        assert_eq!(err.failure, KeyFailure::Invalid, "role `{role}`");
    }
}

#[test]
fn a_record_with_an_unknown_field_is_refused() {
    let (record, _) = CustodianKeyRecord::place(&local_port(), "custodian-1").unwrap();
    let mut value = serde_json::to_value(&record).unwrap();
    value["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<CustodianKeyRecord>(value).is_err());
}
