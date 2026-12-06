// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use grdr_crypto::verify_bytes;
use grdr_keys::{LocalRootKeys, LocalRootSource, OnlineKeySet, OpenBaoTransit};
use grdr_ports::{KeyFailure, KeyPort};
use jiff::Timestamp;

use support::{TransitServer, temp_dir};

const ROLES: [&str; 4] = ["targets", "snapshot", "timestamp", "fleet"];
const DOMAIN: &str = "grdr.test.deployment";

fn now() -> Timestamp {
    Timestamp::from_second(1_800_000_000).unwrap()
}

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
    let set = OnlineKeySet::place(port, "dep-1", &ROLES, now()).unwrap();
    assert_eq!(set.keys.len(), ROLES.len());
    let ids: std::collections::BTreeSet<_> = set.keys.iter().map(|k| &k.key_id).collect();
    assert_eq!(ids.len(), ROLES.len(), "each role gets its own key");
    let json = serde_json::to_string(&set).unwrap();
    let signers = OnlineKeySet::open(&serde_json::from_str(&json).unwrap(), port, &ROLES).unwrap();
    for record in &set.keys {
        let signer = signers.signer(&record.role).unwrap();
        assert_eq!(signer.key_id(), record.key_id);
        let sig = signer.sign_bytes(DOMAIN, b"payload");
        verify_bytes(&record.public_key_b64, DOMAIN, b"payload", &sig).unwrap();
    }
    assert!(signers.signer("root").is_none());
}

#[test]
fn local_back_end_places_and_opens_online_keys() {
    places_opens_and_signs(&local_port());
}

#[test]
fn openbao_transit_places_and_opens_online_keys() {
    places_opens_and_signs(&transit_port());
}

#[test]
#[ignore = "needs an OpenBao dev server"]
fn openbao_dev_server_places_and_opens_online_keys() {
    let address = std::env::var("GRDR_TEST_OPENBAO_ADDR").unwrap();
    let token_file = std::env::var("GRDR_TEST_OPENBAO_TOKEN_FILE").unwrap();
    let config: grdr_keys::KeyBackendConfig = serde_json::from_value(serde_json::json!({
        "backend": "openbao_transit", "address": address,
        "key_name": "grdr-root", "token_file": token_file,
    }))
    .unwrap();
    let limits = grdr_schema::limits::load_embedded_limits()
        .unwrap()
        .server
        .keys;
    let port = grdr_keys::open_key_port(&config, &temp_dir().join("root.key"), &limits).unwrap();
    places_opens_and_signs(port.as_ref());
}

#[test]
fn the_file_holds_no_seed_in_the_clear() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let signers = set.open(&port, &ROLES).unwrap();
    let json = serde_json::to_string(&set).unwrap();
    for role in ROLES {
        let seed = signers.signer(role).unwrap().seed_b64();
        assert!(!json.contains(&seed), "{role} seed leaked");
    }
    assert!(!format!("{signers:?}").contains(&signers.signer("fleet").unwrap().seed_b64()));
}

#[test]
fn a_key_moved_to_another_role_or_deployment_does_not_open() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();

    let mut swapped = set.clone();
    let fleet = swapped.keys.iter().position(|k| k.role == "fleet").unwrap();
    swapped.keys[fleet].role = "targets".into();
    let targets = swapped
        .keys
        .iter()
        .position(|k| k.key_id == set.keys[0].key_id)
        .unwrap();
    swapped.keys[targets].role = "fleet".into();
    assert_eq!(
        swapped.open(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );

    let mut renamed = set.clone();
    renamed.deployment_id = "dep-2".into();
    assert_eq!(
        renamed.open(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );

    let other = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let mut mixed = set.clone();
    mixed.keys[0].sealed_seed = other.keys[0].sealed_seed.clone();
    assert_eq!(
        mixed.open(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );
}

#[test]
fn a_set_missing_a_role_or_repeating_one_does_not_open() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();

    let mut dropped = set.clone();
    dropped.keys.retain(|k| k.role != "timestamp");
    assert_eq!(
        dropped.open(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );

    let mut repeated = set.clone();
    let fleet = repeated
        .keys
        .iter()
        .find(|k| k.role == "fleet")
        .unwrap()
        .clone();
    repeated.keys.retain(|k| k.role != "timestamp");
    repeated.keys.push(fleet);
    assert_eq!(
        repeated.open(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );

    assert!(set.open(&port, &ROLES[..3]).is_err(), "an extra role");
}

#[test]
fn a_replaced_public_key_is_refused() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let other = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let mut forged = set.clone();
    forged.keys[0].public_key_b64 = other.keys[0].public_key_b64.clone();
    assert_eq!(
        forged.open(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );
}

#[test]
fn another_root_key_cannot_open_the_set() {
    let set = OnlineKeySet::place(&local_port(), "dep-1", &ROLES, now()).unwrap();
    assert_eq!(
        set.open(&local_port(), &ROLES).unwrap_err().failure,
        KeyFailure::Invalid
    );
    assert!(set.open(&transit_port(), &ROLES).is_err());
}

#[test]
fn rotating_the_root_rewraps_and_keeps_the_same_keys() {
    for port in [
        Box::new(local_port()) as Box<dyn KeyPort>,
        Box::new(transit_port()),
    ] {
        let set = OnlineKeySet::place(port.as_ref(), "dep-1", &ROLES, now()).unwrap();
        let before = port.rotate_root().unwrap();
        let rewrapped = set.rewrap(port.as_ref()).unwrap();
        assert_ne!(rewrapped.kek, set.kek);
        assert_eq!(rewrapped.keys, set.keys);
        let signers = rewrapped.open(port.as_ref(), &ROLES).unwrap();
        assert_eq!(
            signers.signer("fleet").unwrap().key_id(),
            set.keys[3].key_id
        );
        assert!(
            set.open(port.as_ref(), &ROLES).is_ok(),
            "version {before} still opens"
        );
    }
}

#[test]
fn bad_role_lists_and_deployment_ids_are_refused() {
    let port = local_port();
    for roles in [&[][..], &["fleet", "fleet"][..], &["fl eet"][..], &[""][..]] {
        let err = OnlineKeySet::place(&port, "dep-1", roles, now()).unwrap_err();
        assert_eq!(err.failure, KeyFailure::Invalid, "{roles:?}");
    }
    let too_long = "d".repeat(257);
    for bad_id in ["", "dep 1", "dep\"x", r"dep\x", "déploiement", &too_long] {
        let err = OnlineKeySet::place(&port, bad_id, &ROLES, now()).unwrap_err();
        assert_eq!(err.failure, KeyFailure::Invalid, "{bad_id:?}");
    }
}

#[test]
fn check_roles_and_open_refuse_duplicate_requested_roles() {
    let port = local_port();
    let two = OnlineKeySet::place(&port, "dep-1", &["fleet", "rogue"], now()).unwrap();
    let err = two.check_roles(&["fleet", "fleet"]).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Invalid);
    let err = two.open(&port, &["fleet", "fleet"]).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Invalid);
}
