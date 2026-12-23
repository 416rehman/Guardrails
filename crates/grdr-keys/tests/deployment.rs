// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use grdr_crypto::verify_bytes;
use grdr_keys::{
    KeyMode, KeyRing, LocalRootKeys, LocalRootSource, OnlineKeySet, OpenBaoTransit,
    PROBE_ORGANISATION,
};
use grdr_ports::{CODE_TENANT_INVALID_ID, KeyFailure, KeyPort, OrgId, RootBinding, SingleCtx};
use grdr_schema::limits::{RetryPolicy, load_embedded_limits};
use jiff::Timestamp;

use support::aws::AwsKmsService;
use support::gcp::CloudKmsService;
use support::{TestClock, TransitServer, temp_dir};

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

fn aws_port() -> (AwsKmsService, impl KeyPort) {
    let svc = AwsKmsService::new();
    let port = svc.port();
    port.verify().unwrap();
    (svc, port)
}

fn gcp_port() -> (CloudKmsService, impl KeyPort) {
    let svc = CloudKmsService::new();
    let port = svc.port();
    port.verify().unwrap();
    (svc, port)
}

fn rotates_and_rewraps(port: &dyn KeyPort) {
    let set = OnlineKeySet::place(port, "dep-1", &ROLES, now()).unwrap();
    let before = port.rotate_root().unwrap();
    let rewrapped = set.rewrap(port).unwrap();
    assert_ne!(rewrapped.kek, set.kek);
    assert_eq!(rewrapped.keys, set.keys);
    let signers = rewrapped.open(port, &ROLES).unwrap();
    let fleet_record = set.keys.iter().find(|k| k.role == "fleet").unwrap();
    assert_eq!(
        signers.signer("fleet").unwrap().key_id(),
        fleet_record.key_id
    );
    let verified = rewrapped.rewrap_verified(port, &ROLES).unwrap();
    assert_eq!(verified.keys, set.keys);
    assert!(verified.open(port, &ROLES).is_ok());
    assert!(
        set.open(port, &ROLES).is_ok(),
        "version {before} still opens"
    );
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
fn aws_kms_places_opens_and_rewraps_online_keys() {
    let (svc, port) = aws_port();
    places_opens_and_signs(&port);
    let seen = svc.state.lock().unwrap().contexts.last().cloned().unwrap();
    assert_eq!(
        seen.get("grdr:org").map(String::as_str),
        Some("grdr:deployment:dep-1")
    );
    assert_eq!(seen.get("grdr:kek_version").map(String::as_str), Some("1"));
    rotates_and_rewraps(&port);
}

#[test]
fn gcp_kms_places_opens_and_rewraps_online_keys() {
    let (_svc, port) = gcp_port();
    places_opens_and_signs(&port);
    rotates_and_rewraps(&port);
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
    let targets_key_id = set.keys.first().unwrap().key_id.clone();
    swapped
        .keys
        .iter_mut()
        .find(|k| k.role == "fleet")
        .unwrap()
        .role = "targets".into();
    swapped
        .keys
        .iter_mut()
        .find(|k| k.key_id == targets_key_id)
        .unwrap()
        .role = "fleet".into();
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
    mixed.keys.first_mut().unwrap().sealed_seed = other.keys.first().unwrap().sealed_seed.clone();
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

    let extra_roles = ROLES.get(..3).unwrap();
    assert!(set.open(&port, extra_roles).is_err(), "an extra role");
}

#[test]
fn a_replaced_public_key_is_refused() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let other = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let mut forged = set.clone();
    forged.keys.first_mut().unwrap().public_key_b64 =
        other.keys.first().unwrap().public_key_b64.clone();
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
    let (_aws_svc, aws) = aws_port();
    let (_gcp_svc, gcp) = gcp_port();
    for port in [
        Box::new(local_port()) as Box<dyn KeyPort>,
        Box::new(transit_port()),
        Box::new(aws),
        Box::new(gcp),
    ] {
        rotates_and_rewraps(port.as_ref());
    }
}

#[test]
fn rewrap_verified_refuses_a_tampered_public_key_or_role_set() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let other = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let mut forged = set.clone();
    forged.keys.first_mut().unwrap().public_key_b64 =
        other.keys.first().unwrap().public_key_b64.clone();
    assert_eq!(
        forged.rewrap_verified(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );
    let mut dropped = set;
    dropped.keys.pop();
    assert_eq!(
        dropped.rewrap_verified(&port, &ROLES).unwrap_err().failure,
        KeyFailure::Integrity
    );
}

#[test]
fn deployment_kek_cannot_cross_substitute_org_kek_or_probe_binding() {
    for invalid_org in ["grdr:deployment:dep-1", "grdr:deployment:", "grdr:probe"] {
        assert_eq!(
            OrgId::new(invalid_org).unwrap_err().code,
            CODE_TENANT_INVALID_ID,
            "{invalid_org}"
        );
    }

    let limits = load_embedded_limits().unwrap().server.keys;
    let retry = RetryPolicy {
        max_attempts: 1,
        initial_backoff_ms: 1,
        max_backoff_ms: 1,
        multiplier: 1.0,
        jitter: 0.0,
    };
    let (_aws_svc, aws) = aws_port();
    let (_gcp_svc, gcp) = gcp_port();
    let ports: Vec<Arc<dyn KeyPort>> = vec![
        Arc::new(local_port()),
        Arc::new(transit_port()),
        Arc::new(aws),
        Arc::new(gcp),
    ];

    for port in ports {
        let clock = Arc::new(TestClock::new());
        let ring = KeyRing::new(Arc::clone(&port), limits.clone(), retry.clone(), clock);
        let org = OrgId::new("dep-1").unwrap();
        let ctx = SingleCtx::new(org);
        let org_rec = ring
            .create_kek_version(&ctx, 1, KeyMode::OperatorKms)
            .unwrap();
        let set = OnlineKeySet::place(port.as_ref(), "dep-1", &ROLES, now()).unwrap();
        let probe_v0 = port
            .root_wrap(
                &RootBinding {
                    organisation: PROBE_ORGANISATION,
                    kek_version: 0,
                },
                &[7u8; 32],
            )
            .unwrap();
        let probe_v1 = port
            .root_wrap(
                &RootBinding {
                    organisation: PROBE_ORGANISATION,
                    kek_version: 1,
                },
                &[8u8; 32],
            )
            .unwrap();

        for foreign_kek in [org_rec.wrapped.clone(), probe_v0, probe_v1] {
            let mut substituted = set.clone();
            substituted.kek = foreign_kek;
            assert_eq!(
                substituted.open(port.as_ref(), &ROLES).unwrap_err().failure,
                KeyFailure::Integrity
            );
        }

        let mut forged_org_rec = org_rec.clone();
        forged_org_rec.wrapped = set.kek.clone();
        assert_eq!(
            ring.load_kek(&ctx, &forged_org_rec).unwrap_err().failure,
            KeyFailure::Integrity
        );

        for binding in [
            RootBinding {
                organisation: PROBE_ORGANISATION,
                kek_version: 1,
            },
            RootBinding {
                organisation: "dep-1",
                kek_version: 1,
            },
        ] {
            assert_eq!(
                port.root_unwrap(&binding, &set.kek).unwrap_err().failure,
                KeyFailure::Integrity
            );
        }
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

#[test]
fn one_role_opens_without_the_others() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let fleet = set.open_role(&port, "fleet").unwrap();
    let record = set.keys.iter().find(|k| k.role == "fleet").unwrap();
    assert_eq!(fleet.key_id(), record.key_id);
    assert_eq!(fleet.public_key_b64(), record.public_key_b64);

    let mut lone = set.clone();
    lone.keys.retain(|k| k.role == "fleet");
    assert_eq!(
        lone.open_role(&port, "fleet").unwrap().key_id(),
        record.key_id
    );
}

#[test]
fn a_role_the_set_lacks_or_repeats_does_not_open() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    assert_eq!(
        set.open_role(&port, "rogue").err().unwrap().failure,
        KeyFailure::Integrity
    );

    let mut repeated = set.clone();
    let fleet = repeated
        .keys
        .iter()
        .find(|k| k.role == "fleet")
        .unwrap()
        .clone();
    repeated.keys.push(fleet);
    assert_eq!(
        repeated.open_role(&port, "fleet").err().unwrap().failure,
        KeyFailure::Integrity
    );
}

#[test]
fn a_tampered_or_foreign_role_key_does_not_open_alone() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();

    let other = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let mut mixed = set.clone();
    mixed
        .keys
        .iter_mut()
        .find(|k| k.role == "fleet")
        .unwrap()
        .sealed_seed = other
        .keys
        .iter()
        .find(|k| k.role == "fleet")
        .unwrap()
        .sealed_seed
        .clone();
    assert_eq!(
        mixed.open_role(&port, "fleet").err().unwrap().failure,
        KeyFailure::Integrity
    );

    assert_eq!(
        set.open_role(&local_port(), "fleet").err().unwrap().failure,
        KeyFailure::Invalid
    );
}

#[test]
fn a_placed_file_reads_back_and_a_missing_or_malformed_one_is_told_apart() {
    let port = local_port();
    let set = OnlineKeySet::place(&port, "dep-1", &ROLES, now()).unwrap();
    let path = temp_dir().join("deployment-keys.json");
    assert!(OnlineKeySet::read(&path, 65_536).unwrap().is_none());

    let bytes = serde_json::to_vec(&set).unwrap();
    grdr_crypto::write_private_key_bytes(&path, &bytes, grdr_crypto::KeyFileScope::User, false)
        .unwrap();
    assert_eq!(OnlineKeySet::read(&path, 65_536).unwrap(), Some(set));
    assert!(
        OnlineKeySet::read(&path, 16).is_err(),
        "over the size limit"
    );

    let garbled = temp_dir().join("deployment-keys.json");
    grdr_crypto::write_private_key_bytes(
        &garbled,
        b"{\"deployment_id\":1}",
        grdr_crypto::KeyFileScope::User,
        false,
    )
    .unwrap();
    assert_eq!(
        OnlineKeySet::read(&garbled, 65_536).unwrap_err().failure,
        KeyFailure::Integrity
    );
}
