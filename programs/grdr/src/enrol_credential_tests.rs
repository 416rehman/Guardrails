// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;

use grdr_crypto::SigningKeypair;
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_wire::enrolment_file::ENROLMENT_FILE_VERSION;

use super::*;

pub(crate) const SERVER: &str = "https://fleet.example.test:8443";
const MAX: u64 = 64 * 1024;

pub(crate) fn identity(fleet: &SigningKeypair, origin: &str) -> ServerIdentity {
    ServerIdentity {
        server_origin: origin.into(),
        deployment_id: "dep-fleet-1".into(),
        fleet_key: fleet.public_info_for(&KeyPurpose::fleet_delegable()),
        server_tls_anchors: Some("-----BEGIN CERTIFICATE-----".into()),
        server_spki_pins: Vec::new(),
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
    }
}

pub(crate) fn enrol_file(fleet: &SigningKeypair, server: ServerIdentity, token: &str) -> String {
    toml::to_string(&EnrolmentFile {
        version: ENROLMENT_FILE_VERSION,
        token: token.into(),
        signature: server.sign(fleet).expect("sign"),
        server,
    })
    .expect("toml")
}

fn scratch(name: &str) -> PathBuf {
    let dir = crate::fs_safe::private_test_base_dir().join(format!(
        "grdr-join-{name}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    fs::create_dir_all(&dir).expect("dir");
    dir
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).expect("write");
    path
}

#[test]
fn a_signed_enrolment_file_names_the_server_and_carries_the_key() {
    let dir = scratch("file");
    let fleet = SigningKeypair::generate().expect("key");
    let path = write(
        &dir,
        "enrol.toml",
        &enrol_file(&fleet, identity(&fleet, SERVER), "enrolment-key-1"),
    );
    let material = load_join_material(
        SERVER,
        JoinSources {
            enrol_file: Some(path),
            ..JoinSources::default()
        },
        MAX,
    )
    .expect("material");
    assert_eq!(material.token.as_str(), "enrolment-key-1");
    assert!(material.key_from_file);
    assert_eq!(
        material
            .identity
            .as_ref()
            .map(|i| i.fleet_key.public_key_b64.clone()),
        Some(fleet.public_key_b64())
    );
    assert_eq!(material.origin_trust(), OriginTrust::PinnedRoots);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn the_key_comes_from_exactly_one_place() {
    let dir = scratch("sources");
    let fleet = SigningKeypair::generate().expect("key");
    let with_key = write(
        &dir,
        "with-key.toml",
        &enrol_file(&fleet, identity(&fleet, SERVER), "enrolment-key-1"),
    );
    let without_key = write(
        &dir,
        "no-key.toml",
        &enrol_file(&fleet, identity(&fleet, SERVER), ""),
    );
    let key_file = write(&dir, "key", "  enrolment-key-2\n");
    let env = || Some(Zeroizing::new("enrolment-key-3".to_owned()));
    let load = |sources| load_join_material(SERVER, sources, MAX);

    let from_env = load(JoinSources {
        enrol_file: Some(without_key.clone()),
        key_env: env(),
        ..JoinSources::default()
    })
    .expect("identity from the file, key from the environment");
    assert_eq!(from_env.token.as_str(), "enrolment-key-3");
    assert!(!from_env.key_from_file);
    let from_key_file = load(JoinSources {
        key_file: Some(key_file.clone()),
        ..JoinSources::default()
    })
    .expect("key file");
    assert_eq!(from_key_file.token.as_str(), "enrolment-key-2");
    assert_eq!(from_key_file.origin_trust(), OriginTrust::PublicRoots);

    for sources in [
        JoinSources::default(),
        JoinSources {
            enrol_file: Some(without_key),
            ..JoinSources::default()
        },
        JoinSources {
            enrol_file: Some(with_key.clone()),
            key_env: env(),
            ..JoinSources::default()
        },
        JoinSources {
            key_file: Some(key_file),
            key_env: env(),
            ..JoinSources::default()
        },
    ] {
        assert!(
            matches!(load(sources), Err(EnrolCliError::Invalid(m)) if m.contains("GRDR-ENROL-0002"))
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn an_altered_or_foreign_enrolment_file_is_refused() {
    let dir = scratch("tampered");
    let fleet = SigningKeypair::generate().expect("key");
    let signed = enrol_file(&fleet, identity(&fleet, SERVER), "enrolment-key-1");
    let altered = write(
        &dir,
        "altered.toml",
        &signed.replace("dep-fleet-1", "dep-other"),
    );
    let elsewhere = write(
        &dir,
        "elsewhere.toml",
        &enrol_file(
            &fleet,
            identity(&fleet, "https://other.example.test"),
            "enrolment-key-1",
        ),
    );
    let legacy = write(
        &dir,
        "legacy.toml",
        "version = 1\nserver_origin = \"https://fleet.example.test:8443\"\ntoken = \"enrolment-key-1\"\n",
    );
    for path in [altered, elsewhere, legacy] {
        let result = load_join_material(
            SERVER,
            JoinSources {
                enrol_file: Some(path.clone()),
                ..JoinSources::default()
            },
            MAX,
        );
        assert!(result.is_err(), "{}", path.display());
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_server_fingerprint_pins_the_certificate_key() {
    let hex = "AB".repeat(32);
    assert_eq!(
        parse_server_fingerprint(&format!("sha256:{hex}")).expect("pin"),
        hex.to_ascii_lowercase()
    );
    for bad in ["sha256:abc", "md5:00", "sha256:zz".repeat(8).as_str()] {
        assert!(parse_server_fingerprint(bad).is_err(), "{bad}");
    }
    let material = load_join_material(
        "https://127.0.0.1:8443",
        JoinSources {
            key_env: Some(Zeroizing::new("enrolment-key-1".into())),
            server_fingerprint: Some(format!("sha256:{hex}")),
            ..JoinSources::default()
        },
        MAX,
    )
    .expect("a pinned loopback server");
    assert_eq!(material.spki_pins, vec![hex.to_ascii_lowercase()]);
    assert_eq!(material.origin_trust(), OriginTrust::PinnedRoots);
    assert!(
        load_join_material(
            "https://127.0.0.1:8443",
            JoinSources {
                key_env: Some(Zeroizing::new("enrolment-key-1".into())),
                ..JoinSources::default()
            },
            MAX,
        )
        .is_err(),
        "a loopback server needs a pin or its roots"
    );
}

#[test]
fn key_length_bounds_come_from_limits_toml() {
    let limits = crate::brand::cli_limits().expect("embedded limits");
    let min_chars = usize::try_from(limits.enrolment_key_min_chars).expect("min chars");
    let max_chars = usize::try_from(limits.enrolment_key_max_chars).expect("max chars");
    let too_short = "k".repeat(min_chars.saturating_sub(1));
    let too_long = "k".repeat(max_chars.saturating_add(1));
    for bad in [too_short, too_long] {
        let res = load_join_material(
            SERVER,
            JoinSources {
                key_env: Some(Zeroizing::new(bad)),
                ..JoinSources::default()
            },
            MAX,
        );
        assert!(matches!(res, Err(EnrolCliError::Invalid(m)) if m.contains("GRDR-ENROL-0002")));
    }
    let at_min = "k".repeat(min_chars);
    assert!(
        load_join_material(
            SERVER,
            JoinSources {
                key_env: Some(Zeroizing::new(at_min)),
                ..JoinSources::default()
            },
            MAX,
        )
        .is_ok()
    );
}
