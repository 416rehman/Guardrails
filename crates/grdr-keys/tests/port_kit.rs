// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::path::PathBuf;

use grdr_keys::{
    HttpTransit, KeyBackendConfig, LocalRootKeys, LocalRootSource, OpenBaoEndpoint, OpenBaoTransit,
    open_key_port,
};
use grdr_ports::{KeyFailure, KeyPort};
use grdr_ports_testkit::assert_key_port_contract;
use grdr_schema::limits::load_embedded_limits;

use support::{BINDING, TransitServer, temp_dir, write_owner_only};

const MAX_VERSIONS: u32 = 64;

#[test]
fn local_key_file_passes_port_kit() {
    let dir = temp_dir();
    let port =
        LocalRootKeys::open(LocalRootSource::File(dir.join("root.key")), MAX_VERSIONS).unwrap();
    assert_key_port_contract(&port).unwrap();
}

#[test]
fn openbao_transit_passes_port_kit() {
    let port =
        OpenBaoTransit::new(TransitServer::new().unwrap(), None, "transit", "grdr-root").unwrap();
    assert_eq!(port.key_ref(), "openbao:root/transit/grdr-root");
    port.verify().unwrap();
    assert_key_port_contract(&port).unwrap();
}

#[test]
fn openbao_refuses_a_transit_key_that_could_drop_or_leak_the_binding() {
    for (field, value) in [
        ("type", serde_json::json!("rsa-2048")),
        ("exportable", serde_json::json!(true)),
        ("allow_plaintext_backup", serde_json::json!(true)),
        ("deletion_allowed", serde_json::json!(true)),
    ] {
        let server = TransitServer::new().unwrap();
        server
            .key_info
            .lock()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(field.into(), value);
        let port = OpenBaoTransit::new(server, None, "transit", "grdr-root").unwrap();
        let err = port.verify().unwrap_err();
        assert_eq!(err.failure, KeyFailure::Invalid, "{field}");
    }
    let port = OpenBaoTransit::new(
        TransitServer::ignoring_aad().unwrap(),
        None,
        "transit",
        "grdr-root",
    )
    .unwrap();
    assert_eq!(port.verify().unwrap_err().failure, KeyFailure::Invalid);
}

#[test]
fn default_config_creates_the_named_local_root_key() {
    let dir = temp_dir();
    let key_file = dir.join("root.key");
    let limits = load_embedded_limits().unwrap().server.keys;
    let port = open_key_port(&KeyBackendConfig::default(), &key_file, &limits).unwrap();
    assert!(key_file.is_file());
    let wrapped = port.root_wrap(&BINDING, b"secret").unwrap();
    let reopened = open_key_port(&KeyBackendConfig::default(), &key_file, &limits).unwrap();
    assert_eq!(reopened.key_ref(), port.key_ref());
    assert_eq!(
        reopened.root_unwrap(&BINDING, &wrapped).unwrap().expose(),
        b"secret"
    );
}

#[test]
fn local_rotation_survives_restart_and_is_seen_by_running_servers() {
    let dir = temp_dir();
    let path = dir.join("root.key");
    let server = LocalRootKeys::open(LocalRootSource::File(path.clone()), MAX_VERSIONS).unwrap();
    let cli = LocalRootKeys::open(LocalRootSource::File(path.clone()), MAX_VERSIONS).unwrap();
    assert_eq!(cli.rotate_root().unwrap(), 2);
    let wrapped_v2 = cli.root_wrap(&BINDING, b"after rotation").unwrap();
    assert!(wrapped_v2.ciphertext.starts_with("v2."));
    assert_eq!(
        server.root_unwrap(&BINDING, &wrapped_v2).unwrap().expose(),
        b"after rotation"
    );
}

#[test]
fn concurrent_rotations_from_two_handles_never_lose_a_version() {
    let path = temp_dir().join("root.key");
    let cli = LocalRootKeys::open(LocalRootSource::File(path.clone()), MAX_VERSIONS).unwrap();
    let server = LocalRootKeys::open(LocalRootSource::File(path.clone()), MAX_VERSIONS).unwrap();
    assert_eq!(cli.rotate_root().unwrap(), 2);
    let under_v2 = cli.root_wrap(&BINDING, b"wrapped by the cli").unwrap();
    assert_eq!(
        server.rotate_root().unwrap(),
        3,
        "the stale handle re-reads under the lock"
    );
    let under_v3 = server
        .root_wrap(&BINDING, b"wrapped by the server")
        .unwrap();

    let reopened = LocalRootKeys::open(LocalRootSource::File(path), MAX_VERSIONS).unwrap();
    assert_eq!(
        reopened.root_unwrap(&BINDING, &under_v2).unwrap().expose(),
        b"wrapped by the cli"
    );
    assert_eq!(
        reopened.root_unwrap(&BINDING, &under_v3).unwrap().expose(),
        b"wrapped by the server"
    );
}

#[test]
fn rotating_to_the_version_cap_leaves_a_file_that_reopens() {
    let max = 120;
    let path = temp_dir().join("root.key");
    let port = LocalRootKeys::open(LocalRootSource::File(path.clone()), max).unwrap();
    let first = port.root_wrap(&BINDING, b"v1").unwrap();
    for _ in 1..max {
        port.rotate_root().unwrap();
    }
    assert_eq!(port.rotate_root().unwrap_err().failure, KeyFailure::Invalid);
    let reopened = LocalRootKeys::open(LocalRootSource::File(path), max).unwrap();
    assert_eq!(
        reopened.root_unwrap(&BINDING, &first).unwrap().expose(),
        b"v1"
    );
    let last = reopened.root_wrap(&BINDING, b"latest").unwrap();
    assert!(last.ciphertext.starts_with(&format!("v{max}.")));
}

#[test]
fn openbao_token_file_must_be_owner_only_and_may_briefly_vanish() {
    let dir = temp_dir();
    let endpoint = |token_file: PathBuf| OpenBaoEndpoint {
        address: "http://127.0.0.1:9".parse().unwrap(),
        namespace: None,
        token_file,
        ca_cert_file: None,
        client_identity_file: None,
        client_threads: 1,
        connect_timeout_ms: 500,
        request_timeout_ms: 1_000,
        max_response_bytes: 65_536,
    };
    let missing = HttpTransit::new(endpoint(dir.join("absent"))).unwrap();
    let port = OpenBaoTransit::new(missing, None, "transit", "grdr-root").unwrap();
    assert_eq!(
        port.root_wrap(&BINDING, b"s").unwrap_err().failure,
        KeyFailure::Unavailable
    );

    let shared = dir.join("shared-token");
    std::fs::write(&shared, "s.test-token\n").unwrap();
    make_world_readable(&shared);
    let transport = HttpTransit::new(endpoint(shared)).unwrap();
    let port = OpenBaoTransit::new(transport, None, "transit", "grdr-root").unwrap();
    assert_eq!(
        port.root_wrap(&BINDING, b"s").unwrap_err().failure,
        KeyFailure::Invalid
    );
}

#[cfg(unix)]
fn make_world_readable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// A plain `std::fs::write` on Windows inherits the directory's ACL, which grants more than
/// the owner, so the file is already shared.
#[cfg(not(unix))]
fn make_world_readable(_path: &std::path::Path) {}

#[test]
fn local_refuses_a_different_root_key_file() {
    let a = LocalRootKeys::open(
        LocalRootSource::File(temp_dir().join("a.key")),
        MAX_VERSIONS,
    )
    .unwrap();
    let b = LocalRootKeys::open(
        LocalRootSource::File(temp_dir().join("b.key")),
        MAX_VERSIONS,
    )
    .unwrap();
    let wrapped = a.root_wrap(&BINDING, b"secret").unwrap();
    let err = b.root_unwrap(&BINDING, &wrapped).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Invalid);
}

#[test]
fn local_rotation_stops_at_the_version_cap() {
    let port = LocalRootKeys::open(LocalRootSource::File(temp_dir().join("r.key")), 2).unwrap();
    port.rotate_root().unwrap();
    assert_eq!(port.rotate_root().unwrap_err().failure, KeyFailure::Invalid);
}

#[test]
fn systemd_credential_is_read_only() {
    let dir = temp_dir();
    let path = dir.join("root.key");
    let writer = LocalRootKeys::open(LocalRootSource::File(path.clone()), MAX_VERSIONS).unwrap();
    let wrapped = writer.root_wrap(&BINDING, b"secret").unwrap();
    let cred = LocalRootKeys::open(LocalRootSource::Credential(path), MAX_VERSIONS).unwrap();
    assert_eq!(
        cred.root_unwrap(&BINDING, &wrapped).unwrap().expose(),
        b"secret"
    );
    assert_eq!(cred.rotate_root().unwrap_err().failure, KeyFailure::Invalid);
    let missing = LocalRootKeys::open(
        LocalRootSource::Credential(dir.join("absent.key")),
        MAX_VERSIONS,
    );
    assert!(missing.is_err());
}

#[test]
fn local_rejects_a_corrupt_key_file() {
    let dir = temp_dir();
    let path = dir.join("root.key");
    LocalRootKeys::open(LocalRootSource::File(path.clone()), MAX_VERSIONS).unwrap();
    grdr_crypto::write_private_key_bytes(
        &path,
        br#"{"format":"other","versions":[]}"#,
        grdr_crypto::KeyFileScope::User,
        true,
    )
    .unwrap();
    assert!(LocalRootKeys::open(LocalRootSource::File(path), MAX_VERSIONS).is_err());
}

#[test]
fn openbao_requires_https_off_loopback() {
    let limits = load_embedded_limits().unwrap().server.keys;
    let cfg = KeyBackendConfig::OpenbaoTransit {
        address: "http://bao.example:8200".parse().unwrap(),
        namespace: None,
        mount: "transit".into(),
        key_name: "grdr-root".into(),
        token_file: PathBuf::from("token"),
        ca_cert_file: None,
        client_identity_file: None,
    };
    let err = open_key_port(&cfg, &temp_dir().join("root.key"), &limits)
        .err()
        .unwrap();
    assert_eq!(err.failure, KeyFailure::Invalid);
}

#[test]
fn openbao_unreachable_is_unavailable() {
    let dir = temp_dir();
    let token = dir.join("token");
    write_owner_only(&token, b"s.test-token\n");
    let transport = HttpTransit::new(OpenBaoEndpoint {
        address: "http://127.0.0.1:9".parse().unwrap(),
        namespace: None,
        token_file: token,
        ca_cert_file: None,
        client_identity_file: None,
        client_threads: 2,
        connect_timeout_ms: 500,
        request_timeout_ms: 1_000,
        max_response_bytes: 65_536,
    })
    .unwrap();
    let port = OpenBaoTransit::new(transport, None, "transit", "grdr-root").unwrap();
    let err = port.root_wrap(&BINDING, b"secret").unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);
}

/// Runs the port kit against a real OpenBao dev server:
/// `bao server -dev`, `bao secrets enable transit`, `bao write -f transit/keys/grdr-root`,
/// then set `GRDR_TEST_OPENBAO_ADDR` and `GRDR_TEST_OPENBAO_TOKEN_FILE`.
#[test]
#[ignore = "needs an OpenBao dev server"]
fn openbao_dev_server_passes_port_kit() {
    let address = std::env::var("GRDR_TEST_OPENBAO_ADDR").unwrap();
    let token_file = std::env::var("GRDR_TEST_OPENBAO_TOKEN_FILE").unwrap();
    let limits = load_embedded_limits().unwrap().server.keys;
    let cfg = KeyBackendConfig::OpenbaoTransit {
        address: address.parse().unwrap(),
        namespace: None,
        mount: "transit".into(),
        key_name: "grdr-root".into(),
        token_file: token_file.into(),
        ca_cert_file: None,
        client_identity_file: None,
    };
    let port = open_key_port(&cfg, &temp_dir().join("root.key"), &limits).unwrap();
    assert_key_port_contract(port.as_ref()).unwrap();
}
