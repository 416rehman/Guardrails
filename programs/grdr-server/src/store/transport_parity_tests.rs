// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use grdr_ports::ProfileKind;
use grdr_ports::transport::CODE_BACKEND_TLS;
use grdr_ports_testkit::transport_cases::{
    BACKEND_TRANSPORT_CASES, BackendTransportCase, SSLROOTCERT_PLACEHOLDER, TEST_CA_PEM,
};
use zeroize::Zeroizing;

use super::{AppState, BackendTrust, StorageBackend};

fn backend_for(case: &BackendTransportCase, dsn: String, dir: PathBuf) -> StorageBackend {
    let postgres_dsn = Zeroizing::new(dsn);
    let object_store_dir = dir.join("blobs");
    let state_dir = dir.join("state");
    match (case.profile, case.nats_url) {
        (ProfileKind::Distributed, Some(nats_url)) => StorageBackend::Distributed {
            postgres_dsn,
            nats_url: nats_url.to_owned(),
            object_store_dir,
            state_dir,
        },
        (ProfileKind::Ha, None) => StorageBackend::Ha {
            postgres_dsn,
            object_store_dir,
            state_dir,
        },
        _ => panic!("unsupported transport case {case:?}"),
    }
}

/// Start-up must give the same verdict as `grdr server preflight` (see `grdr` preflight tests).
#[test]
fn startup_judges_shared_backend_transport_cases() {
    let base = std::env::temp_dir().join(format!(
        "grdr-server-transport-parity-{}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_nanosecond()
    ));
    std::fs::create_dir_all(&base).unwrap();
    let ca_path = base.join("pinned-ca.pem");
    std::fs::write(&ca_path, TEST_CA_PEM).unwrap();
    let ca_path = ca_path.to_str().unwrap().to_owned();

    for (idx, case) in BACKEND_TRANSPORT_CASES.iter().enumerate() {
        let dsn = case.postgres_dsn.replace(SSLROOTCERT_PLACEHOLDER, &ca_path);
        let backend = backend_for(case, dsn, base.join(format!("case-{idx}")));
        let code = AppState::init_with_boot_trust(
            case.profile,
            backend,
            false,
            BackendTrust {
                ca_pem: Some(TEST_CA_PEM),
                bus_credentials: None,
                object_store_endpoint: case.object_store_endpoint,
            },
        )
        .err()
        .map(|err| err.code);
        match case.expected_code {
            Some(expected) => assert_eq!(code.as_deref(), Some(expected), "{case:?}"),
            None => assert_ne!(code.as_deref(), Some(CODE_BACKEND_TLS), "{case:?}"),
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn embedded_start_ignores_backend_transport_rule() {
    let trust = BackendTrust {
        ca_pem: None,
        bus_credentials: None,
        object_store_endpoint: Some("http://s3.example.test"),
    };
    assert!(
        AppState::init_with_boot_trust(ProfileKind::Embedded, StorageBackend::Memory, false, trust)
            .is_ok()
    );
}
