// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use grdr_ports::ProfileKind;
use grdr_ports_testkit::transport_cases::{
    BACKEND_TRANSPORT_CASES, BackendTransportCase, DEPLOYMENT_CA_PEM,
};
use grdr_rel_postgres::CODE_PG_WIRE;
use zeroize::Zeroizing;

use super::{AppState, BackendTrust, SeedMode, StorageBackend, validate_backend_endpoints};

fn backend_for(
    case: &BackendTransportCase,
    dsns: (String, String),
    dir: PathBuf,
) -> StorageBackend {
    let (dsn, operator_dsn) = dsns;
    let postgres_dsn = Zeroizing::new(dsn);
    let operator_postgres_dsn = Zeroizing::new(operator_dsn);
    let object_store_dir = dir.join("blobs");
    let state_dir = dir.join("state");
    match (case.profile, case.nats_url) {
        (ProfileKind::Distributed, Some(nats_url)) => StorageBackend::Distributed {
            postgres_dsn,
            operator_postgres_dsn,
            nats_url: nats_url.to_owned(),
            lake: grdr_server_config::ClusterLake::Dir(object_store_dir),
            state_dir,
        },
        (ProfileKind::Ha, None) => StorageBackend::Ha {
            postgres_dsn,
            operator_postgres_dsn,
            lake: grdr_server_config::ClusterLake::Dir(object_store_dir),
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

    for (idx, case) in BACKEND_TRANSPORT_CASES.iter().enumerate() {
        let dsns = (
            case.postgres_dsn_in(&base).unwrap(),
            case.operator_postgres_dsn_in(&base).unwrap(),
        );
        let dir = base.join(format!("case-{idx}"));
        let trust = BackendTrust {
            ca_pem: Some(DEPLOYMENT_CA_PEM),
            bus_credentials: None,
            object_store_endpoint: case.object_store_endpoint,
            keys_config: None,
        };
        let verdict = validate_backend_endpoints(
            case.profile,
            &backend_for(case, dsns.clone(), dir.clone()),
            trust,
        )
        .err()
        .map(|err| err.code);
        assert_eq!(
            verdict.as_deref(),
            case.refusals.first().copied(),
            "{case:?}"
        );

        let operator_dsn = dsns.1.clone();
        let started = AppState::init_with_boot_trust_and_org(
            case.profile,
            backend_for(case, dsns, dir),
            SeedMode::Empty,
            trust,
            None,
            Some(&operator_dsn),
        )
        .err()
        .map(|err| err.code);
        // Accepted settings get as far as dialing 127.0.0.1:1, which nothing answers.
        let expected = case.refusals.first().copied().unwrap_or(CODE_PG_WIRE);
        assert_eq!(started.as_deref(), Some(expected), "{case:?}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn embedded_start_ignores_backend_transport_rule() {
    let trust = BackendTrust {
        ca_pem: None,
        bus_credentials: None,
        object_store_endpoint: Some("http://s3.example.test"),
        keys_config: None,
    };
    assert!(
        AppState::init_with_boot_trust(
            ProfileKind::Embedded,
            StorageBackend::Memory,
            SeedMode::Empty,
            trust,
        )
        .is_ok()
    );
}
