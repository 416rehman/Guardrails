// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The cluster profiles reach the Operator Plane's records through the `grdr_operator` login:
//! start-up refuses a server configured without it, or with one that is not that login.

use grdr_ports::ProfileKind;
use grdr_rel_postgres::CODE_PG_CONFIG;
use zeroize::Zeroizing;

use super::profile::CODE_STORE_PROFILE_MISMATCH;
use super::{BackendTrust, StorageBackend, validate_backend_endpoints};

const APPLICATION: &str = "postgres://grdr_runtime@db.internal:5432/grdr?sslmode=verify-full";
const OPERATOR: &str = "postgres://grdr_operator@db.internal:5432/grdr?sslmode=verify-full";

fn dsn(raw: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(raw.to_owned()))
}

fn cluster(
    profile: ProfileKind,
    operator: Option<&str>,
) -> Result<StorageBackend, grdr_model::CodedError> {
    let state = std::env::temp_dir().join("grdr-operator-login-state");
    let objects = std::env::temp_dir().join("grdr-operator-login-objects");
    let nats = (profile == ProfileKind::Distributed).then(|| "tls://nats.internal:4222".to_owned());
    StorageBackend::from_profile_flags(
        profile,
        false,
        Some(state),
        dsn(APPLICATION),
        operator.and_then(dsn),
        nats,
        Some(objects),
    )
}

#[test]
fn a_cluster_profile_without_the_operator_login_is_refused() {
    for profile in [ProfileKind::Ha, ProfileKind::Distributed] {
        let err = cluster(profile, None).unwrap_err();
        assert_eq!(err.code, CODE_STORE_PROFILE_MISMATCH, "{profile:?}");
        assert!(err.message.contains("operator PostgreSQL DSN"), "{err:?}");
        assert!(cluster(profile, Some(OPERATOR)).is_ok(), "{profile:?}");
    }
}

#[test]
fn the_embedded_profile_has_no_operator_login_to_take() {
    let err = StorageBackend::from_profile_flags(
        ProfileKind::Embedded,
        true,
        None,
        None,
        dsn(OPERATOR),
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, CODE_STORE_PROFILE_MISMATCH);
}

#[test]
fn the_operator_login_must_be_the_operator_role_on_the_application_database() {
    let trust = BackendTrust::default();
    for profile in [ProfileKind::Ha, ProfileKind::Distributed] {
        let wrong = [
            "postgres://grdr_runtime@db.internal:5432/grdr?sslmode=verify-full",
            "postgres://someone@db.internal:5432/grdr?sslmode=verify-full",
            "postgres://grdr_operator@db.internal:5432/other?sslmode=verify-full",
            "postgres://grdr_operator@elsewhere.internal:5432/grdr?sslmode=verify-full",
        ];
        for operator in wrong {
            let backend = cluster(profile, Some(operator)).unwrap();
            let err = validate_backend_endpoints(profile, &backend, trust).unwrap_err();
            assert_eq!(err.code, CODE_PG_CONFIG, "{operator}");
        }
        let backend = cluster(profile, Some(OPERATOR)).unwrap();
        let verdict = validate_backend_endpoints(profile, &backend, trust);
        assert_ne!(
            verdict.err().map(|e| e.code),
            Some(CODE_PG_CONFIG.to_owned())
        );
    }
}

#[test]
fn an_operator_login_that_breaks_the_transport_rule_is_refused_like_the_application_one() {
    let backend = cluster(
        ProfileKind::Ha,
        Some("postgres://grdr_operator@db.internal:5432/grdr?sslmode=disable"),
    )
    .unwrap();
    let err =
        validate_backend_endpoints(ProfileKind::Ha, &backend, BackendTrust::default()).unwrap_err();
    assert_eq!(err.code, grdr_ports::transport::CODE_BACKEND_TLS);
}
